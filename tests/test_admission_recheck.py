"""Admission: a refused step is TX_REJECTED only when a full-width evaluator
refuses it too. A refusal of the shrunk evaluator only is ADMISSION_UNAVAILABLE."""
import json
from unittest.mock import PropertyMock, patch

import pytest

import chain_state
import tau_admission
import tau_reconstruction as tr
import tau_shrink
import test_checktx_estimate as ce
from bls_keys import sign_payload
from commands import checktx, sendtx
from consensus.admission import TipAdmissionView

ANCHOR = {"journal_head": "h", "journal_sequence": 0, "epoch": 0, "high_water": 0,
          "plan_id": None}
PLAN = tr.RepresentationPlan(width=8, interned=frozenset({13}), widths=((13, 384),))


class Session:
    """A worker that refuses each step whose i1 is in `refuses`."""

    def __init__(self, refuses=()):
        self.refuses = set(refuses)
        self.fed = []
        self.disposed = False

    def apply_rule(self, rule_text, *, target, record):
        self.fed.append(("rule", rule_text))

    def last_receipt(self):
        return {"accepted": True, "outcome": "ACCEPTED_CHANGED"}

    def evaluate(self, inputs, *, multi, record):
        assert record is False
        self.fed.append(("step", dict(inputs)))
        if str(inputs.get(1)) in self.refuses:
            raise tau_admission.StepRefused("the engine refused the step's inputs")
        return {1: str(inputs.get(1)), 5: "1", 8: "0", 9: "0"}

    def dispose(self):
        self.disposed = True


def _context(shrunk, rebuild):
    return tau_admission.AdmissionContext(
        shrunk, anchor=ANCHOR, plan=PLAN, label="admission", deadline=None,
        release=None, rebuild=rebuild)


def _rebuild_to(fresh, anchor=ANCHOR, calls=None):
    def rebuild(plan):
        if calls is not None:
            calls.append(plan)
        return fresh, dict(anchor), plan
    return rebuild


# --- the deadline ---

def test_a_stopped_deadline_kills_nothing_on_a_late_fire():
    deadline = tau_admission._Deadline(60)
    session = Session()
    deadline.watch(session)
    assert deadline.stop() is False
    deadline._fire()  # the timer thread started it just before the stop
    assert not session.disposed and not deadline.expired


def test_a_deadline_that_fired_answers_expired_on_stop():
    import time

    deadline = tau_admission._Deadline(0.2)
    session = Session()
    deadline.watch(session)
    end = time.monotonic() + 5
    while not deadline.expired and time.monotonic() < end:
        time.sleep(0.01)
    assert deadline.stop() is True
    assert session.disposed


# --- the context ---

def test_a_refusal_that_the_recheck_confirms_is_a_refusal():
    fresh = Session(refuses={"9"})
    calls = []
    ctx = _context(Session(refuses={"9"}), _rebuild_to(fresh, calls=calls))
    with pytest.raises(tau_admission.StepRefused):
        ctx.step({1: "9"}, recheck=True)
    assert calls == [tr.RepresentationPlan.no_shrink(8)]
    assert fresh.disposed


def test_a_refusal_of_the_shrunk_evaluator_only_is_unavailable():
    fresh = Session()
    ctx = _context(Session(refuses={"9"}), _rebuild_to(fresh))
    with pytest.raises(tau_admission.AdmissionUnavailable, match="only the shrunk") as info:
        ctx.step({1: "9"}, recheck=True)
    assert not isinstance(info.value, tau_admission.StepRefused)
    assert fresh.disposed


def test_the_recheck_feeds_the_same_revisions_and_steps_again():
    fresh = Session(refuses={"9"})
    ctx = _context(Session(refuses={"9"}), _rebuild_to(fresh))
    ctx.revise("always ( o5[t]:bv[24] = { #x000001 }:bv[24] ).")
    ctx.step({1: "1"})
    with pytest.raises(tau_admission.StepRefused):
        ctx.step({1: "9"}, recheck=True)
    assert fresh.fed == [("rule", "always ( o5[t]:bv[24] = { #x000001 }:bv[24] )."),
                         ("step", {1: "1"}), ("step", {1: "9"})]


def test_without_recheck_a_refusal_is_a_refusal():
    calls = []
    ctx = _context(Session(refuses={"9"}), _rebuild_to(Session(), calls=calls))
    with pytest.raises(tau_admission.StepRefused):
        ctx.step({1: "9"})
    assert calls == []


@pytest.mark.parametrize("exc", [tau_admission.AdmissionTimeout("budget ran out"),
                                 OSError(28, "No space left on device")])
def test_a_recheck_that_fails_or_times_out_is_unavailable(exc):
    def rebuild(plan):
        raise exc

    ctx = _context(Session(refuses={"9"}), rebuild)
    with pytest.raises(tau_admission.AdmissionUnavailable) as info:
        ctx.step({1: "9"}, recheck=True)
    assert type(info.value) is tau_admission.AdmissionUnavailable


def test_a_recheck_at_another_committed_head_is_unavailable():
    fresh = Session(refuses={"9"})
    moved = dict(ANCHOR, journal_sequence=1)
    ctx = _context(Session(refuses={"9"}), _rebuild_to(fresh, anchor=moved))
    with pytest.raises(tau_admission.AdmissionUnavailable, match="committed during"):
        ctx.step({1: "9"}, recheck=True)
    assert fresh.fed == [] and fresh.disposed


def test_a_context_with_no_rebuild_cannot_recheck():
    ctx = _context(Session(refuses={"9"}), None)
    with pytest.raises(tau_admission.AdmissionUnavailable, match="cannot be checked"):
        ctx.step({1: "9"}, recheck=True)


def _fork_to(child, calls):
    def fork(**kwargs):
        calls.append(kwargs)
        return child
    return fork


@pytest.mark.parametrize("full_refuses", [True, False])
def test_the_recheck_forks_the_warm_worker_at_the_anchor_of_the_context(full_refuses):
    child = Session(refuses={"9"} if full_refuses else ())
    forks, rebuilds = [], []
    ctx = _context(Session(refuses={"9"}), _rebuild_to(Session(), calls=rebuilds))
    ctx.step({1: "1"})
    with patch.object(tau_admission, "warm_recheck_fork", _fork_to(child, forks)):
        if full_refuses:
            with pytest.raises(tau_admission.StepRefused):
                ctx.step({1: "9"}, recheck=True)
        else:
            with pytest.raises(tau_admission.AdmissionUnavailable, match="only the shrunk"):
                ctx.step({1: "9"}, recheck=True)
    assert [(f["width"], f["head"], f["seq"]) for f in forks] == [(8, "h", 0)]
    assert forks[0]["allocation"].epoch == "recheck"
    assert forks[0]["allocation"].width == 8
    assert rebuilds == []
    assert child.fed == [("step", {1: "1"}), ("step", {1: "9"})]
    assert child.disposed


@pytest.mark.parametrize("fork", [False, True])
def test_a_context_with_no_rebuild_rechecks_only_on_a_fork(fork):
    child = Session(refuses={"9"})
    forks = []
    ctx = _context(Session(refuses={"9"}), None)
    with patch.object(tau_admission, "warm_recheck_fork",
                      _fork_to(child if fork else None, forks)):
        if fork:
            with pytest.raises(tau_admission.StepRefused):
                ctx.step({1: "9"}, recheck=True)
        else:
            with pytest.raises(tau_admission.AdmissionUnavailable,
                               match="cannot be checked again"):
                ctx.step({1: "9"}, recheck=True)
    assert len(forks) == 1
    assert child.disposed is fork


def test_a_recheck_with_no_fork_replays_the_committed_journal():
    forks, rebuilds = [], []
    fresh = Session(refuses={"9"})
    ctx = _context(Session(refuses={"9"}), _rebuild_to(fresh, calls=rebuilds))
    with patch.object(tau_admission, "warm_recheck_fork", _fork_to(None, forks)):
        with pytest.raises(tau_admission.StepRefused):
            ctx.step({1: "9"}, recheck=True)
    assert len(forks) == 1
    assert rebuilds == [tr.RepresentationPlan.no_shrink(8)]
    assert fresh.disposed


def test_a_fork_after_the_deadline_is_disposed_and_unavailable():
    child = Session(refuses={"9"})
    deadline = tau_admission._Deadline(60)
    ctx = tau_admission.AdmissionContext(
        Session(refuses={"9"}), anchor=ANCHOR, plan=PLAN, label="admission",
        deadline=deadline, release=None, rebuild=None)
    ctx.step({1: "1"})
    deadline._fire()
    deadline.cancel()
    with patch.object(tau_admission, "warm_recheck_fork", _fork_to(child, [])):
        with pytest.raises(tau_admission.AdmissionUnavailable) as info:
            ctx._recheck({1: "9"}, tau_admission.StepRefused("refused"))
    assert type(info.value) is tau_admission.AdmissionUnavailable
    assert child.disposed and child.fed == []


@pytest.mark.parametrize("broken", ["recheck_representation", "warm_recheck_fork"])
def test_a_recheck_whose_fork_setup_fails_is_unavailable(broken):
    rebuilds = []
    ctx = _context(Session(refuses={"9"}), _rebuild_to(Session(), calls=rebuilds))
    failure = RuntimeError("can't start new thread")
    with patch.object(tau_admission, broken, side_effect=failure):
        with pytest.raises(tau_admission.AdmissionUnavailable,
                           match="can't start new thread") as info:
            ctx.step({1: "9"}, recheck=True)
    assert type(info.value) is tau_admission.AdmissionUnavailable
    assert rebuilds == []


def test_a_fork_whose_feed_fails_is_disposed_and_unavailable():
    child = Session(refuses={"9"})

    def broken(rule_text, *, target, record):
        raise RuntimeError("the fork child lost its channel")

    child.apply_rule = broken
    ctx = _context(Session(refuses={"9"}), _rebuild_to(Session()))
    ctx.revise("always ( o5[t]:bv[24] = { #x000001 }:bv[24] ).")
    with patch.object(tau_admission, "warm_recheck_fork", _fork_to(child, [])):
        with pytest.raises(tau_admission.AdmissionUnavailable, match="lost its channel"):
            ctx.step({1: "9"}, recheck=True)
    assert child.disposed


def test_the_recheck_feeds_a_revision_to_the_fork():
    child = Session(refuses={"9"})
    rule = "always ( o5[t]:bv[24] = { #x000001 }:bv[24] )."
    ctx = _context(Session(refuses={"9"}), _rebuild_to(Session()))
    ctx.revise(rule)
    ctx.step({1: "1"})
    with patch.object(tau_admission, "warm_recheck_fork", _fork_to(child, [])):
        with pytest.raises(tau_admission.StepRefused):
            ctx.step({1: "9"}, recheck=True)
    assert child.fed == [("rule", rule), ("step", {1: "1"}), ("step", {1: "9"})]


# --- the standby and a reset ---

class _ResetBeforeTheLock:
    """A lock that runs a reset of `standby` before its first acquire: the
    reset then falls between the call of refill and its locked block."""

    def __init__(self, standby):
        self._lock = standby._lock
        self._standby = standby
        self._armed = True

    def __enter__(self):
        if self._armed:
            self._armed = False
            self._standby.reset()
        return self._lock.__enter__()

    def __exit__(self, *exc):
        return self._lock.__exit__(*exc)

class _HeldBuild:
    """A standby build that waits for `release`, then returns or raises."""

    def __init__(self, fail=False):
        import threading

        self.started = threading.Event()
        self.release = threading.Event()
        self.fail = fail
        self.sessions = []
        self.thread = None

    def __call__(self, **kwargs):
        import threading

        self.thread = threading.current_thread()
        self.started.set()
        assert self.release.wait(10)
        if self.fail:
            raise RuntimeError("the build failed")
        session = Session()
        self.sessions.append(session)
        return session, dict(ANCHOR), PLAN

    def ended(self):
        return self.thread is not None and not self.thread.is_alive()


def _until(check, seconds=10):
    import time

    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.01)
    return False


@pytest.fixture
def standby():
    tau_admission.reset()
    yield tau_admission._standby
    tau_admission.reset()


def test_a_standby_build_that_ends_after_a_reset_keeps_no_worker(standby):
    build = _HeldBuild()
    with patch.object(tau_admission, "_build", build):
        standby.enabled = True
        standby.refill()
        assert build.started.wait(10)
        tau_admission.reset()
        assert standby._building is False
        build.release.set()
        assert _until(build.ended)
    assert build.sessions[0].disposed
    assert standby._ready is None


def test_a_standby_build_that_ends_while_the_standby_is_off_keeps_no_worker(standby):
    build = _HeldBuild()
    with patch.object(tau_admission, "_build", build):
        tau_admission.enable_standby(True)
        assert build.started.wait(10)
        tau_admission.enable_standby(False)
        build.release.set()
        assert _until(build.ended)
    assert not standby._building
    assert build.sessions[0].disposed
    assert standby._ready is None


def test_a_refill_that_races_with_a_reset_starts_no_build(standby):
    build = _HeldBuild()
    standby.enabled = True
    with patch.object(tau_admission, "_build", build), \
            patch.object(standby, "_lock", _ResetBeforeTheLock(standby)):
        standby.refill()
        started = build.started.wait(0.5)
        build.release.set()
    assert not started
    assert standby._building is False
    assert standby._ready is None


def test_a_failed_standby_build_lets_the_next_refill_build(standby):
    failed, next_build = _HeldBuild(fail=True), _HeldBuild()
    with patch.object(tau_admission, "_build", failed):
        tau_admission.enable_standby(True)
        assert failed.started.wait(10)
        failed.release.set()
        assert _until(failed.ended)
    assert standby._building is False
    with patch.object(tau_admission, "_build", next_build):
        standby.refill()
        assert next_build.started.wait(10)
        next_build.release.set()
        assert _until(lambda: standby._ready is not None)


@pytest.mark.parametrize("fail", [False, True])
def test_an_old_standby_build_leaves_the_build_of_a_new_generation(standby, fail):
    old, new = _HeldBuild(fail=fail), _HeldBuild()
    with patch.object(tau_admission, "_build", old):
        tau_admission.enable_standby(True)
        assert old.started.wait(10)
    tau_admission.reset()
    with patch.object(tau_admission, "_build", new):
        tau_admission.enable_standby(True)
        assert new.started.wait(10)
        old.release.set()
        assert _until(old.ended)
        assert fail or old.sessions[0].disposed
        assert standby._building is True
        new.release.set()
        assert _until(lambda: standby._ready is not None)
    assert standby._ready[1] is new.sessions[0]


def test_a_recheck_context_is_built_under_the_plan_it_is_given(monkeypatch):
    from types import SimpleNamespace

    import tau_session

    spawned = []

    def spawn(cls, baseline, **kwargs):
        spawned.append(kwargs["plan"])
        return Session()

    monkeypatch.setattr(tau_session.WorkerSession, "spawn", classmethod(spawn))
    store = SimpleNamespace(committed_anchor=lambda: dict(ANCHOR, rows=[], plan_json=None))
    plan = tr.RepresentationPlan.no_shrink(16)
    session, anchor, used = tau_admission._build(
        candidate_rules=(), label="admission-recheck", deadline=None, cwd=None,
        env=None, store=store, plan=plan)
    assert used is plan and spawned == [plan]
    assert anchor["journal_sequence"] == 0


# --- the committed plan ---

NEW_PLAN = tr.RepresentationPlan(width=8, plain=frozenset({13}), widths=())


def _commit_plan(plan):
    """A block with no journal entry, under `plan`."""
    import uuid

    import db

    tag = uuid.uuid4().hex
    db.commit_prepared_block(
        execution_id=tag, tip=tag, parent=None, journal_entries=[],
        expected_journal_seq=db.committed_journal_head()[1], allocation_delta={},
        expected_epoch=db.shrink_mapping_epoch(), journal_head=None,
        allocator_digest="d", plan_id=plan and plan.plan_id,
        plan_json=plan and plan.to_json())


class _Workers:
    """Records each worker that a real `_build` starts. `hold` stops the next start."""

    def __init__(self):
        import threading

        self.started = []           # (plan, session)
        self.refuses = set()
        self.held = threading.Event()
        self.release = threading.Event()
        self.hold = False

    def spawn(self, baseline, *, plan, **_):
        session = Session(refuses=self.refuses)
        self.started.append((plan, session))
        if self.hold:
            self.hold = False
            self.held.set()
            assert self.release.wait(10)
        return session


@pytest.fixture
def workers(temp_database, standby, monkeypatch):
    import tau_authority
    import tau_session

    workers = _Workers()
    monkeypatch.setattr(tau_session.WorkerSession, "spawn", workers.spawn)
    tau_authority.reset(tau_authority.AuthoritativeTauOwner(program_baseline="always T."))
    yield workers
    workers.release.set()
    # A refill thread must not outlive the replaced spawn.
    assert _until(lambda: not standby._building)
    tau_admission.reset()
    tau_authority.reset(None)


def _standby_ready(standby):
    assert _until(lambda: standby._ready is not None)
    return standby._ready[1]


def test_a_request_before_the_notice_gets_no_standby_of_an_older_plan(workers, standby):
    _commit_plan(PLAN)
    tau_admission.enable_standby(True)
    old = _standby_ready(standby)
    _commit_plan(NEW_PLAN)
    with tau_admission.open_context() as ctx:
        assert ctx.plan == NEW_PLAN
        assert ctx._session is not old
    assert old.disposed


def test_a_standby_built_across_a_commit_of_a_new_plan_is_not_used(workers, standby):
    _commit_plan(PLAN)
    workers.hold = True
    tau_admission.enable_standby(True)
    assert workers.held.wait(10)
    _commit_plan(NEW_PLAN)
    tau_admission.committed()
    workers.release.set()
    old = _standby_ready(standby)
    assert workers.started == [(PLAN, old)]
    with tau_admission.open_context() as ctx:
        assert ctx.plan == NEW_PLAN
        assert ctx._session is not old
    assert old.disposed


@pytest.mark.parametrize("plan", [PLAN, None])
def test_a_commit_of_the_same_plan_keeps_the_standby(workers, standby, plan):
    """None: no commit record, then a record with no plan."""
    if plan is not None:
        _commit_plan(plan)
    tau_admission.enable_standby(True)
    waiting = _standby_ready(standby)
    _commit_plan(plan)
    with tau_admission.open_context() as ctx:
        assert ctx._session is waiting


# PLAN does not name i12, so a plan made for EQUAL differs from PLAN and from
# the plan of an empty history. ORDER needs i13 plain, which PLAN interns.
EQUAL = ("always ( i12[t]:bv[384] = { #x" + "a1" * 48 + " }:bv[384]"
         " -> o30[t]:bv[24] = { #x000001 }:bv[24] ).")
ORDER = ("always ( i13[t]:bv[384] > { #x" + "cd" * 48 + " }:bv[384]"
         " -> o31[t]:bv[24] = { #x000001 }:bv[24] ).")


def _commit_columns(has_id, has_json):
    """A commit record that holds PLAN in only the named columns.

    Each commit path writes both columns.
    """
    import db

    _commit_plan(PLAN)
    with db._db_lock, db._db_conn:
        db._db_conn.execute(
            "UPDATE block_commits_v1 SET plan_id = ?, plan_json = ?",
            (PLAN.plan_id if has_id else None, PLAN.to_json() if has_json else None))


def _ready_base(monkeypatch):
    """A built fork base whose worker gives a new `Session` for each fork."""
    from types import SimpleNamespace

    import tau_speculation

    monkeypatch.setattr(tau_speculation, "fork_unavailable", lambda: None)
    monkeypatch.setattr(tau_admission, "_fork_worker", lambda session, **_: Session())
    base = tau_admission.ForkBase()
    base.prepare()
    base._held[1].allocation = SimpleNamespace(child=lambda label: None)
    return base


@pytest.mark.parametrize("columns, rules, served", [
    ((True, True), (), True),
    ((True, True), (EQUAL,), True),
    ((True, True), (ORDER,), False),
    ((False, False), (), True),
    ((False, False), (EQUAL,), False),
    ((False, False), (ORDER,), False),
    ((True, False), (), True),
    ((True, False), (EQUAL,), False),
    ((False, True), (), True),
    ((False, True), (EQUAL,), True),
    ((False, True), (ORDER,), False),
], ids=["stored-none", "stored-equal", "stored-order",
        "unstored-none", "unstored-equal", "unstored-order",
        "id_only-none", "id_only-equal",
        "json_only-none", "json_only-equal", "json_only-order"])
@pytest.mark.parametrize("kind", ["standby", "base"])
def test_a_ready_worker_serves_only_under_the_plan_of_a_new_context(
        workers, standby, monkeypatch, kind, columns, rules, served):
    _commit_columns(*columns)
    with tau_admission.open_context(candidate_rules=rules, standby=False) as new:
        plan = new.plan
    if kind == "standby":
        tau_admission.enable_standby(True)
        ready, base = _standby_ready(standby), None
    else:
        base = _ready_base(monkeypatch)
        ready = base._held[1]
    served_by = "standby_hits" if kind == "standby" else "base_forks"
    before = tau_admission.stats.get(served_by, 0)
    with tau_admission.open_context(candidate_rules=rules, base=base) as ctx:
        assert ctx.plan == plan
        assert tau_admission.stats.get(served_by, 0) - before == int(served)
        if kind == "standby":
            assert (ctx._session is ready) == served
            assert ready.disposed == (not served)
        else:
            # A request that the base cannot serve leaves it to the next one.
            assert base._held[1] is ready and not ready.disposed
    if base is not None:
        base.dispose()


def test_a_standby_that_cannot_serve_a_rule_survives_a_failing_dispose(workers, standby):
    tau_admission.enable_standby(True)
    old = _standby_ready(standby)

    def dispose():
        old.disposed = True
        raise RuntimeError("the worker is already gone")

    old.dispose = dispose
    with tau_admission.open_context(candidate_rules=(EQUAL,)) as ctx:
        assert ctx._session is not old and ctx.plan.interned == {12}
    assert old.disposed


def test_each_rule_with_no_stored_plan_starts_one_standby_build(workers, standby):
    tau_admission.enable_standby(True)
    _standby_ready(standby)
    for done in (1, 2):
        with tau_admission.open_context(candidate_rules=(EQUAL,)):
            pass
        _standby_ready(standby)
        assert _until(lambda: not standby._building)
        # The first standby, then one context and one refill for each request.
        assert len(workers.started) == 1 + 2 * done


@pytest.mark.parametrize("plan", [NEW_PLAN, PLAN])
def test_a_block_with_no_entry_during_a_recheck(workers, plan):
    _commit_plan(PLAN)
    workers.refuses = {"9"}
    with tau_admission.open_context() as ctx:
        _commit_plan(plan)
        if plan == PLAN:
            with pytest.raises(tau_admission.StepRefused):
                ctx.step({1: "9"}, recheck=True)
        else:
            with pytest.raises(tau_admission.AdmissionUnavailable,
                               match="a block committed during the recheck"):
                ctx.step({1: "9"}, recheck=True)
    assert [p for p, _ in workers.started] == [PLAN, tr.RepresentationPlan.no_shrink(8)]
    assert all(session.disposed for _, session in workers.started)


# --- sendtx and the fee estimate ---

@pytest.fixture
def node(temp_database, mock_policy_evaluators, monkeypatch):
    """Worker-backed admission: the shrunk and the full-width worker refuse
    the transfer of 100 as each test says."""
    script = {"shrunk": set(), "full": set(), "plans": []}

    def build(**kwargs):
        plan = kwargs.get("plan")
        script["plans"].append(plan)
        refuses = script["full"] if plan is not None else script["shrunk"]
        return Session(refuses=refuses), dict(ANCHOR), plan or PLAN

    patches = [
        patch("tau_admission.enabled", return_value=True),
        patch("tau_admission._build", side_effect=build),
        patch("tau_admission._standby", ce._Standby()),
        patch("tau_manager.tau_ready"),
        patch("tau_manager.communicate_with_tau_multi",
              side_effect=AssertionError("the in-process evaluator was used")),
        patch("commands.sendtx.chain_state.get_committed_sequence_number", return_value=1),
        patch("tau_native.compile_revisions_isolated_subprocess", return_value=None),
        patch.dict("os.environ", {"TAU_FORCE_TEST": "0"}),
        patch.object(TipAdmissionView, "next_block_height",
                     new_callable=PropertyMock, return_value=ce.NEXT_HEIGHT),
        patch.object(TipAdmissionView, "tip_timestamp",
                     new_callable=PropertyMock, return_value=ce.TIP_TS),
    ]
    mocks = [p.start() for p in patches]
    mocks[3].is_set.return_value = True
    monkeypatch.setitem(chain_state._balances, ce.SENDER, 1_000_000)
    yield script
    for p in reversed(patches):
        p.stop()


def _send(payload):
    sign_payload(payload, ce.SECRET_KEYS[payload["sender_pubkey"]])
    return sendtx.queue_transaction(json.dumps(payload), propagate=False)


@pytest.mark.parametrize("full_refuses, code", [(True, "TX_REJECTED"),
                                                (False, "ADMISSION_UNAVAILABLE")])
def test_sendtx_answers_by_the_full_width_recheck(node, full_refuses, code):
    import db

    node["shrunk"].add("100")
    if full_refuses:
        node["full"].add("100")
    out = _send(ce._payload("user_tx"))
    assert out["code"] == code, out
    assert tr.RepresentationPlan.no_shrink(8) in node["plans"]
    assert db.count_mempool_txs() == 0


def test_the_fee_estimate_follows_admission(node):
    node["shrunk"].add("100")
    env = ce._check(ce._payload("user_tx"))
    assert env["error"]["code"] == "ADMISSION_UNAVAILABLE", env


@pytest.mark.parametrize("error, kind", [
    (tr.RepresentationConflict("the plan feeds i31 plain"), tau_admission.AdmissionUnavailable),
    (tau_shrink.ShrinkTypeConflict("i31 is typed shrunk"), tau_admission.NodeCannotJudge),
    (RuntimeError("the worker is lost"), tau_admission.AdmissionUnavailable),
])
def test_a_rule_that_the_plan_cannot_represent_cannot_be_judged_here(error, kind):
    session = Session()

    def refuse(*args, **kwargs):
        raise error

    session.apply_rule = refuse
    context = tau_admission.AdmissionContext(session, anchor=ANCHOR, plan=PLAN, label="t",
                                             deadline=None, release=None)
    with pytest.raises(tau_admission.AdmissionUnavailable) as raised:
        context.revise("always (o30[t]:bv[24] = i31[t]:bv[24]).")
    assert type(raised.value) is kind
    verdict = sendtx._tau_failure_verdict(raised.value, 1.0)
    assert verdict["code"] == "ADMISSION_UNAVAILABLE"
    assert verdict.get("retry") == (None if kind is tau_admission.NodeCannotJudge else "again")


def test_a_platform_that_cannot_fork_builds_no_warm_worker(monkeypatch):
    import tau_speculation
    warm = tau_admission._WarmRecheck()
    warm.enable(True)
    started = []
    monkeypatch.setattr(warm, "_start", started.append)
    monkeypatch.setattr(tau_speculation, "fork_unavailable", lambda: "os.pidfd_open")
    assert warm.fork(width=8, head="h", seq=0, allocation=None) is None
    assert started == []
    monkeypatch.setattr(tau_speculation, "fork_unavailable", lambda: None)
    assert warm.fork(width=8, head="h", seq=0, allocation=None) is None
    assert started == [8]
