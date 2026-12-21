"""Real engine: the recheck of a refused step forks a warm worker at the committed
head, and its answer is the answer of the fresh recheck."""
import os
import time
from unittest.mock import patch

import pytest
from conftest import needs_worker_fork


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "a1" * 48
OTHER = "b2" * 48
RULES = [
    "always ( i13[t]:bv[384] = { #x" + KEY + " }:bv[384]"
    " -> o5[t]:bv[24] = { #x000001 }:bv[24] ).",
    "always ( o8[t]:bv[24] = i1[t-1]:bv[24] ).",
]
REFUSED = {1: "5", 13: "#x1" + "0" * 96}
ACCEPTED = {1: "7", 13: "{ #x" + KEY + " }:bv[384]"}


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _router():
    with open(os.path.join(REPO, "genesis.tau")) as fh:
        return f"always ( {fh.read().strip()} )."


def _step(i):
    value = KEY if i % 2 == 0 else OTHER
    return {1: str(1 + i % 999), 13: "{ #x" + value + " }:bv[384]"}


@pytest.fixture
def owner(temp_database):
    import tau_admission
    import tau_authority as auth
    import tau_commit as tc

    owner = auth.AuthoritativeTauOwner(program_baseline=_router())
    auth.reset(owner)
    tau_admission.reset()
    owners = []
    owner.commits = owners
    yield owner
    tau_admission.reset()
    for committed in owners:
        if committed.session is not None:
            committed.session.dispose()
    auth.reset(None)
    tc.registry().discard()


def _proposal(owner, *, rules=()):
    return owner.build_proposal(candidate_rules=list(rules), cwd=REPO, env=_env(),
                                lend=False)


def _commit(owner, steps, *, first=0, rules=(), candidates=(), reset=None, notify=True):
    """One block through the real commit path, then the notice of the node.
    The plan covers `candidates`, but no transaction applies them."""
    import tau_admission
    import tau_commit as tc

    proposal = _proposal(owner, rules=[*rules, *candidates])
    if reset is not None:
        proposal.reset(reset)
    if rules:
        branch = proposal.transaction("rules")
        for rule in rules:
            proposal.session.apply_rule(rule)
            assert proposal.session.last_receipt()["accepted"], rule
        branch.accept()
    for i in range(first, first + steps):
        branch = proposal.transaction(f"s{i}")
        proposal.session.evaluate(_step(i), multi=True)
        branch.accept()
    tag = f"{first}-{steps}-{time.monotonic_ns()}"
    prepared = tc.PreparedBlockCommit.freeze(
        proposal, execution_id=f"warm-{tag}", next_snapshot=object(), parent_tip_id=None)
    evaluator = tc.EvaluatorOwner(None)
    owner.commits.append(evaluator)
    tc.PreparedCommitCoordinator(evaluator).commit(prepared, proposal=proposal,
                                                   tip=f"T{tag}")
    if notify:
        tau_admission.committed()


def _block(owner, steps=3, first=500):
    """A proposal with accepted transactions and an open branch with one step."""
    proposal = _proposal(owner)
    for i in range(first, first + steps):
        branch = proposal.transaction(f"p{i}")
        proposal.session.evaluate(_step(i), multi=True)
        branch.accept()
    branch = proposal.transaction("rechecked")
    proposal.session.evaluate(_step(first + steps), multi=True)
    return proposal, branch


def _answer(proposal, branch, inputs):
    import tau_session

    try:
        return "ok", proposal.recheck_step(dict(inputs), branch=branch)
    except tau_session.StepRefused as exc:
        return "refused", [ln for ln in exc.diagnostics.splitlines() if "rror" in ln][:1]


def _answers(proposal, branch):
    return [_answer(proposal, branch, REFUSED), _answer(proposal, branch, ACCEPTED)]


def _forks():
    import tau_admission
    return tau_admission.stats.get("warm_forks", 0)


def _warm(width):
    import tau_admission
    with tau_admission._warm._lock:
        return tau_admission._warm._ready.get(width)


def _head_seq():
    import db
    return db.committed_journal_head()[1]


def _until(check, what, seconds=120):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(f"no {what} in {seconds}s")


def _warm_up(proposal, branch):
    """The first recheck runs fresh and starts the build of the warm worker."""
    import tau_admission

    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    _answer(proposal, branch, ACCEPTED)
    _until(lambda: _warm(proposal.plan.width) is not None, "warm worker")


def _rebuilds(proposal):
    """Count the fresh rebuilds of `proposal`."""
    calls = []
    real = proposal._rebuild

    def counted(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    proposal._rebuild = counted
    return calls


def _fresh(proposal, branch):
    import tau_admission

    with patch.object(tau_admission._warm, "enabled", False):
        return _answers(proposal, branch)


@needs_worker_fork
def test_the_warm_path_answers_as_the_fresh_path(owner):
    _commit(owner, 20, rules=RULES)
    proposal, branch = _block(owner)
    try:
        fresh = _fresh(proposal, branch)
        _warm_up(proposal, branch)
        before = _forks()
        rebuilds = _rebuilds(proposal)
        warm = _answers(proposal, branch)
        assert _forks() == before + 2
        assert rebuilds == []
    finally:
        proposal.dispose()
    assert [kind for kind, _ in fresh] == ["refused", "ok"]
    assert fresh[0][1], "the refusal names no error"
    assert warm == fresh


def test_a_warm_worker_of_another_width_or_anchor_is_not_used(owner):
    import tau_reconstruction as tr

    _commit(owner, 10, rules=RULES)
    old, old_branch = _block(owner)
    try:
        _warm_up(old, old_branch)
        width = old.plan.width
        expected = _fresh(old, old_branch)

        other = tr.RepresentationPlan(width=width * 2, interned=old.plan.interned,
                                      widths=old.plan.widths)
        with patch.object(old, "plan", other):
            before = _forks()
            # It also starts a build for the new width: check one recheck.
            assert _answer(old, old_branch, REFUSED) == expected[0]
            assert _forks() == before

        _commit(owner, 3, first=100)
        _until(lambda: _warm(width)[2] == _head_seq(), "follow of the block")
        before = _forks()
        assert _answers(old, old_branch) == expected
        assert _forks() == before
    finally:
        old.dispose()


@needs_worker_fork
def test_the_warm_worker_follows_a_commit_and_is_rebuilt_after_a_reset(owner):
    import tau_admission

    _commit(owner, 10, rules=RULES)
    proposal, branch = _block(owner)
    try:
        _warm_up(proposal, branch)
    finally:
        proposal.dispose()
    width = proposal.plan.width
    builds = tau_admission.stats.get("warm_builds", 0)

    _commit(owner, 4, first=200)
    _until(lambda: _warm(width)[2] == _head_seq(), "follow of the block")
    assert tau_admission.stats.get("warm_builds", 0) == builds
    _assert_warm_answers(owner, first=600)

    old = _warm(width)
    _commit(owner, 2, first=300, reset=[(rule, True) for rule in RULES])
    _until(lambda: _warm(width) is not None and _warm(width) is not old
           and tau_admission.stats.get("warm_builds", 0) == builds + 1,
           "rebuild after the reset")
    _until(lambda: old[0]._spec._proc.poll() is not None, "the end of the old worker")
    _assert_warm_answers(owner, first=700)


def _assert_warm_answers(owner, *, first):
    """A new block rechecks on a fork and answers as the fresh path."""
    proposal, branch = _block(owner, first=first)
    try:
        expected = _fresh(proposal, branch)
        before = _forks()
        rebuilds = _rebuilds(proposal)
        assert _answers(proposal, branch) == expected
        assert _forks() == before + 2
        assert rebuilds == []
        _fresh(proposal, branch)
        assert _forks() == before + 2, "a disabled holder forked"
    finally:
        proposal.dispose()


def test_a_fork_refusal_falls_back_to_the_fresh_path(owner):
    import tau_session
    import tau_speculation

    _commit(owner, 10, rules=RULES)
    proposal, branch = _block(owner)
    try:
        _warm_up(proposal, branch)
        expected = _fresh(proposal, branch)
        refusal = tau_speculation.SpeculationError("the worker did not fork: 4 children")
        with patch.object(tau_session.WorkerSession, "fork", side_effect=refusal):
            before = _forks()
            assert _answers(proposal, branch) == expected
            assert _forks() == before
        assert _warm(proposal.plan.width) is not None
    finally:
        proposal.dispose()


def _hang_follow_of(parent, release, hanging, seconds=30):
    """A replay of `parent` that blocks until `release`, its death or `seconds`."""
    import tau_session

    real = tau_session.replay_entries

    def replay(session, *args, **kwargs):
        if session is parent:
            hanging.set()
            end = time.monotonic() + seconds
            while (not release.is_set() and session._spec._proc.poll() is None
                   and time.monotonic() < end):
                time.sleep(0.05)
        return real(session, *args, **kwargs)

    return patch.object(tau_session, "replay_entries", replay)


def test_a_recheck_during_a_follow_that_hangs_takes_the_fresh_path(owner):
    import threading

    import tau_admission

    _commit(owner, 10, rules=RULES)
    # Built before the next commit: its anchor is the head of the warm worker.
    proposal, branch = _block(owner)
    try:
        _warm_up(proposal, branch)
        expected = _fresh(proposal, branch)
        parent = _warm(proposal.plan.width)[0]
        _commit(owner, 2, first=100, notify=False)
        release, hanging = threading.Event(), threading.Event()
        answers = []
        with _hang_follow_of(parent, release, hanging):
            follow = threading.Thread(target=tau_admission._warm.follow, daemon=True)
            follow.start()
            assert hanging.wait(30), "the follow did not start"
            proposal.recheck_budget = 30
            recheck = threading.Thread(
                target=lambda: answers.append(_answer(proposal, branch, REFUSED)),
                daemon=True)
            recheck.start()
            recheck.join(20)
            answered = not recheck.is_alive()
            release.set()
            follow.join(30)
            recheck.join(30)
        assert answered, "the recheck waited for the follow"
        assert answers == [expected[0]]
    finally:
        proposal.dispose()


@needs_worker_fork
def test_a_warm_recheck_that_runs_out_of_time_stops_the_step(owner):
    import tau_session
    import test_apply_local_error_verdict as le
    import test_step_refused_recheck as sr
    from consensus.governance import ConsensusLifecycleManager

    _commit(owner, 10, rules=RULES)
    proposal, branch = _block(owner)
    branch.accept()
    try:
        helper, helper_branch = _block(owner, first=800)
        try:
            _warm_up(helper, helper_branch)
        finally:
            helper.dispose()
        proposal.session.dispose()
        proposal.session = le.FakeSession(step_exc=sr._refused())
        proposal.lifecycle = ConsensusLifecycleManager()
        proposal.recheck_budget = 0.3
        real = tau_session.replay_entries

        def slow(*args, **kwargs):
            time.sleep(1.0)
            return real(*args, **kwargs)

        before = _forks()
        with patch("tau_manager.tau_ready") as ready, \
                patch.object(tau_session, "replay_entries", slow):
            ready.is_set.return_value = True
            with pytest.raises(tau_session.StepRefusedLocally,
                               match="ran out of its 0.3s budget"):
                sr._apply(proposal, le._transfer_tx())
        assert _forks() == before + 1
    finally:
        proposal.dispose()


def _builds():
    import tau_admission
    return tau_admission.stats.get("warm_builds", 0)


def _ask(width):
    """A fork request that matches no anchor: it only starts a missing build."""
    import tau_admission
    return tau_admission._warm.fork(width=width, head=None, seq=-1, allocation=None)


def test_a_width_builds_once_and_a_disabled_holder_keeps_nothing(owner):
    import tau_admission

    _commit(owner, 5, rules=RULES)
    warm = tau_admission._warm
    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    builds = _builds()
    assert _ask(8) is None and _ask(8) is None
    _until(lambda: warm.ready(8) and not warm._building, "warm worker")
    assert _builds() == builds + 1
    session = _warm(8)[0]

    assert _ask(16) is None
    tau_admission.enable_warm_recheck(False)
    _until(lambda: not warm._building, "the end of the build")
    assert warm._ready == {}
    assert session._spec._proc.poll() is not None


def test_a_follow_with_no_warm_worker_reads_nothing(owner):
    import db
    import tau_admission

    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    with patch.object(db, "committed_journal_entries") as read:
        tau_admission._warm.follow()
    read.assert_not_called()
    with patch.object(tau_admission._warm, "follow", side_effect=RuntimeError("no db")):
        tau_admission._warm._follow_quietly()


def test_a_warm_worker_off_the_committed_chain_or_unable_to_follow_is_rebuilt(owner):
    import tau_admission
    import tau_session

    _commit(owner, 5, rules=RULES)
    warm = tau_admission._warm
    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    _ask(8)
    _until(lambda: warm.ready(8), "warm worker")
    builds = _builds()
    with warm._lock:
        warm._ready[8][1] = "not-on-the-chain"
    warm.follow()
    _until(lambda: _builds() == builds + 1 and warm.ready(8), "rebuild")
    assert _warm(8)[1] != "not-on-the-chain"

    _commit(owner, 3, first=100, notify=False)
    parent = _warm(8)[0]
    real = tau_session.replay_entries

    def broken(session, *args, **kwargs):
        if session is parent:
            raise RuntimeError("the worker could not step")
        return real(session, *args, **kwargs)

    with patch.object(tau_session, "replay_entries", broken):
        warm.follow()
    _until(lambda: _builds() == builds + 2 and warm.ready(8), "rebuild")
    assert _warm(8)[2] == _head_seq()


def test_a_lost_warm_worker_falls_back_and_is_rebuilt(owner):
    import signal

    _commit(owner, 10, rules=RULES)
    proposal, branch = _block(owner)
    try:
        _warm_up(proposal, branch)
        expected = _fresh(proposal, branch)
        builds = _builds()
        os.kill(_warm(proposal.plan.width)[0]._spec._proc.pid, signal.SIGKILL)
        before = _forks()
        assert _answer(proposal, branch, REFUSED) == expected[0]
        assert _forks() == before
        _until(lambda: _builds() == builds + 1, "rebuild")
    finally:
        proposal.dispose()


def test_a_failed_build_keeps_no_worker(owner):
    import tau_admission

    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    failure = tau_admission.AdmissionUnavailable("no program baseline")
    with patch.object(tau_admission, "_build", side_effect=failure):
        assert _ask(8) is None
        _until(lambda: not tau_admission._warm._building, "the end of the build")
    assert not tau_admission._warm.ready(8)


def test_a_proposal_with_a_reset_rechecks_on_the_fresh_path(owner):
    _commit(owner, 10, rules=RULES)
    proposal, branch = _block(owner)
    try:
        _warm_up(proposal, branch)
    finally:
        proposal.dispose()
    proposal = _proposal(owner)
    try:
        proposal.reset([(rule, True) for rule in RULES])
        branch = proposal.transaction("rechecked")
        proposal.session.evaluate(_step(900), multi=True)
        before = _forks()
        rebuilds = _rebuilds(proposal)
        assert [kind for kind, _ in _answers(proposal, branch)] == ["refused", "ok"]
        assert _forks() == before
        assert len(rebuilds) == 2
    finally:
        proposal.dispose()


def _ready_warm(owner, steps=5):
    import tau_admission

    _commit(owner, steps, rules=RULES)
    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    _ask(8)
    _until(lambda: tau_admission._warm.ready(8), "warm worker")
    return tau_admission._warm


def test_the_follow_of_a_block_reads_only_its_entries(owner):
    import db

    warm = _ready_warm(owner)
    at = _warm(8)[2]
    _commit(owner, 3, first=100, notify=False)
    real = db.committed_journal_entries
    reads = []

    def counted(*args, **kwargs):
        rows = real(*args, **kwargs)
        reads.append((args, kwargs, [row["seq"] for row in rows]))
        return rows

    with patch.object(db, "committed_journal_entries", counted):
        warm.follow()
    assert reads == [((), {"after": at - 1}, list(range(at, at + 4)))]
    assert _warm(8)[2] == _head_seq() == at + 3


def test_a_follow_with_a_broken_link_to_the_warm_head_rebuilds(owner):
    import db

    warm = _ready_warm(owner)
    at = _warm(8)[2]
    builds = _builds()
    _commit(owner, 2, first=100, notify=False)
    real = db.committed_journal_entries

    def broken(*args, **kwargs):
        rows = real(*args, **kwargs)
        for row in rows:
            if row["seq"] == at + 1:
                row["prev"] = "not-the-warm-head"
        return rows

    with patch.object(db, "committed_journal_entries", broken):
        warm.follow()
    _until(lambda: _builds() == builds + 1 and warm.ready(8), "rebuild")
    assert _warm(8)[2] == _head_seq()


def test_a_build_past_its_deadline_is_dropped_and_built_again(owner, monkeypatch):
    import tau_admission
    import tau_session

    _commit(owner, 5, rules=RULES)
    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    warm = tau_admission._warm
    monkeypatch.setattr(tau_admission, "WARM_BUILD_BASE_SECONDS", 0.2)
    monkeypatch.setattr(tau_admission, "WARM_BUILD_SECONDS_PER_ENTRY", 0.0)
    real = tau_session.replay_entries

    def slow(*args, **kwargs):
        time.sleep(1.0)
        return real(*args, **kwargs)

    with patch.object(tau_session, "replay_entries", slow):
        assert _ask(8) is None
        began = time.monotonic()
        assert _ask(8) is None
        assert time.monotonic() - began < 0.5, "a fork request waited for a build"
        _until(lambda: not warm._building, "the end of the build")
    assert not warm.ready(8)

    monkeypatch.setattr(tau_admission, "WARM_BUILD_BASE_SECONDS", 60.0)
    assert _ask(8) is None
    _until(lambda: warm.ready(8), "a new build")


def test_a_build_whose_deadline_ends_with_it_keeps_no_worker(owner):
    import tau_admission
    import tau_session

    class EndsWithTheBuild:
        def __init__(self, seconds):
            self.expired = False

        def watch(self, session):
            pass

        def stop(self):
            self.expired = True
            return True

    _commit(owner, 5, rules=RULES)
    tau_admission.enable_warm_recheck(True, cwd=REPO, env=_env())
    built = []
    real = tau_session.WorkerSession.spawn.__func__

    def spawn(cls, *args, **kwargs):
        built.append(real(cls, *args, **kwargs))
        return built[-1]

    with patch.object(tau_admission, "_Deadline", EndsWithTheBuild), \
            patch.object(tau_session.WorkerSession, "spawn", classmethod(spawn)):
        assert _ask(8) is None
        _until(lambda: built and not tau_admission._warm._building, "the end of the build")
    assert not tau_admission._warm.ready(8)
    assert all(session._spec._proc.poll() is not None for session in built)


def test_a_follow_that_hangs_is_ended_by_its_deadline(owner, monkeypatch):
    import threading

    import tau_admission

    warm = _ready_warm(owner)
    builds = _builds()
    parent = _warm(8)[0]
    monkeypatch.setattr(tau_admission, "WARM_FOLLOW_BASE_SECONDS", 0.3)
    _commit(owner, 2, first=100, notify=False)
    with _hang_follow_of(parent, threading.Event(), threading.Event()):
        began = time.monotonic()
        warm.follow()
        took = time.monotonic() - began
    assert took < 10, f"the follow took {took:.1f}s"
    assert parent._spec._proc.poll() is not None
    _until(lambda: _builds() == builds + 1 and warm.ready(8), "rebuild")
    assert _warm(8)[2] == _head_seq()


# --- the recheck at admission ---

def _admission_context():
    import tau_admission

    ctx = tau_admission.open_context(candidate_rules=(), cwd=REPO, env=_env())
    assert ctx.plan.width == 8
    return ctx


def _no_rebuild(plan):
    raise AssertionError("the recheck replayed the committed journal")


def _gone(pid):
    """A killed fork child stays a zombie until the warm parent reaps it."""
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] in ("Z", "X")
    except FileNotFoundError:
        return True


@needs_worker_fork
def test_the_recheck_at_admission_forks_the_warm_worker(owner):
    import tau_admission

    _ready_warm(owner)
    parent = _warm(8)[0]
    before = _forks()
    ctx = _admission_context()
    try:
        ctx._rebuild = _no_rebuild
        ctx.step(_step(0), recheck=True)
        with pytest.raises(tau_admission.StepRefused):
            ctx.step(dict(REFUSED), recheck=True)
    finally:
        ctx.dispose()
    assert _forks() == before + 1
    assert parent._spec._proc.poll() is None


@needs_worker_fork
def test_a_recheck_at_admission_past_its_deadline_kills_only_the_fork(owner):
    import tau_admission
    import tau_shrink

    _ready_warm(owner)
    parent, head, seq = _warm(8)
    real_fork = tau_admission.warm_recheck_fork
    children = []

    def fork(**kwargs):
        child = real_fork(**kwargs)
        children.append(child)
        real_evaluate = child.evaluate

        def hang(*args, **kw):
            end = time.monotonic() + 30
            while not child._spec._closed and time.monotonic() < end:
                time.sleep(0.02)
            return real_evaluate(*args, **kw)

        child.evaluate = hang
        return child

    ctx = _admission_context()
    try:
        ctx._deadline.cancel()
        deadline = ctx._deadline = tau_admission._Deadline(0.5)
        ctx._rebuild = _no_rebuild
        with patch.object(tau_admission, "warm_recheck_fork", fork):
            began = time.monotonic()
            with pytest.raises(tau_admission.AdmissionUnavailable) as info:
                # Only a worker with a short i13 refuses this encoded value.
                ctx.step({1: "5", 13: tau_shrink.RuntimeEncoded("300")}, recheck=True)
            took = time.monotonic() - began
    finally:
        ctx.dispose()
    assert type(info.value) is tau_admission.AdmissionUnavailable
    assert took < 10, f"the recheck took {took:.1f}s"
    [child] = children
    assert deadline.expired and child._spec._closed
    _until(lambda: _gone(child._spec.pid), "the end of the fork child")
    assert all(victim is not parent for victim in deadline._victims)
    assert parent._spec._proc.poll() is None
    assert _warm(8)[0] is parent
    _, scratch = tau_admission.recheck_representation(8, label="after")
    again = tau_admission.warm_recheck_fork(width=8, head=head, seq=seq, allocation=scratch)
    assert again is not None
    again.dispose()


def _recording_fork(on_first_step=None):
    """The real fork, with a record of what the recheck feeds the child."""
    import tau_admission

    real_fork = tau_admission.warm_recheck_fork
    fed = []

    def fork(**kwargs):
        child = real_fork(**kwargs)
        if child is None:
            return None
        real_rule, real_evaluate = child.apply_rule, child.evaluate

        def apply_rule(rule_text, **kw):
            fed.append(("rule", rule_text))
            return real_rule(rule_text, **kw)

        def evaluate(inputs, **kw):
            if on_first_step is not None and not any(k == "step" for k, _ in fed):
                on_first_step()
            fed.append(("step", dict(inputs)))
            return real_evaluate(inputs, **kw)

        child.apply_rule, child.evaluate = apply_rule, evaluate
        return child

    return fork, fed


CANDIDATE = "always ( o9[t]:bv[24] = { #x000002 }:bv[24] )."


@needs_worker_fork
def test_the_recheck_at_admission_feeds_a_revision_to_the_fork(owner):
    import tau_admission

    _ready_warm(owner)
    fork, fed = _recording_fork()
    before = _forks()
    ctx = _admission_context()
    try:
        ctx._rebuild = _no_rebuild
        assert ctx.revise(CANDIDATE)["accepted"]
        ctx.step(_step(0))
        with patch.object(tau_admission, "warm_recheck_fork", fork):
            with pytest.raises(tau_admission.StepRefused):
                ctx.step(dict(REFUSED), recheck=True)
    finally:
        ctx.dispose()
    assert _forks() == before + 1
    assert fed == [("rule", CANDIDATE), ("step", _step(0)), ("step", REFUSED)]


@needs_worker_fork
def test_a_block_that_commits_during_a_fork_recheck_changes_no_answer(owner):
    import tau_admission

    _ready_warm(owner)
    parent = _warm(8)[0]
    anchor_seq = _head_seq()

    def commit_a_block():
        _commit(owner, 2, first=100)
        _until(lambda: _warm(8)[2] == _head_seq(), "follow of the block")

    fork, fed = _recording_fork(on_first_step=commit_a_block)
    ctx = _admission_context()
    try:
        ctx._rebuild = _no_rebuild
        with patch.object(tau_admission, "warm_recheck_fork", fork):
            with pytest.raises(tau_admission.StepRefused):
                ctx.step(dict(REFUSED), recheck=True)
    finally:
        ctx.dispose()
    assert fed == [("step", REFUSED)]
    assert _head_seq() > anchor_seq == ctx.anchor["journal_sequence"]
    assert _warm(8)[0] is parent and _warm(8)[2] == _head_seq()


# --- the standby and the committed plan ---

#: An order comparison: i13 must be plain.
NEEDS_PLAIN = ("always ( i13[t]:bv[384] < { #x" + "0" * 95 + "2 }:bv[384]"
               " -> o20[t]:bv[24] = { #x000007 }:bv[24] ).")
NEW_KEY = {1: "7", 13: "{ #x" + "c3" * 48 + " }:bv[384]"}


def _fill_the_width(owner):
    """A chain that interns i13, with one free id below the width."""
    import db

    _commit(owner, 5, rules=RULES)
    while db.get_max_shrink_id() < 254:
        db.get_shrink_id(f"bv384:{db.get_max_shrink_id():096x}")


def _standby_ready():
    import tau_admission

    _until(lambda: tau_admission._standby._ready is not None, "standby")
    return tau_admission._standby._ready[1]


def _commit_without_entries(owner, *, candidates=(), notify=False):
    import db

    head = db.committed_journal_head()
    plan_id = db.committed_anchor(rows=False)["plan_id"]
    _commit(owner, 0, candidates=candidates, notify=notify)
    assert db.committed_journal_head() == head
    return db.committed_anchor(rows=False)["plan_id"] != plan_id


def _step_of_a_new_key(old):
    import tau_admission

    with tau_admission.open_context(cwd=REPO, env=_env()) as ctx:
        outputs = ctx.step(dict(NEW_KEY))
        assert ctx.plan.plain == {13}
        assert ctx._session is not old
    _until(lambda: not tau_admission._standby._building, "end of the refill")
    return outputs


def test_a_new_key_before_the_notice_of_a_new_plan_needs_no_width_step(owner, monkeypatch):
    import tau_admission

    monkeypatch.setenv("TAU_NO_WIDTH_REEXEC", "1")
    _fill_the_width(owner)
    tau_admission.enable_standby(True, cwd=REPO, env=_env())
    old = _standby_ready()
    assert _commit_without_entries(owner, candidates=[NEEDS_PLAIN])
    assert _step_of_a_new_key(old)


def test_a_new_key_after_a_standby_build_across_a_new_plan_needs_no_width_step(
        owner, monkeypatch):
    import threading

    import tau_admission

    monkeypatch.setenv("TAU_NO_WIDTH_REEXEC", "1")
    _fill_the_width(owner)
    built, go = threading.Event(), threading.Event()
    real = tau_admission._build

    def held(**kwargs):
        result = real(**kwargs)
        if not built.is_set():
            built.set()
            # No assert here: it loses the built session.
            go.wait(60)
        return result

    with patch.object(tau_admission, "_build", held):
        try:
            tau_admission.enable_standby(True, cwd=REPO, env=_env())
            assert built.wait(60)
            assert _commit_without_entries(owner, candidates=[NEEDS_PLAIN], notify=True)
        finally:
            go.set()
        old = _standby_ready()
        assert _step_of_a_new_key(old)


def test_a_commit_with_no_entry_and_the_same_plan_keeps_the_standby(owner):
    import tau_admission

    _commit(owner, 5, rules=RULES)
    tau_admission.enable_standby(True, cwd=REPO, env=_env())
    waiting = _standby_ready()
    assert not _commit_without_entries(owner)
    with tau_admission.open_context(cwd=REPO, env=_env()) as ctx:
        assert ctx._session is waiting
        assert ctx.step(_step(0))
    _until(lambda: not tau_admission._standby._building, "end of the refill")
