"""A Tau worker that nothing serves ends, whatever error leaves it behind.

The owner tests use a fake session that counts its disposals. The `close()` tests
use real child processes. Each child ends with the test process, and each call
runs in the main thread under an alarm, because an interrupt reaches only it.
"""
import contextlib
import os
import select
import signal
import threading
import types

import pytest

import chain_state
import db
import tau_authority as auth
import tau_commit
import tau_journal as tj
import tau_proposal
import tau_reconstruction
import tau_session
import tau_speculation as spec

from conftest import needs_worker_fork
from test_worker_request_ceiling import (
    _CHILD_NEVER_READS, _NEVER_READS, _SILENT_ON, BIG, BOUND, KINDS, RULE, _bounded,
    _Interrupt, _interrupt_when, _opened, _wait_for_a_write_in_flight)

GENESIS = "g" * 64


class _Session:
    """What the owner uses of a `WorkerSession`. `fail` maps the name of a step to
    the error that the step raises."""

    def __init__(self, **fail):
        self.fail = fail
        self.disposals = 0
        self.journal = None
        self.allocation = None
        self.plan = None
        self.last_outcome = {"outputs": {}, "outcome": "ACCEPTED_CHANGED"}
        self._spec = types.SimpleNamespace(state=self._state)

    def _step(self, name):
        if name in self.fail:
            raise self.fail[name]

    def apply_rule(self, text, *, target=0, record=True, accumulate=True):
        self._step("apply_rule")
        if record:
            self.journal.record(tj.REVISION, phase=tj.PHASE_SPECULATIVE,
                                rule_text=text, target=target,
                                outcome="ACCEPTED_CHANGED", accumulate=accumulate)

    def last_receipt(self):
        self._step("last_receipt")
        return {"accepted": not self.fail.get("refuse"), "outcome": "REFUSED"}

    def _state(self):
        self._step("state")
        return {"spec_revision": 1, "time_point": 2, "session_healthy": True}

    def dispose(self):
        self.disposals += 1
        self._step("dispose")


@pytest.fixture
def owner(temp_database, monkeypatch):
    monkeypatch.setattr(chain_state, "_application_rules_state", "")
    made = auth.AuthoritativeTauOwner(ready=threading.Event(),
                                      program_baseline="always ( o0[t] = 1 ).")
    _units(monkeypatch, [{"text": RULE, "persist": True, "label": "r"}])
    return made


def _units(monkeypatch, units):
    monkeypatch.setattr(chain_state, "get_tau_restore_plan", lambda **_: units)


def _spawns(monkeypatch, *sessions):
    """`WorkerSession.spawn` gives these sessions, in this order."""
    left = list(sessions)
    monkeypatch.setattr(tau_session.WorkerSession, "spawn",
                        classmethod(lambda cls, *a, **k: left.pop(0)))


def _raiser(error):
    def call(*_args, **_kwargs):
        raise error
    return call


def _same_error(error, call):
    """`call()` raises `error` itself, so its class and its text are the old ones."""
    with pytest.raises(type(error)) as caught:
        call()
    assert caught.value is error


def _nothing_written():
    return (db.latest_block_commit() is None
            and not db.committed_journal_entries()
            and not db.get_chain_state_value("full_tau_spec", ""))


# --- the genesis commit -------------------------------------------------------

@pytest.mark.parametrize("step, error", [
    ("apply_rule", spec.SpeculationProtocolError("the answer is for request 9")),
    ("apply_rule", _Interrupt()),
    ("last_receipt", RuntimeError("no receipt")),
    ("state", _Interrupt()),
], ids=["apply", "apply-interrupt", "receipt", "state-interrupt"])
def test_a_genesis_error_before_the_first_write_ends_the_worker(
        owner, monkeypatch, step, error):
    session = _Session(**{step: error})
    _spawns(monkeypatch, session)
    _same_error(error, lambda: owner.rebuild_genesis(GENESIS))
    assert session.disposals == 1
    assert _nothing_written()
    assert not owner.active


def test_a_genesis_state_read_that_raises_another_error_ends_the_worker(
        owner, monkeypatch):
    error = MemoryError("the state does not fit")
    session = _Session()
    _spawns(monkeypatch, session)
    monkeypatch.setattr(tau_commit, "_worker_state", _raiser(error))
    _same_error(error, lambda: owner.rebuild_genesis(GENESIS))
    assert session.disposals == 1
    assert _nothing_written()


@pytest.mark.parametrize("where, name", [
    (chain_state, "save_effective_tau_spec"),
    (chain_state, "commit_state_to_db"),
    (db, "commit_prepared_block"),
])
@pytest.mark.parametrize("error", [OSError("disk full"), _Interrupt()],
                         ids=["error", "interrupt"])
def test_a_genesis_write_that_raises_ends_the_worker(
        owner, monkeypatch, where, name, error):
    session = _Session()
    _spawns(monkeypatch, session)
    if name != "commit_state_to_db":
        monkeypatch.setattr(chain_state, "commit_state_to_db", lambda *a, **k: None)
    monkeypatch.setattr(where, name, _raiser(error))
    _same_error(error, lambda: owner.initialize(genesis_hash=GENESIS))
    assert session.disposals == 1
    assert db.latest_block_commit() is None and not db.committed_journal_entries()


@pytest.mark.parametrize("fail, reason", [
    ({"apply_rule": spec.WorkerLost("gone")}, "the genesis worker was lost: gone"),
    ({"refuse": True}, "genesis rule r was not accepted: REFUSED"),
    ({"state": spec.WorkerLost("gone")},
     "the genesis worker could not report its state: gone"),
], ids=["lost", "refused", "state"])
def test_a_reported_genesis_fault_ends_the_worker_one_time(
        owner, monkeypatch, fail, reason):
    session = _Session(**fail)
    _spawns(monkeypatch, session)
    with pytest.raises(auth.AuthorityUnavailable) as caught:
        owner.rebuild_genesis(GENESIS)
    assert str(caught.value) == owner.reason == reason
    assert owner.state == auth.UNAVAILABLE
    assert session.disposals == 1
    assert _nothing_written()


@pytest.mark.parametrize("second", [RuntimeError("no dispose"), spec.WorkerLost("gone")],
                         ids=["error", "lost"])
def test_a_dispose_that_raises_does_not_hide_the_genesis_error(
        owner, monkeypatch, second):
    error = spec.SpeculationProtocolError("the answer is for request 9")
    session = _Session(apply_rule=error, dispose=second)
    _spawns(monkeypatch, session)
    _same_error(error, lambda: owner.rebuild_genesis(GENESIS))
    assert session.disposals == 1


@pytest.mark.parametrize("units", [[], [{"text": RULE, "persist": False, "label": "r"}]],
                         ids=["no-rule", "one-rule"])
def test_a_good_genesis_serves_its_worker(owner, monkeypatch, units):
    _units(monkeypatch, units)
    session = _Session()
    _spawns(monkeypatch, session)
    assert owner.rebuild_genesis(GENESIS) is session
    assert owner.current() is session
    assert session.disposals == 0
    assert len(db.committed_journal_entries()) == len(units)


def test_a_good_genesis_ends_the_session_that_it_replaces(owner, monkeypatch):
    old, new = _Session(), _Session()
    owner._serve(old)
    _spawns(monkeypatch, new)
    owner.rebuild_genesis(GENESIS)
    assert owner.current() is new
    assert (old.disposals, new.disposals) == (1, 0)


def test_an_interrupt_while_the_old_session_ends_keeps_the_new_one(owner, monkeypatch):
    error = _Interrupt()
    old, new = _Session(dispose=error), _Session()
    owner._serve(old)
    _spawns(monkeypatch, new)
    _same_error(error, lambda: owner.rebuild_genesis(GENESIS))
    assert owner.current() is new and new.disposals == 0


def test_an_error_after_the_durable_genesis_ends_both_workers(owner, monkeypatch):
    error = OSError("the build id is gone")
    old, new = _Session(), _Session()
    owner._serve(old)
    _spawns(monkeypatch, new)
    with monkeypatch.context() as patch:
        patch.setattr(tau_reconstruction, "native_build_id", _raiser(error))
        _same_error(error, lambda: owner.rebuild_genesis(GENESIS))
    assert (old.disposals, new.disposals) == (1, 1)
    assert not owner.active
    assert db.latest_block_commit()["tip"] == GENESIS

    # The next start finds the durable genesis and serves it.
    again = _Session()
    _spawns(monkeypatch, again)
    monkeypatch.setattr(tj, "compare", lambda *a, **k: None)
    db.set_chain_state_value("canonical_head_hash", GENESIS)
    restarted = auth.AuthoritativeTauOwner(ready=threading.Event(),
                                           program_baseline="always ( o0[t] = 1 ).")
    restarted.initialize(genesis_hash=GENESIS)
    assert restarted.current() is again and again.disposals == 0


# --- the other places that get a session --------------------------------------

def test_a_reconstruction_that_cannot_serve_ends_both_workers(owner, monkeypatch):
    error = OSError("the build id is gone")
    old, new = _Session(), _Session()
    owner._serve(old)
    _spawns(monkeypatch, new)
    monkeypatch.setattr(tau_reconstruction, "native_build_id", _raiser(error))
    _same_error(error, owner.reconstruct_from_committed)
    assert (old.disposals, new.disposals) == (1, 1)
    assert not owner.active


def _prepared(session):
    proposal = types.SimpleNamespace(release=lambda: session)
    return proposal, types.SimpleNamespace(
        worker=session, execution_id="e", journal_final_head=None,
        allocator_final_digest="d", representation_plan_id="p", native_build_id="b")


def test_a_promotion_of_another_worker_ends_the_released_one(owner):
    old, released = _Session(), _Session()
    owner._serve(old)
    proposal, prepared = _prepared(released)
    prepared.worker = _Session()
    with pytest.raises(tau_commit.PreparedCommitMismatch, match="different evaluator"):
        owner.promote(proposal, prepared)
    assert released.disposals == 1
    assert owner.current() is old and old.disposals == 0


def test_a_promotion_that_cannot_serve_ends_both_workers(owner, monkeypatch):
    error = OSError("no descriptor")
    old, new = _Session(), _Session()
    owner._serve(old)
    monkeypatch.setattr(owner, "_descriptor_from", _raiser(error))
    _same_error(error, lambda: owner.promote(*_prepared(new)))
    assert (old.disposals, new.disposals) == (1, 1)


def test_a_promotion_of_the_served_worker_keeps_it(owner):
    session = _Session()
    owner._serve(session)
    owner.promote(*_prepared(session))
    assert owner.current() is session and session.disposals == 0


def test_a_promotion_of_the_served_worker_that_cannot_serve_ends_it(owner, monkeypatch):
    """It ends as the replaced worker and as the worker that nothing serves."""
    error = OSError("no descriptor")
    session = _Session()
    owner._serve(session)
    monkeypatch.setattr(owner, "_descriptor_from", _raiser(error))
    _same_error(error, lambda: owner.promote(*_prepared(session)))
    assert session.disposals == 2
    assert owner._session is None and not owner.active


def _replayed(owner, session):
    replay = owner.for_replay(store=object())
    replay._serve(session)
    return replay


def test_the_worker_of_a_replay_replaces_the_served_one(owner):
    old, new = _Session(), _Session()
    owner._serve(old)
    replay = _replayed(owner, new)
    owner.adopt(replay)
    replay.dispose()
    assert owner.current() is new
    assert (old.disposals, new.disposals) == (1, 0)


@pytest.mark.parametrize("error", [OSError("no service"), _Interrupt()],
                         ids=["error", "interrupt"])
def test_a_replay_whose_worker_cannot_serve_ends_both_workers(owner, monkeypatch, error):
    old, new = _Session(), _Session()
    owner._serve(old)
    replay = _replayed(owner, new)
    monkeypatch.setattr(owner, "_serve", _raiser(error))
    _same_error(error, lambda: owner.adopt(replay))
    replay.dispose()
    assert (old.disposals, new.disposals) == (1, 1)
    assert not owner.active


def test_a_worker_whose_spawn_hook_raises_ends(owner, monkeypatch):
    first, hooked = _Session(), _Session()
    _spawns(monkeypatch, first, hooked)
    proposal = owner.build_proposal()
    error = _Interrupt()
    _same_error(error, lambda: proposal._respawn(proposal.plan, on_spawn=_raiser(error)))
    assert hooked.disposals == 1
    assert first.disposals == 0


@pytest.mark.parametrize("lent", [False, True], ids=["spawned", "lent"])
def test_a_proposal_that_cannot_be_built_ends_its_worker(owner, monkeypatch, lent):
    session = _Session()
    _spawns(monkeypatch, session)
    if lent:
        session.plan = tau_reconstruction.plan_representation()
        owner._serve(session, tau_reconstruction.ReconstructionDescriptor(
            journal_head_hash=None))
    error = RuntimeError("no context")
    monkeypatch.setattr(tau_proposal, "ProposalContext", _raiser(error))
    _same_error(error, owner.build_proposal)
    assert session.disposals == 1
    assert not owner.active


def test_a_rebuild_whose_replay_fails_ends_its_worker(owner, monkeypatch):
    error = spec.WorkerLost("gone")
    first, again = _Session(), _Session(apply_rule=error, dispose=RuntimeError("no"))
    _spawns(monkeypatch, first, again)
    proposal = owner.build_proposal()
    proposal.journal.record(tj.REVISION, phase=tj.PHASE_SPECULATIVE, rule_text=RULE)
    _same_error(error, lambda: proposal._rebuild(proposal.journal, proposal.plan))
    assert again.disposals == 1


# --- close() of a session -----------------------------------------------------

@contextlib.contextmanager
def _alarm(seconds=BOUND):
    """A call in the main thread that hangs fails here."""
    def ring(*_):
        raise TimeoutError(f"no end after {seconds}s")

    old = signal.signal(signal.SIGALRM, ring)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


@contextlib.contextmanager
def _watched(session):
    """A callable that tells whether the worker of `session` is gone. It reads a
    pidfd of its own, so it does not trust the session. Each test that uses it
    has the mark `needs_worker_fork`, also for the pipe worker."""
    pid = session.pid if hasattr(session, "pid") else session._proc.pid
    fd = os.pidfd_open(pid)
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    try:
        yield lambda: bool(poller.poll(2000))
    finally:
        os.close(fd)


def _once(error, real):
    """`real`, but its first call raises `error`."""
    left = [error]

    def call(*args, **kwargs):
        if left:
            raise left.pop()
        return real(*args, **kwargs)
    return call


def _assert_ended(session, gone):
    assert gone(), "the worker process stays"
    assert session._closed and session._result.closed
    if isinstance(session, spec.ForkedSpeculationSession):
        assert session._sock.fileno() == -1 and session._pidfd is None
    else:
        assert session._proc.stdin.closed and session._proc.returncode is not None
    assert not session._lock.locked()


def _fill(session):
    """Fill the request channel, so that the close frame has to wait."""
    with contextlib.suppress(BlockingIOError):
        while True:
            if isinstance(session, spec.ForkedSpeculationSession):
                session._sock.setblocking(False)
                session._sock.send(b"\0" * 65536)
            else:
                os.write(session._proc.stdin.fileno(), b"\0" * 65536)


def _interrupted_close(session, interrupt):
    with _alarm(), interrupt, pytest.raises(_Interrupt):
        session.close(timeout=10)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupt_while_the_close_frame_waits_ends_the_worker(tmp_path, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        _fill(s)
        _interrupted_close(s, _interrupt_when(lambda: _wait_for_a_write_in_flight(s)))
        _assert_ended(s, gone)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupt_while_the_request_channel_closes_ends_the_worker(
        tmp_path, monkeypatch, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        monkeypatch.setattr(s, "_close_request", _once(_Interrupt(), s._close_request))
        _interrupted_close(s, contextlib.nullcontext())
        _assert_ended(s, gone)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupt_while_the_close_waits_for_the_exit_ends_the_worker(
        tmp_path, monkeypatch, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        waits = threading.Event()
        holder, name = (s, "_wait") if kind == "fork" else (s._proc, "wait")
        real = getattr(holder, name)

        def wait(*args, **kwargs):
            waits.set()
            return real(*args, **kwargs)

        monkeypatch.setattr(holder, name, wait)
        _interrupted_close(s, _interrupt_when(lambda: waits.wait(BOUND)))
        _assert_ended(s, gone)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupt_while_the_channels_are_freed_frees_them(
        tmp_path, monkeypatch, kind):
    """The worker exits by itself here, so only the channels are left."""
    with _opened(tmp_path, kind, _SILENT_ON, "conn.recv(65536)") as s, \
            _watched(s) as gone:
        monkeypatch.setattr(s, "_release_result", _once(_Interrupt(), s._release_result))
        _interrupted_close(s, contextlib.nullcontext())
        _assert_ended(s, gone)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_a_second_close_after_an_interrupt_returns(tmp_path, monkeypatch, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        monkeypatch.setattr(s, "_send_close", _raiser(_Interrupt()))
        _interrupted_close(s, contextlib.nullcontext())
        monkeypatch.undo()
        with _alarm():
            s.close(timeout=1.0)
        _assert_ended(s, gone)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupted_close_of_a_dead_worker_frees_the_channels(
        tmp_path, monkeypatch, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        if kind == "fork":
            signal.pidfd_send_signal(s._pidfd, signal.SIGKILL)
        else:
            s._proc.kill()
        assert gone()
        monkeypatch.setattr(s, "_close_request", _once(_Interrupt(), s._close_request))
        _interrupted_close(s, contextlib.nullcontext())
        _assert_ended(s, gone)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupted_close_ends_a_request_of_another_thread(
        tmp_path, monkeypatch, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        seen = {}
        writer = threading.Thread(daemon=True, target=lambda: seen.update(
            _bounded(lambda: s.init(BIG), cleanup=s.kill)))
        writer.start()
        _wait_for_a_write_in_flight(s)
        monkeypatch.setattr(s, "_close_request", _once(_Interrupt(), s._close_request))
        _interrupted_close(s, contextlib.nullcontext())
        writer.join(BOUND + 10)
        assert isinstance(seen.get("exc"), spec.WorkerLost), seen
        _assert_ended(s, gone)


@needs_worker_fork
@pytest.mark.parametrize("kind", KINDS)
def test_two_disposals_of_a_served_worker_that_cannot_serve_end_it(
        owner, tmp_path, monkeypatch, caplog, kind):
    """The promotion above, on a real worker: the second kill finds it ended."""
    error = OSError("no descriptor")
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        kills, real_kill = [], s.kill

        def kill():
            try:
                result = real_kill()
            except BaseException as exc:
                kills.append(exc)
                raise
            kills.append("ok")
            return result

        monkeypatch.setattr(s, "kill", kill)
        session = tau_session.WorkerSession(s)
        owner._serve(session)
        monkeypatch.setattr(owner, "_descriptor_from", _raiser(error))
        with _alarm():
            _same_error(error, lambda: owner.promote(*_prepared(session)))
        assert kills == ["ok", "ok"]
        assert "could not dispose" not in caplog.text
        assert owner._session is None
        _assert_ended(s, gone)
