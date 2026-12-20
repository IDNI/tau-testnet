"""After an error, the owner of the Tau worker reports its true state, and no
worker stays open.

The owner tests use the fake session of the disposal tests. The `kill()` tests
use a real fork child, as the close tests do.
"""
import os
import threading
import types

import pytest

import chain_state
import tau_authority as auth
import tau_commit
import tau_proposal
import tau_reconstruction
import tau_session
import tau_speculation as spec
import tau_staging

from test_session_disposal import (
    GENESIS, _alarm, _once, _raiser, _same_error, _Session, _spawns, _units, _watched)
from test_worker_request_ceiling import (
    _CHILD_NEVER_READS, _NEVER_READS, RULE, _Interrupt, _opened)

ERRORS = [OSError("no descriptor"), _Interrupt()]
ERROR_IDS = ["error", "interrupt"]


@pytest.fixture
def owner(temp_database, monkeypatch):
    monkeypatch.setattr(chain_state, "_application_rules_state", "")
    made = auth.AuthoritativeTauOwner(ready=threading.Event(),
                                      program_baseline="always ( o0[t] = 1 ).")
    _units(monkeypatch, [{"text": RULE, "persist": True, "label": "r"}])
    return made


def _served(owner):
    """`owner` serves a fake session that it can lend: the committed journal is
    empty, and the descriptor names its empty head."""
    session = _Session()
    session.plan = tau_reconstruction.plan_representation()
    owner._serve(session, tau_reconstruction.ReconstructionDescriptor(
        journal_head_hash=None))
    owner._ready.set()
    return session


def _prepared_for(worker):
    return types.SimpleNamespace(
        worker=worker, execution_id="e", journal_final_head=None,
        allocator_final_digest="d", representation_plan_id="p", native_build_id="b")


def _assert_out_of_service(owner, error):
    assert owner.state == auth.UNAVAILABLE
    assert repr(error) in owner.reason
    assert not owner._ready.is_set()
    with pytest.raises(auth.AuthorityUnavailable):
        owner.current()


def _next_block_serves(owner, monkeypatch):
    """The next block: a proposal on a worker of its own, then its promotion."""
    worker = _Session()
    _spawns(monkeypatch, worker)
    proposal = owner.build_proposal(label="next")
    assert proposal.session is worker
    owner.promote(proposal, _prepared_for(worker))
    assert owner.current() is worker and owner._ready.is_set()
    assert worker.disposals == 0


# --- an error between the old and the new served worker -----------------------

@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_a_promotion_that_cannot_serve_says_so(owner, monkeypatch, error):
    old, new = _served(owner), _Session()
    proposal = types.SimpleNamespace(release=lambda: new)
    with monkeypatch.context() as patch:
        patch.setattr(owner, "_descriptor_from", _raiser(error))
        _same_error(error, lambda: owner.promote(proposal, _prepared_for(new)))
    assert (old.disposals, new.disposals) == (1, 1)
    _assert_out_of_service(owner, error)
    _next_block_serves(owner, monkeypatch)


@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_a_reconstruction_that_cannot_serve_says_so(owner, monkeypatch, error):
    old, new = _served(owner), _Session()
    _spawns(monkeypatch, new)
    with monkeypatch.context() as patch:
        patch.setattr(tau_reconstruction, "native_build_id", _raiser(error))
        _same_error(error, owner.reconstruct_from_committed)
    assert (old.disposals, new.disposals) == (1, 1)
    _assert_out_of_service(owner, error)

    # A restart reconstructs again and serves.
    again = _Session()
    _spawns(monkeypatch, again)
    restarted = auth.AuthoritativeTauOwner(ready=threading.Event(),
                                           program_baseline="always ( o0[t] = 1 ).")
    assert restarted.reconstruct_from_committed() is again
    assert restarted.current() is again and restarted._ready.is_set()


@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_a_genesis_that_cannot_serve_says_so(owner, monkeypatch, error):
    old, new = _served(owner), _Session()
    _spawns(monkeypatch, new)
    monkeypatch.setattr(chain_state, "commit_state_to_db", lambda *a, **k: None)
    with monkeypatch.context() as patch:
        patch.setattr(tau_reconstruction, "native_build_id", _raiser(error))
        _same_error(error, lambda: owner.initialize(genesis_hash=GENESIS))
    assert (old.disposals, new.disposals) == (1, 1)
    _assert_out_of_service(owner, error)

    # A full rebuild replays from genesis on an owner of its own.
    again = _Session()
    _spawns(monkeypatch, again)
    replay = owner.for_replay(tau_staging.StagedStore())
    assert replay.rebuild_genesis(GENESIS) is again
    assert owner.state == auth.UNAVAILABLE and not owner._ready.is_set()
    owner.adopt(replay)
    assert owner.current() is again and owner._ready.is_set()


@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_a_replay_whose_worker_cannot_serve_says_so(owner, monkeypatch, error):
    old, new = _served(owner), _Session()
    replay = owner.for_replay(store=object())
    replay._serve(new)
    with monkeypatch.context() as patch:
        patch.setattr(owner, "_serve", _raiser(error))
        _same_error(error, lambda: owner.adopt(replay))
    assert (old.disposals, new.disposals) == (1, 1)
    _assert_out_of_service(owner, error)
    _next_block_serves(owner, monkeypatch)


def test_an_error_on_a_replay_owner_keeps_the_served_worker(owner, monkeypatch):
    served, error = _served(owner), OSError("no descriptor")
    replay = owner.for_replay(tau_staging.StagedStore())
    own, new = _Session(), _Session()
    replay._serve(own)
    monkeypatch.setattr(replay, "_descriptor_from", _raiser(error))
    _same_error(error, lambda: replay.promote(
        types.SimpleNamespace(release=lambda: new), _prepared_for(new)))
    replay.dispose()
    assert (own.disposals, new.disposals) == (1, 1)
    assert owner.current() is served and served.disposals == 0
    assert owner._ready.is_set()


def test_a_switch_to_a_replay_owner_ends_ready(owner):
    old, new = _served(owner), _Session()
    auth.reset(owner)
    try:
        replay = owner.for_replay(store=object())
        replay._serve(new)
        auth.switch_to(replay)
        assert auth.owner().current() is new and new.disposals == 0
        assert replay._ready is owner._ready and replay._ready.is_set()
        assert owner.state == auth.UNINITIALIZED and old.disposals == 1
    finally:
        auth.reset(None)


def test_an_error_before_the_old_worker_is_replaced_keeps_it(owner, monkeypatch):
    old = _served(owner)
    error = spec.SpeculationProtocolError("the answer is for request 9")
    _spawns(monkeypatch, _Session(apply_rule=error))
    _same_error(error, lambda: owner.initialize(genesis_hash=GENESIS))
    assert owner.current() is old and old.disposals == 0 and owner._ready.is_set()


def test_a_failed_reconstruction_of_an_owner_with_no_worker_stays_uninitialized(
        owner, monkeypatch):
    error = OSError("no descriptor")
    _spawns(monkeypatch, _Session())
    monkeypatch.setattr(tau_reconstruction, "native_build_id", _raiser(error))
    _same_error(error, owner.reconstruct_from_committed)
    assert owner.state == auth.UNINITIALIZED and not owner._ready.is_set()


def test_a_fault_in_the_state_change_does_not_hide_the_error(owner, monkeypatch):
    error = OSError("no descriptor")
    _served(owner)
    monkeypatch.setattr(owner, "_descriptor_from", _raiser(error))
    monkeypatch.setattr(owner, "mark_unavailable", _raiser(RuntimeError("no state")))
    new = _Session()
    _same_error(error, lambda: owner.promote(
        types.SimpleNamespace(release=lambda: new), _prepared_for(new)))
    assert new.disposals == 1


# --- an error or an interrupt in the state change -----------------------------

def _fail_the_build(owner, patch, error):
    patch.setattr(tau_proposal, "ProposalContext", _raiser(error))
    return owner.build_proposal


def _fail_the_promotion(owner, patch, error, worker=None):
    worker = worker or _Session()
    patch.setattr(owner, "_descriptor_from", _raiser(error))
    proposal = types.SimpleNamespace(release=lambda: worker)
    return lambda: owner.promote(proposal, _prepared_for(worker)), worker


@pytest.mark.parametrize("step", ["_out_of_service_after", "mark_unavailable"])
def test_an_interrupt_in_the_state_change_ends_the_lent_worker(
        owner, monkeypatch, step):
    lent, error, interrupt = _served(owner), OSError("no context"), _Interrupt()
    with monkeypatch.context() as patch:
        build = _fail_the_build(owner, patch, error)
        patch.setattr(owner, step, _once(interrupt, getattr(owner, step)))
        _same_error(interrupt, build)
    assert lent.disposals == 1
    _assert_out_of_service(owner, error)
    _next_block_serves(owner, monkeypatch)


@pytest.mark.parametrize("step", ["_out_of_service_after", "mark_unavailable"])
def test_an_interrupt_in_the_state_change_ends_the_served_and_the_new_worker(
        owner, monkeypatch, step):
    old, error, interrupt = _served(owner), OSError("no descriptor"), _Interrupt()
    with monkeypatch.context() as patch:
        promote, new = _fail_the_promotion(owner, patch, error)
        patch.setattr(owner, step, _once(interrupt, getattr(owner, step)))
        _same_error(interrupt, promote)
    assert (old.disposals, new.disposals) == (1, 1)
    _assert_out_of_service(owner, error)
    _next_block_serves(owner, monkeypatch)


def test_an_interrupt_in_each_state_change_leaves_no_worker_open(owner, monkeypatch):
    lent, interrupt = _served(owner), _Interrupt()
    with monkeypatch.context() as patch:
        build = _fail_the_build(owner, patch, OSError("no context"))
        patch.setattr(owner, "mark_unavailable", _raiser(interrupt))
        _same_error(interrupt, build)
    assert lent.disposals == 1

    old = _served(owner)
    with monkeypatch.context() as patch:
        promote, new = _fail_the_promotion(owner, patch, OSError("no descriptor"))
        patch.setattr(owner, "mark_unavailable", _raiser(interrupt))
        _same_error(interrupt, promote)
    assert (old.disposals, new.disposals) == (1, 1)
    _next_block_serves(owner, monkeypatch)


def test_a_fault_in_the_state_change_ends_the_lent_worker(owner, monkeypatch):
    lent, error = _served(owner), OSError("no context")
    build = _fail_the_build(owner, monkeypatch, error)
    monkeypatch.setattr(owner, "mark_unavailable", _raiser(RuntimeError("no state")))
    _same_error(error, build)
    assert lent.disposals == 1


def test_a_worker_that_nothing_lends_ends_while_another_thread_holds_the_lock(
        owner, monkeypatch):
    """The test thread holds the owner lock, as a long replay does."""
    old, own, ended, seen = _served(owner), _Session(), threading.Event(), []
    own.dispose = ended.set
    error = RuntimeError("no context")
    _spawns(monkeypatch, own)
    _fail_the_build(owner, monkeypatch, error)

    def build():
        try:
            owner.build_proposal(lend=False)
        except RuntimeError as exc:
            seen.append(exc)

    failing = threading.Thread(target=build, daemon=True)
    with owner._lock:
        failing.start()
        ended_under_the_lock = ended.wait(5)
        failing.join(5)
        still_waits = failing.is_alive()
    failing.join(5)
    assert ended_under_the_lock and not still_waits
    assert seen == [error] and owner.current() is old


@pytest.mark.parametrize("end", ["build", "promotion", "mismatch", "reset"])
def test_the_owner_reports_no_loan_while_the_lent_worker_ends(owner, monkeypatch, end):
    worker, states = _served(owner), []
    error = OSError("no service")
    if end == "build":
        call = _fail_the_build(owner, monkeypatch, error)
    else:
        proposal = owner.build_proposal(label="borrower")
        if end == "reset":
            worker = _Session()
            _spawns(monkeypatch, worker)
            proposal.reset([])
        prepared = _prepared_for(_Session() if end == "mismatch" else worker)
        monkeypatch.setattr(owner, "_descriptor_from", _raiser(error))
        call = lambda: owner.promote(proposal, prepared)  # noqa: E731
    worker.dispose = lambda: states.append(owner.state)
    with pytest.raises((OSError, tau_commit.PreparedCommitMismatch)):
        call()
    assert states == [auth.UNAVAILABLE]


# --- the dispose of the owner -------------------------------------------------

@pytest.mark.parametrize("error", [None, RuntimeError("no dispose")],
                         ids=["dispose", "dispose-raises"])
def test_a_disposed_owner_is_not_ready(owner, monkeypatch, error):
    session, ready = _served(owner), []

    def dispose():
        ready.append(owner._ready.is_set())
        if error is not None:
            raise error

    session.dispose = dispose
    owner.dispose()
    assert ready == [False]
    assert owner.state == auth.UNINITIALIZED and not owner._ready.is_set()

    # A second dispose has no session to end.
    owner.dispose()
    assert ready == [False] and not owner._ready.is_set()
    _next_block_serves(owner, monkeypatch)


def test_a_disposed_owner_with_no_readiness_event_is_uninitialized():
    owner = auth.AuthoritativeTauOwner()
    owner.dispose()
    assert owner.state == auth.UNINITIALIZED and not owner.active


# --- a lent worker that ends --------------------------------------------------

@pytest.mark.parametrize("dispose", [None, RuntimeError("no dispose")],
                         ids=["dispose", "dispose-raises"])
@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_a_lent_worker_that_a_failed_build_ends_says_so(
        owner, monkeypatch, error, dispose):
    lent = _served(owner)
    if dispose is not None:
        lent.fail["dispose"] = dispose
    with monkeypatch.context() as patch:
        patch.setattr(tau_proposal, "ProposalContext", _raiser(error))
        _same_error(error, owner.build_proposal)
    assert lent.disposals == 1
    _assert_out_of_service(owner, error)
    _next_block_serves(owner, monkeypatch)


def test_two_failed_builds_keep_the_first_reason(owner, monkeypatch):
    first, second = RuntimeError("first"), RuntimeError("second")
    _served(owner)
    _spawns(monkeypatch, _Session())
    with monkeypatch.context() as patch:
        patch.setattr(tau_proposal, "ProposalContext", _raiser(first))
        _same_error(first, owner.build_proposal)
        patch.setattr(tau_proposal, "ProposalContext", _raiser(second))
        _same_error(second, owner.build_proposal)
    _assert_out_of_service(owner, first)
    _next_block_serves(owner, monkeypatch)


@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_a_failed_promotion_of_the_lent_worker_says_so(owner, monkeypatch, error):
    lent = _served(owner)
    proposal = owner.build_proposal(label="borrower")
    assert owner.state == auth.LENT and proposal.session is lent
    with monkeypatch.context() as patch:
        patch.setattr(owner, "_descriptor_from", _raiser(error))
        _same_error(error, lambda: owner.promote(proposal, _prepared_for(lent)))
    assert lent.disposals == 1
    _assert_out_of_service(owner, error)
    _next_block_serves(owner, monkeypatch)


@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_a_failed_promotion_of_a_borrower_after_its_reset_says_so(
        owner, monkeypatch, error):
    """The borrower gives back a worker of its own, not the lent one."""
    lent = _served(owner)
    proposal = owner.build_proposal(label="borrower")
    fresh = _Session()
    _spawns(monkeypatch, fresh)
    proposal.reset([])
    with monkeypatch.context() as patch:
        patch.setattr(owner, "_descriptor_from", _raiser(error))
        _same_error(error, lambda: owner.promote(proposal, _prepared_for(fresh)))
    assert (lent.disposals, fresh.disposals) == (1, 1)
    _assert_out_of_service(owner, error)
    _next_block_serves(owner, monkeypatch)


def test_a_mismatched_promotion_of_the_lent_worker_says_so(owner):
    lent = _served(owner)
    proposal = owner.build_proposal(label="borrower")
    with pytest.raises(tau_commit.PreparedCommitMismatch) as caught:
        owner.promote(proposal, _prepared_for(_Session()))
    assert lent.disposals == 1
    _assert_out_of_service(owner, caught.value)


def test_a_failed_proposal_of_its_own_keeps_a_live_loan(owner, monkeypatch):
    lent = _served(owner)
    borrower = owner.build_proposal(label="borrower")
    own = _Session()
    _spawns(monkeypatch, own)
    error = RuntimeError("no context")
    with monkeypatch.context() as patch:
        patch.setattr(tau_proposal, "ProposalContext", _raiser(error))
        _same_error(error, lambda: owner.build_proposal(label="other"))
    assert own.disposals == 1 and lent.disposals == 0
    assert owner.state == auth.LENT and borrower.session is lent

    # A failed promotion of another worker keeps the loan too.
    other = _Session()
    with pytest.raises(tau_commit.PreparedCommitMismatch):
        owner.promote(types.SimpleNamespace(release=lambda: other),
                      _prepared_for(_Session()))
    assert other.disposals == 1 and owner.state == auth.LENT

    # The borrower promotes its worker.
    owner.promote(borrower, _prepared_for(lent))
    assert owner.current() is lent and lent.disposals == 0


def test_a_lent_worker_that_its_proposal_replaced_is_still_a_loan(owner, monkeypatch):
    """The proposal holds a live worker after its reset."""
    lent = _served(owner)
    borrower = owner.build_proposal(label="borrower")
    fresh = _Session()
    _spawns(monkeypatch, fresh)
    borrower.reset([])
    assert lent.disposals == 1 and borrower.session is fresh
    error = RuntimeError("no context")
    _spawns(monkeypatch, _Session())
    with monkeypatch.context() as patch:
        patch.setattr(tau_proposal, "ProposalContext", _raiser(error))
        _same_error(error, lambda: owner.build_proposal(label="other"))
    assert owner.state == auth.LENT
    owner.promote(borrower, _prepared_for(fresh))
    assert owner.current() is fresh


# --- the reset of a proposal --------------------------------------------------

def _proposal(owner, monkeypatch):
    first = _Session()
    _spawns(monkeypatch, first)
    proposal = owner.build_proposal()
    return proposal, first


@pytest.mark.parametrize("fail", [
    {"apply_rule": spec.SpeculationProtocolError("the answer is for request 9")},
    {"apply_rule": _Interrupt()},
    {"apply_rule": spec.WorkerLost("gone")},
    {"last_receipt": RuntimeError("no receipt")},
    {"apply_rule": RuntimeError("no apply"), "dispose": RuntimeError("no dispose")},
], ids=["error", "interrupt", "lost", "receipt", "dispose-raises"])
def test_a_reset_that_fails_ends_its_new_worker(owner, monkeypatch, fail):
    proposal, first = _proposal(owner, monkeypatch)
    plan, entries = proposal.plan, len(proposal.journal)
    error = next(iter(fail.values()))
    fresh = _Session(**fail)
    _spawns(monkeypatch, fresh)
    _same_error(error, lambda: proposal.reset([{"text": RULE, "persist": True}]))
    assert fresh.disposals == 1
    assert proposal.session is first and first.disposals == 0
    assert proposal.plan is plan and len(proposal.journal) == entries

    # The next reset of the same proposal works.
    again = _Session()
    _spawns(monkeypatch, again)
    proposal.reset([{"text": RULE, "persist": True}])
    assert proposal.session is again and first.disposals == 1


def test_a_reset_with_a_refused_unit_ends_its_new_worker_one_time(owner, monkeypatch):
    proposal, first = _proposal(owner, monkeypatch)
    fresh = _Session(refuse=True)
    _spawns(monkeypatch, fresh)
    with pytest.raises(tau_proposal.ProposalPoisoned, match="REFUSED"):
        proposal.reset([{"text": RULE, "persist": True}])
    assert fresh.disposals == 1 and proposal.session is first


def test_a_reset_whose_worker_does_not_start_keeps_the_old_worker(owner, monkeypatch):
    proposal, first = _proposal(owner, monkeypatch)
    error = spec.WorkerLost("no start")
    monkeypatch.setattr(tau_session.WorkerSession, "spawn",
                        classmethod(_raiser(error)))
    _same_error(error, lambda: proposal.reset([{"text": RULE, "persist": True}]))
    assert proposal.session is first and first.disposals == 0


@pytest.mark.parametrize("dispose", [None, RuntimeError("no dispose")],
                         ids=["dispose", "dispose-raises"])
@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
@pytest.mark.parametrize("step", ["bind", "record"])
def test_a_reset_that_fails_after_the_swap_ends_the_old_worker(
        owner, monkeypatch, step, error, dispose):
    proposal, first = _proposal(owner, monkeypatch)
    if dispose is not None:
        first.fail["dispose"] = dispose
    fresh = _Session()
    _spawns(monkeypatch, fresh)
    holder, name = ((proposal, "_bind_session") if step == "bind"
                    else (proposal.journal, "record"))
    monkeypatch.setattr(holder, name, _raiser(error))
    _same_error(error, lambda: proposal.reset([{"text": RULE, "persist": True}]))
    assert first.disposals == 1
    assert proposal.session is fresh and fresh.disposals == 0

    # The proposal holds the new worker, so its dispose ends it.
    proposal.dispose()
    assert (first.disposals, fresh.disposals) == (1, 1)


# --- the promotion of the commit owner ----------------------------------------

class _Prepared:
    """A prepared commit whose `worker` raises `error` on its read."""

    def __init__(self, error):
        self._error = error

    @property
    def worker(self):
        raise self._error


def test_a_mismatched_promotion_of_the_commit_owner_ends_the_released_worker():
    old, released = _Session(), _Session()
    owner = tau_commit.EvaluatorOwner(old)
    with pytest.raises(tau_commit.PreparedCommitMismatch):
        owner.promote(types.SimpleNamespace(release=lambda: released),
                      types.SimpleNamespace(worker=_Session()))
    assert released.disposals == 1
    assert owner.session is old and old.disposals == 0


@pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
def test_an_error_in_the_promotion_of_the_commit_owner_ends_the_released_worker(error):
    old, released = _Session(), _Session(dispose=RuntimeError("no dispose"))
    owner = tau_commit.EvaluatorOwner(old)
    _same_error(error, lambda: owner.promote(
        types.SimpleNamespace(release=lambda: released), _Prepared(error)))
    assert released.disposals == 1 and owner.session is old


# --- the kill of a fork child -------------------------------------------------

def test_an_interrupt_after_the_close_of_the_pidfd_leaves_no_number(
        tmp_path, monkeypatch):
    """The patched close keeps the number open, so no other file can get it."""
    with _opened(tmp_path, "fork", _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        number, real, closes = s._pidfd, os.close, []

        def close(fd):
            if fd != number:
                return real(fd)
            closes.append(fd)
            raise _Interrupt()

        with monkeypatch.context() as patch:
            patch.setattr(os, "close", close)
            with _alarm(), pytest.raises(_Interrupt):
                s.kill()
            assert s._pidfd is None, "the field keeps a closed number"
            with _alarm():
                assert s.kill() is None
        real(number)
        assert closes == [number] and gone()
        assert s._sock.fileno() == -1 and not s._lock.locked()


def test_an_interrupt_while_the_kill_waits_frees_the_channels(tmp_path, monkeypatch):
    with _opened(tmp_path, "fork", _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone:
        monkeypatch.setattr(s, "_wait", _once(_Interrupt(), s._wait))
        with _alarm(), pytest.raises(_Interrupt):
            s.kill()
        assert gone(), "the fork child stays"
        assert s._closed and s._result.closed
        assert s._sock.fileno() == -1 and s._pidfd is None
        monkeypatch.undo()
        with _alarm():
            assert s.kill() is None
        assert s._pidfd is None and s._sock.fileno() == -1


def test_a_second_kill_after_a_kill_does_nothing(tmp_path):
    with _opened(tmp_path, "fork", _NEVER_READS, _CHILD_NEVER_READS) as s, \
            _watched(s) as gone, _alarm():
        s.kill()
        assert gone()
        assert s.kill() is None
        assert s._pidfd is None and s._result.closed
