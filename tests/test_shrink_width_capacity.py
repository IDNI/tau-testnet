"""A full shrink width grows by a re-exec, and the re-exec carries the new width.

A speculative allocation never persists the id that did not fit, so the intern
table alone would give the fresh process the same full width again.
"""
import os
from types import SimpleNamespace

import pytest

import tau_admission
import tau_manager
import tau_shrink as ts


class _ReExec(BaseException):
    """Stands for os.execv, which never returns to the caller."""


@pytest.fixture
def execv(monkeypatch):
    calls = []

    def _execv(path, argv):
        calls.append(os.environ.get(ts.MIN_WIDTH_ENV))
        raise _ReExec()

    monkeypatch.setattr(tau_manager, "tau_test_mode", False)
    monkeypatch.delenv("TAU_NO_WIDTH_REEXEC", raising=False)
    monkeypatch.delenv(ts.MIN_WIDTH_ENV, raising=False)
    monkeypatch.setattr(os, "execv", _execv)
    yield calls
    # The handler writes os.environ itself, so monkeypatch cannot undo it.
    os.environ.pop(ts.MIN_WIDTH_ENV, None)


def _overflow(required_id=255):
    return ts.ShrinkWidthOverflow("id 255 exceeds bv[8]", required_id=required_id)


def test_the_reexec_carries_the_width_of_the_overflowing_id(execv):
    with pytest.raises(_ReExec):
        tau_manager._handle_width_overflow(_overflow(255))
    assert execv == ["16"]


def test_the_reexec_keeps_a_wider_minimum(execv, monkeypatch):
    monkeypatch.setenv(ts.MIN_WIDTH_ENV, "24")
    with pytest.raises(_ReExec):
        tau_manager._handle_width_overflow(_overflow(255))
    assert execv == ["24"]


def test_an_overflow_without_an_id_sets_no_minimum(execv):
    with pytest.raises(_ReExec):
        tau_manager._handle_width_overflow(_overflow(None))
    assert execv == [None]


# --- admission answers first, then the node re-execs ---

class _Session:
    def __init__(self, exc):
        self.exc = exc

    def apply_rule(self, *a, **k):
        raise self.exc

    def evaluate(self, *a, **k):
        raise self.exc

    def dispose(self):
        pass


@pytest.fixture
def reexec_calls(monkeypatch):
    calls = []

    def _handler(exc):
        calls.append(exc)

    monkeypatch.setattr(tau_manager, "tau_test_mode", False)
    monkeypatch.delenv("TAU_NO_WIDTH_REEXEC", raising=False)
    # The test runs the deferred re-exec itself, before the timer.
    monkeypatch.setattr(tau_manager, "WIDTH_REEXEC_GRACE", 3600.0, raising=False)
    monkeypatch.setattr(tau_manager, "_handle_width_overflow", _handler)
    yield calls
    tau_manager.reset_deferred_width_reexec()


def _context(exc):
    return tau_admission.AdmissionContext(
        _Session(exc), anchor={}, plan=SimpleNamespace(width=8), label="admission",
        deadline=None, release=None)


@pytest.mark.parametrize("call", [
    lambda ctx: ctx.revise("always ( o8[t] = 0 )."),
    lambda ctx: ctx.step({1: "0"}),
], ids=["revise", "step"])
def test_an_admission_overflow_answers_before_the_reexec(reexec_calls, call):
    overflow = _overflow()
    with pytest.raises(tau_admission.WidthStep):
        call(_context(overflow))
    assert reexec_calls == []
    tau_manager.run_deferred_width_reexec()
    assert reexec_calls == [overflow]


def test_another_admission_error_does_not_reexec(reexec_calls):
    with pytest.raises(tau_admission.AdmissionUnavailable) as raised:
        _context(ts.ShrinkUnavailable("db")).step({1: "0"})
    assert not isinstance(raised.value, tau_admission.WidthStep)
    tau_manager.run_deferred_width_reexec()
    assert reexec_calls == []


def test_one_width_step_reexecs_one_time(reexec_calls):
    first, second = _overflow(255), _overflow(256)
    tau_manager.defer_width_reexec(first)
    tau_manager.defer_width_reexec(second)
    tau_manager.run_deferred_width_reexec()
    tau_manager.run_deferred_width_reexec()
    assert reexec_calls == [first]


def test_the_timer_reexecs_when_no_transport_does(reexec_calls, monkeypatch):
    import threading
    fired = threading.Event()

    def _handler(exc):
        reexec_calls.append(exc)
        fired.set()

    monkeypatch.setattr(tau_manager, "_handle_width_overflow", _handler)
    monkeypatch.setattr(tau_manager, "WIDTH_REEXEC_GRACE", 0.01)
    overflow = _overflow()
    tau_manager.defer_width_reexec(overflow)
    assert fired.wait(5.0)
    assert reexec_calls == [overflow]


def test_a_disabled_reexec_defers_nothing(reexec_calls, monkeypatch):
    monkeypatch.setattr(tau_manager, "tau_test_mode", True)
    tau_manager.defer_width_reexec(_overflow())
    tau_manager.run_deferred_width_reexec()
    assert reexec_calls == []


def _defer_in_another_thread(overflow):
    import threading
    other = threading.Thread(target=tau_manager.defer_width_reexec, args=(overflow,))
    other.start()
    other.join(5)


def test_a_late_owner_restarts_the_timer(reexec_calls, monkeypatch):
    import time
    monkeypatch.setattr(tau_manager, "WIDTH_REEXEC_GRACE", 1.0)
    first = _overflow()
    tau_manager.defer_width_reexec(first)
    time.sleep(0.5)
    _defer_in_another_thread(_overflow(256))
    time.sleep(0.75)
    # The first deadline is gone. The late owner still has its own grace.
    assert reexec_calls == []
    deadline = time.monotonic() + 5
    while not reexec_calls and time.monotonic() < deadline:
        time.sleep(0.01)
    assert reexec_calls == [first]


def test_a_second_overflow_of_one_request_keeps_the_timer(reexec_calls):
    tau_manager.defer_width_reexec(_overflow())
    timer = tau_manager._deferred_width_timer
    tau_manager.defer_width_reexec(_overflow(256))
    assert tau_manager._deferred_width_timer is timer
    assert not timer.finished.is_set()


def test_a_replaced_timer_does_not_reexec(reexec_calls):
    tau_manager.defer_width_reexec(_overflow())
    replaced = tau_manager._deferred_width_timer
    _defer_in_another_thread(_overflow(256))
    assert tau_manager._deferred_width_timer is not replaced
    assert replaced.finished.is_set()
    tau_manager._run_deferred(replaced)
    assert reexec_calls == []
    tau_manager.run_deferred_width_reexec()
    assert len(reexec_calls) == 1


def test_the_reexec_stops_its_timer(reexec_calls):
    tau_manager.defer_width_reexec(_overflow())
    timer = tau_manager._deferred_width_timer
    tau_manager.run_deferred_width_reexec()
    assert timer.finished.is_set()
    assert tau_manager._deferred_width_timer is None


def test_the_reset_stops_the_timer_without_a_reexec(reexec_calls):
    tau_manager.defer_width_reexec(_overflow())
    timer = tau_manager._deferred_width_timer
    tau_manager.reset_deferred_width_reexec()
    assert timer.finished.is_set()
    tau_manager.run_deferred_width_reexec()
    assert reexec_calls == []


def test_the_standby_disposes_its_session_on_a_width_step(reexec_calls, monkeypatch):
    import tau_authority
    import tau_reconstruction

    anchor = {"journal_head": "h", "journal_sequence": 1, "epoch": 0, "plan_json": "{}"}
    store = SimpleNamespace(committed_anchor=lambda rows=False: dict(anchor))
    monkeypatch.setattr(tau_authority, "owner", lambda: SimpleNamespace(store=store))

    def _plan(**_):
        raise _overflow()

    monkeypatch.setattr(tau_reconstruction, "plan_representation", _plan)
    session = SimpleNamespace(disposed=0)
    session.dispose = lambda: setattr(session, "disposed", session.disposed + 1)
    standby = tau_admission._Standby()
    standby.enabled = True
    standby._ready = (tau_admission._anchor_key(anchor), session, anchor,
                      SimpleNamespace(interned=frozenset({4})))

    with pytest.raises(tau_admission.WidthStep):
        standby.take(candidate_rules=["always ( o8[t] = 0 )."])
    assert session.disposed == 1


def test_the_standby_disposes_a_stale_session(monkeypatch):
    import tau_authority

    store = SimpleNamespace(committed_anchor=lambda rows=False: {"journal_head": "new"})
    monkeypatch.setattr(tau_authority, "owner", lambda: SimpleNamespace(store=store))
    session = SimpleNamespace(disposed=0)

    def _dispose():
        session.disposed += 1
        raise RuntimeError("the worker is already gone")

    session.dispose = _dispose
    standby = tau_admission._Standby()
    standby.enabled = True
    standby._ready = (("old", 1, 0), session, {}, SimpleNamespace(interned=frozenset()))

    assert standby.take() is None
    assert session.disposed == 1


def test_the_standby_keeps_a_usable_session(monkeypatch):
    import tau_authority
    import tau_reconstruction

    anchor = {"journal_head": "h", "journal_sequence": 1, "epoch": 0, "plan_json": "{}"}
    store = SimpleNamespace(committed_anchor=lambda rows=False: dict(anchor))
    monkeypatch.setattr(tau_authority, "owner", lambda: SimpleNamespace(store=store))
    monkeypatch.setattr(tau_reconstruction, "plan_representation",
                        lambda **_: SimpleNamespace(plain=frozenset()))
    session = SimpleNamespace(disposed=0)
    session.dispose = lambda: setattr(session, "disposed", session.disposed + 1)
    plan = SimpleNamespace(interned=frozenset({4}))
    standby = tau_admission._Standby()
    standby.enabled = True
    standby._ready = (tau_admission._anchor_key(anchor), session, anchor, plan)

    assert standby.take(candidate_rules=["always ( o8[t] = 0 )."]) == (session, anchor, plan)
    assert session.disposed == 0
