"""The advisory evaluator owns its worker under one lock.

The header check and the miner eligibility query share one evaluator from
different threads. A check of the worker, its use and a dispose must not
interleave. No engine needed: the worker is a fake session.
"""
import threading

import pytest

import tau_advisory
import tau_authority
import tau_speculation

OK = {"ok": True, "outputs": {"o5": "1", "o6": "1", "o7": "1"}}
JOIN = 10.0
# Long enough for an unlocked second thread to reach the worker.
RACE_WINDOW = 0.5


class _Session:
    """A worker that fails a request after its kill, as the real one does."""

    def __init__(self, made, on_init=None):
        self.killed = False
        self.steps = 0
        self._on_init = on_init
        made.append(self)

    def init(self, text, **kwargs):
        if self._on_init is not None:
            self._on_init(self)
        return {"ok": True}

    def revise(self, text, candidate_id="", **kwargs):
        return tau_speculation.RevisionReceipt({"outcome": "ACCEPTED_CHANGED"})

    def step(self, inputs, **kwargs):
        if self.killed:
            raise tau_speculation.WorkerLost("session is closed")
        self.steps += 1
        return OK

    def kill(self):
        self.killed = True


class _Made(list):
    """The sessions in the order of their start, and a hook for the next init."""

    hooks: dict


@pytest.fixture
def made(monkeypatch):
    sessions = _Made()
    sessions.hooks = {}

    def factory(**kwargs):
        return _Session(sessions, sessions.hooks.pop("on_init", None))

    monkeypatch.setattr(tau_speculation, "SpeculationSession", factory)
    monkeypatch.setattr(tau_authority, "program_baseline", lambda: "always ( o6[t] = 1 ).")
    return sessions


CALLS = [
    ("evaluate", "_ensure", ("spec", {}, 5), "1"),
    ("evaluate_many", "_ensure", ("spec", {}, (5,)), {5: "1"}),
    ("evaluate_consensus", "_ensure_consensus", ("rules", {}, (6, 7)), {6: "1", 7: "1"}),
]


def _start(target):
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    return thread


@pytest.mark.parametrize("call,_ensure,args,answer", CALLS)
def test_two_first_uses_build_one_worker(made, call, _ensure, args, answer):
    """Two threads that both find no worker must not both build one: the
    worker that loses the race is never killed."""
    ev = tau_advisory.AdvisoryEvaluator()
    first_in_init = threading.Event()
    release = threading.Event()

    def hold_first(_session):
        first_in_init.set()
        release.wait(JOIN)

    made.hooks["on_init"] = hold_first
    answers = []
    first = _start(lambda: answers.append(getattr(ev, call)(*args)))
    assert first_in_init.wait(JOIN)
    second = _start(lambda: answers.append(getattr(ev, call)(*args)))
    second.join(RACE_WINDOW)
    release.set()
    first.join(JOIN)
    second.join(JOIN)
    assert not first.is_alive() and not second.is_alive()

    leaked = [s for s in made if not s.killed and s is not ev._session]
    assert leaked == []
    assert len(made) == 1
    assert answers == [answer, answer]
    ev.dispose()
    assert all(s.killed for s in made)


@pytest.mark.parametrize("call,ensure,args,answer", CALLS)
def test_a_dispose_waits_for_the_use_of_a_checked_worker(made, monkeypatch,
                                                         call, ensure, args, answer):
    """A dispose between the check and the use of the worker killed it under
    the caller, so a healthy worker gave no answer."""
    ev = tau_advisory.AdvisoryEvaluator()
    checked = threading.Event()
    release = threading.Event()
    real_ensure = getattr(ev, ensure)

    def ensure_then_hold(*a):
        session = real_ensure(*a)
        checked.set()
        release.wait(JOIN)
        return session

    monkeypatch.setattr(ev, ensure, ensure_then_hold)
    answers = []
    user = _start(lambda: answers.append(getattr(ev, call)(*args)))
    assert checked.wait(JOIN)
    disposer = _start(ev.dispose)
    disposer.join(RACE_WINDOW)
    release.set()
    user.join(JOIN)
    disposer.join(JOIN)
    assert not user.is_alive() and not disposer.is_alive()

    assert answers == [answer]
    assert len(made) == 1 and made[0].steps == 1
    assert made[0].killed and ev._session is None


def test_two_first_calls_get_one_module_evaluator(monkeypatch):
    """Two threads that both find no module evaluator must not both make one:
    each evaluator owns its own worker."""
    monkeypatch.setattr(tau_advisory, "_evaluator", None)
    made = []
    first_in_init = threading.Event()
    release = threading.Event()
    real_init = tau_advisory.AdvisoryEvaluator.__init__

    def init_then_hold(self, **kwargs):
        real_init(self, **kwargs)
        made.append(self)
        if len(made) == 1:
            first_in_init.set()
            release.wait(JOIN)

    monkeypatch.setattr(tau_advisory.AdvisoryEvaluator, "__init__", init_then_hold)
    got = []
    first = _start(lambda: got.append(tau_advisory.evaluator()))
    assert first_in_init.wait(JOIN)
    second = _start(lambda: got.append(tau_advisory.evaluator()))
    second.join(RACE_WINDOW)
    release.set()
    first.join(JOIN)
    second.join(JOIN)
    assert not first.is_alive() and not second.is_alive()

    assert len(made) == 1
    assert got == [made[0], made[0]]
    assert tau_advisory._evaluator is made[0]


def test_reset_disposes_outside_the_module_lock(monkeypatch):
    disposed = []

    class _Old:
        def dispose(self):
            disposed.append(tau_advisory._evaluator_lock.locked())

    monkeypatch.setattr(tau_advisory, "_evaluator", _Old())
    tau_advisory.reset()
    assert disposed == [False]
    assert tau_advisory._evaluator is None


@pytest.mark.parametrize("call,_ensure,args,answer", CALLS)
def test_ensure_use_dispose_in_one_thread(made, call, _ensure, args, answer):
    ev = tau_advisory.AdvisoryEvaluator()
    assert getattr(ev, call)(*args) == answer
    assert getattr(ev, call)(*args) == answer
    assert len(made) == 1 and made[0].steps == 2
    ev.dispose()
    assert made[0].killed and ev._session is None
    assert getattr(ev, call)(*args) == answer
    assert len(made) == 2 and not made[1].killed
    ev.dispose()
    assert made[1].killed
