"""Real engine: a fork of a warm worker answers as a fresh worker with the same replay."""
import os
import threading

import pytest
from conftest import needs_worker_fork
from stream_text import ref


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


native = pytest.mark.skipif(not _native_available(), reason="native tau module not built")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "a1" * 48
OTHER = "b2" * 48
RULES = [
    "always ( " + ref("block.proposer_key") + " = { #x" + KEY + " }:bv[384]"
    " -> " + ref("policy") + " = { #x000001 }:bv[24] ).",
    f"always ( {ref('custom_fee')} = {ref('transfer.amount', at='t-1')} ).",
]
REFUSED = {1: "5", 13: "#x1" + "0" * 96}
ACCEPTED = {1: "7", 13: "{ #x" + KEY + " }:bv[384]"}


def _env(**extra):
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    env.update(extra)
    return env


def _router():
    with open(os.path.join(REPO, "genesis.tau")) as fh:
        return f"always ( {fh.read().strip()} )."


def _alloc():
    import tau_allocator
    return tau_allocator.Allocator(tau_allocator.MappingSnapshot(epoch="fork"), width=8,
                                   label="fork")


def _warm(steps=30, **env):
    import tau_reconstruction
    import tau_session

    session = tau_session.WorkerSession.spawn(
        _router(), cwd=REPO, env=_env(**env),
        plan=tau_reconstruction.RepresentationPlan.no_shrink(8), allocation=_alloc())
    for rule in RULES:
        session.apply_rule(rule)
        assert session.last_receipt()["accepted"], rule
    for i in range(steps):
        value = KEY if i % 2 == 0 else OTHER
        session.evaluate({1: str(1 + i), 13: "{ #x" + value + " }:bv[384]"}, multi=True)
    return session


def _answers(session):
    """The refused step, then the accepted step: a refusal advances nothing."""
    import tau_session

    out = []
    for inputs in (REFUSED, ACCEPTED):
        try:
            out.append(("ok", session.evaluate(dict(inputs), multi=True, record=False)))
        except tau_session.StepRefused as exc:
            errors = [ln for ln in exc.diagnostics.splitlines() if "rror" in ln]
            out.append(("refused", errors[:1]))
    return out


def _head(session):
    state = session._spec.state()
    return state["time_point"], state["spec_revision"]


def _gone(pid):
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split(")")[-1].split()[0] == "Z"
    except FileNotFoundError:
        return True


@pytest.fixture
def warm(temp_database):
    session = _warm()
    yield session
    session.dispose()


@native
@needs_worker_fork
def test_a_fork_answers_as_a_fresh_worker_with_the_same_replay(warm):
    fresh = _warm()
    try:
        expected = _answers(fresh)
    finally:
        fresh.dispose()
    child = warm.fork(allocation=_alloc())
    try:
        got = _answers(child)
    finally:
        child.dispose()
    assert [kind for kind, _ in expected] == ["refused", "ok"]
    assert expected[0][1], "the refusal names no error"
    assert got == expected


@native
@needs_worker_fork
def test_the_parent_stays_at_its_head_and_forks_again(warm):
    import tau_speculation

    head = _head(warm)
    first = warm.fork(allocation=_alloc())
    try:
        answers = _answers(first)
        assert _head(first) > head
        with pytest.raises(tau_speculation.SpeculationError, match="does not fork"):
            first._spec.fork()
    finally:
        first.dispose()
    assert _head(warm) == head
    second = warm.fork(allocation=_alloc())
    try:
        assert _answers(second) == answers
    finally:
        second.dispose()
    assert _head(warm) == head


@native
@needs_worker_fork
def test_dispose_of_a_child_kills_only_the_child(warm):
    import tau_speculation

    head = _head(warm)
    child = warm.fork(allocation=_alloc())
    pid = child._spec.pid
    assert not _gone(pid)
    assert not os.path.exists(os.path.dirname(child._spec.address))
    child.dispose()
    assert _gone(pid)
    assert child._spec._pidfd is None
    child._spec.kill()
    with pytest.raises(tau_speculation.WorkerLost):
        child.evaluate(dict(ACCEPTED), multi=True, record=False)
    assert _head(warm) == head
    # The parent reaps its child when it serves the next request.
    assert not os.path.exists(f"/proc/{pid}")
    closed = warm.fork(allocation=_alloc())
    assert _answers(closed)[1][0] == "ok"
    closed._spec.close()
    assert _gone(closed._spec.pid)
    closed._spec.close()


@native
@needs_worker_fork
def test_a_child_that_dies_is_lost_and_the_parent_still_serves(warm):
    import signal

    import tau_speculation

    head = _head(warm)
    child = warm.fork(allocation=_alloc())
    os.kill(child._spec.pid, signal.SIGKILL)
    assert child._spec._wait(5)
    with pytest.raises(tau_speculation.WorkerLost, match="closed its channel"):
        child.evaluate(dict(ACCEPTED), multi=True, record=False)
    assert _head(warm) == head
    again = warm.fork(allocation=_alloc())
    try:
        assert _answers(again)[1][0] == "ok"
    finally:
        again.dispose()


@native
@needs_worker_fork
def test_a_fork_child_holds_no_channel_of_its_parent(warm):
    parent = warm._spec
    pipes = {f"pipe:[{os.fstat(f.fileno()).st_ino}]"
             for f in (parent._proc.stdin, parent._result)}
    child = warm.fork(allocation=_alloc())
    try:
        _head(child)  # the child answers only after its accept
        folder = f"/proc/{child._spec.pid}/fd"
        held = {os.readlink(os.path.join(folder, fd)) for fd in os.listdir(folder)}
        assert not pipes & held
    finally:
        child.dispose()


@native
@needs_worker_fork
def test_a_worker_refuses_a_fork_over_its_child_limit(warm):
    import tau_speculation
    import tau_speculation_worker

    children = [warm.fork(allocation=_alloc())
                for _ in range(tau_speculation_worker.MAX_FORK_CHILDREN)]
    try:
        with pytest.raises(tau_speculation.SpeculationError, match="children still run"):
            warm.fork(allocation=_alloc())
    finally:
        for child in children:
            child.dispose()
    warm.fork(allocation=_alloc()).dispose()


@native
def test_a_worker_with_no_interpreter_refuses_to_fork():
    import tau_speculation

    session = tau_speculation.SpeculationSession(cwd=REPO, env=_env())
    try:
        with pytest.raises(tau_speculation.SpeculationError, match="session unusable"):
            session.fork()
    finally:
        session.kill()


@native
@needs_worker_fork
def test_a_fork_that_cannot_open_its_socket_is_refused(temp_database, tmp_path):
    import tau_speculation

    deep = tmp_path / ("d" * 120)
    deep.mkdir()
    session = _warm(steps=0, TMPDIR=str(deep))
    try:
        head = _head(session)
        with pytest.raises(tau_speculation.SpeculationError, match="no fork"):
            session.fork(allocation=_alloc())
        assert _head(session) == head
    finally:
        session.dispose()


@needs_worker_fork
def test_a_child_session_for_a_gone_process_is_lost(tmp_path):
    import subprocess

    import tau_speculation

    proc = subprocess.Popen(["true"])
    proc.wait()
    with pytest.raises(tau_speculation.WorkerLost, match="is gone"):
        tau_speculation.ForkedSpeculationSession(pid=proc.pid,
                                                 address=str(tmp_path / "none"))


@needs_worker_fork
def test_a_child_session_that_cannot_connect_kills_the_child(tmp_path):
    import subprocess

    import tau_speculation

    proc = subprocess.Popen(["sleep", "60"])
    try:
        with pytest.raises(tau_speculation.WorkerLost, match="no connection"):
            tau_speculation.ForkedSpeculationSession(
                pid=proc.pid, address=str(tmp_path / "socket" / "none"))
        assert proc.wait(timeout=5) == -9
    finally:
        proc.kill()
        proc.wait()


@needs_worker_fork
def test_a_failed_connect_removes_the_socket_folder(tmp_path):
    import subprocess

    import tau_speculation

    folder = tmp_path / "tau-fork-test"
    folder.mkdir()
    proc = subprocess.Popen(["sleep", "60"])
    try:
        with pytest.raises(tau_speculation.WorkerLost, match="no connection"):
            tau_speculation.ForkedSpeculationSession(pid=proc.pid,
                                                     address=str(folder / "child"))
        assert not folder.exists()
    finally:
        proc.kill()
        proc.wait()


@needs_worker_fork
def test_a_worker_with_a_second_thread_refuses_to_fork():
    import tau_speculation_worker

    stop = threading.Event()
    thread = threading.Thread(target=stop.wait)
    thread.start()
    try:
        body = tau_speculation_worker._fork(None, tau_speculation_worker._Children(), ())
    finally:
        stop.set()
        thread.join()
    assert body["ok"] is False
    assert "threads" in body["error"]
