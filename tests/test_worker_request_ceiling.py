"""No request to a Tau worker waits without a limit.

A request with no limit of its own gets the worker request ceiling of the node
config. Each fake worker reads its stdin to the end or watches its parent, so it
ends with the test process. Each call that could hang runs under a bound of the
test.
"""
import contextlib
import json
import logging
import os
import select
import signal
import socket
import textwrap
import threading
import time
import types

import pytest
from conftest import needs_pipe_size, needs_worker_fork

import config
import tau_allocator as alloc
import tau_authority as auth
import tau_policy
import tau_proposal
import tau_session
import tau_speculation as spec
from commands import createblock
from errors import ConfigurationError, EvaluatorLost

import test_worker_lost as wl
from test_worker_lost import _accept_headers, enabled_owner  # noqa: F401 - fixtures

CEILING = 0.5
BOUND = 15
RULE = "always ( o13[t]:bv[24] = { #x000002 }:bv[24] )."
SETTING = "TAU_WORKER_REQUEST_CEILING"
# Larger than the buffer of a pipe or of a Unix socket.
BIG = "x" * (1 << 20)

_PRELUDE = '''
    import json, os, socket, struct, sys, tempfile, time
    _HDR = struct.Struct("!I")
    FD = int(os.environ["TAU_WORKER_RESULT_FD"])
    def read():
        head = sys.stdin.buffer.read(_HDR.size)
        if not head or len(head) < _HDR.size: return None
        (n,) = _HDR.unpack(head)
        return json.loads(sys.stdin.buffer.read(n).decode())
    def frame(payload):
        blob = json.dumps(payload).encode()
        return _HDR.pack(len(blob)) + blob
    def write(payload):
        os.write(FD, frame(payload))
    def answer(req, **extra):
        out = {"ok": True, "request_id": req["request_id"], "state_revision": 1}
        out.update(extra)
        write(out)
    def silent():
        while read() is not None:
            pass
        sys.exit(0)
'''

# Answers each request until the op named in SILENT_OP, then answers nothing.
_SILENT_ON = '''
    silent_op = os.environ.get("SILENT_OP", "")
    while True:
        req = read()
        if req is None or req.get("op") == "close": break
        if req["op"] == silent_op: silent()
        if req["op"] == os.environ.get("WRONG_ID_OP"): req["request_id"] += 1
        answer(req, candidate_id=req.get("candidate_id"), outcome="ACCEPTED_CHANGED",
               capture_complete=True, outputs={})
'''

# Reads no request, and ends when its parent ends.
_NEVER_READS = '''
    parent = os.getppid()
    while os.getppid() == parent:
        time.sleep(0.05)
'''


def _worker(tmp_path, body, name="fake_worker.py"):
    path = tmp_path / name
    path.write_text(textwrap.dedent(_PRELUDE) + textwrap.dedent(body))
    return str(path)


def _set_ceiling(monkeypatch, seconds):
    # raising=False: without the setting, the test meets the hang itself.
    monkeypatch.setattr(config, "WORKER_REQUEST_CEILING", seconds, raising=False)


@pytest.fixture
def ceiling(monkeypatch):
    _set_ceiling(monkeypatch, CEILING)
    return CEILING


@pytest.fixture
def spawned(tmp_path, monkeypatch):
    """Each `SpeculationSession` that the code makes runs the `_SILENT_ON` fake
    worker. The list holds them for the checks and the cleanup."""
    real = spec.SpeculationSession
    made = []

    def factory(**kwargs):
        kwargs["worker"] = _worker(tmp_path, _SILENT_ON, name=f"w{len(made)}.py")
        session = real(**kwargs)
        made.append(session)
        return session

    monkeypatch.setattr(spec, "SpeculationSession", factory)
    yield made
    for session in made:
        session.kill()


def _bounded(call, *, cleanup, seconds=BOUND):
    """`call()` on a thread. A call that is still running after `seconds` has no
    limit: `cleanup` disposes the worker, and the test fails."""
    seen = {}

    def run():
        try:
            seen["result"] = call()
        except BaseException as exc:  # noqa: BLE001 - the type is the subject
            seen["exc"] = exc

    started = time.monotonic()
    caller = threading.Thread(target=run, daemon=True)
    caller.start()
    caller.join(seconds)
    if caller.is_alive():
        cleanup()
        caller.join(10)
        pytest.fail(f"the request had no answer and no limit after {seconds}s")
    seen["elapsed"] = time.monotonic() - started
    return seen


def _assert_gone(session):
    assert session._proc.returncode is not None, "the worker process stays"
    assert session._proc.stdin.closed and session._result.closed


def _kill_all(sessions):
    return lambda: [s.kill() for s in list(sessions)]


def _allocation():
    return alloc.Allocator(alloc.MappingSnapshot(epoch="e0", committed={}),
                           width=8, label="proposal")


def _worker_session(tmp_path, body, **kwargs):
    raw = spec.SpeculationSession(worker=_worker(tmp_path, body), **kwargs)
    return raw, tau_session.WorkerSession(raw, allocation=_allocation())


_FORKS_A_CHILD = '''
    while True:
        req = read()
        if req is None or req.get("op") == "close": break
        if req["op"] != "fork":
            answer(req)
            continue
        folder = tempfile.mkdtemp()
        address = os.path.join(folder, "s")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(address)
        listener.listen(1)
        worker = os.getpid()
        pid = os.fork()
        if pid == 0:
            # A test that dies before its connect leaves no child behind.
            listener.settimeout(BOUND)
            conn, _ = listener.accept()
            SERVE
            os._exit(0)
        listener.close()
        answer(req, pid=pid, address=address)
'''.replace("BOUND", str(BOUND))

# Ends with the worker that forked it.
_CHILD_NEVER_READS = "while os.getppid() == worker: time.sleep(0.05)"
# Reads each request to the end of the channel, and answers none.
_FORKS_A_SILENT_CHILD = _FORKS_A_CHILD.replace(
    "SERVE", "while conn.recv(65536): pass")
_FORKS_A_CHILD_THAT_NEVER_READS = _FORKS_A_CHILD.replace("SERVE", _CHILD_NEVER_READS)

KINDS = ["pipe", pytest.param("fork", marks=needs_worker_fork)]


@contextlib.contextmanager
def _opened(tmp_path, kind, body, serve):
    """A session on a worker that runs `body`, or for "fork" a session on a fork
    child that runs `serve`. The loss of a child must not reach its worker."""
    if kind == "pipe":
        s = spec.SpeculationSession(timeout=30, worker=_worker(tmp_path, body))
        try:
            yield s
        finally:
            s.kill()
        return
    raw, parent = _worker_session(
        tmp_path, _FORKS_A_CHILD.replace("SERVE", serve), timeout=30)
    forked = None
    try:
        forked = parent.fork(allocation=_allocation())._spec
        yield forked
        assert raw.state()["ok"], "the loss of the fork reached its parent"
    finally:
        if forked is not None:
            forked.kill()
        raw.kill()


def _assert_closed(session):
    assert session._closed
    if isinstance(session, spec.ForkedSpeculationSession):
        assert session._pidfd is None and session._result.closed
    else:
        _assert_gone(session)


def _assert_the_next_request_fails_at_once(session):
    started = time.monotonic()
    with pytest.raises(spec.WorkerLost, match="session is closed"):
        session.state()
    assert time.monotonic() - started < 1


def _wait_for_a_write_in_flight(session):
    """Until a request holds the lock and its channel takes no more bytes."""
    end = time.monotonic() + BOUND
    while time.monotonic() < end:
        channel = getattr(session, "_sock", None) or session._proc.stdin
        poller = select.poll()
        poller.register(channel, select.POLLOUT)
        if session._lock.locked() and not poller.poll(0):
            return
        time.sleep(0.01)


class _Interrupt(KeyboardInterrupt):
    """What the Ctrl-C of an operator raises, told apart from a real one."""


@contextlib.contextmanager
def _interrupt_when(wait):
    """After `wait()` on a second thread, a signal handler raises `_Interrupt` in
    the main thread."""
    def interrupt(*_):
        raise _Interrupt

    def ring():
        wait()
        # The main thread goes from its last read into its next wait.
        time.sleep(0.2)
        if not done.is_set():
            signal.pthread_kill(main, signal.SIGUSR1)

    assert threading.current_thread() is threading.main_thread()
    main = threading.main_thread().ident
    done = threading.Event()
    old = signal.signal(signal.SIGUSR1, interrupt)
    ringer = threading.Thread(target=ring, daemon=True)
    try:
        ringer.start()
        yield
    finally:
        done.set()
        ringer.join(BOUND + 5)
        signal.signal(signal.SIGUSR1, old)


class _Counted:
    """A result channel that sets `reached` after the read of `size` bytes."""

    def __init__(self, channel, size):
        self._channel, self._left = channel, size
        self.reached = threading.Event()
        if size == 0:
            self.reached.set()

    def read(self, size):
        part = self._channel.read(size)
        self._left -= len(part)
        if self._left <= 0:
            self.reached.set()
        return part

    def __getattr__(self, name):
        return getattr(self._channel, name)


# --- the config value ---------------------------------------------------------

def test_the_ceiling_defaults_to_three_validation_ceilings():
    defaults = config.TimeoutSettings()
    assert defaults.worker_request_ceiling is None
    assert defaults.effective_worker_request_ceiling == 1800 == 3 * defaults.validation_ceiling
    assert config.WORKER_REQUEST_CEILING == 1800


@pytest.mark.parametrize("validation, ceiling", [(100, 1800), (600, 1800), (700, 2100),
                                                 (3600, 10800)])
def test_the_default_ceiling_follows_the_validation_ceiling(validation, ceiling):
    settings = config.TimeoutSettings(validation_ceiling=validation)
    settings.validate()
    assert settings.effective_worker_request_ceiling == ceiling


def test_a_raised_validation_ceiling_alone_raises_the_default_ceiling(monkeypatch):
    monkeypatch.setenv("TAU_VALIDATION_CEILING", "3600")
    try:
        loaded = config.reload_settings(env="test")
        assert loaded.timeouts.effective_worker_request_ceiling == 10800
        assert config.WORKER_REQUEST_CEILING == 10800
    finally:
        monkeypatch.delenv("TAU_VALIDATION_CEILING", raising=False)
        config.reload_settings(env="test")
    assert config.WORKER_REQUEST_CEILING == 1800


def test_a_validation_ceiling_set_in_code_moves_the_default_ceiling():
    loaded = config.load_settings(env="test",
                                  overrides={"timeouts": {"validation_ceiling": 1200}})
    assert loaded.timeouts.effective_worker_request_ceiling == 3600
    loaded = config.load_settings(env="test", overrides={"timeouts": {
        "validation_ceiling": 1200, "worker_request_ceiling": 1200}})
    assert loaded.timeouts.effective_worker_request_ceiling == 1200


def test_an_explicit_ceiling_below_a_raised_validation_ceiling_is_refused(monkeypatch):
    monkeypatch.setenv("TAU_VALIDATION_CEILING", "3600")
    monkeypatch.setenv("TAU_WORKER_REQUEST_CEILING", "1000")
    try:
        with pytest.raises(ConfigurationError) as caught:
            config.reload_settings(env="test")
        assert "TAU_WORKER_REQUEST_CEILING (1000)" in str(caught.value)
        assert "TAU_VALIDATION_CEILING (3600)" in str(caught.value)
    finally:
        monkeypatch.delenv("TAU_VALIDATION_CEILING", raising=False)
        monkeypatch.delenv("TAU_WORKER_REQUEST_CEILING", raising=False)
        config.reload_settings(env="test")


def test_the_ceiling_follows_the_environment(monkeypatch):
    monkeypatch.setenv("TAU_WORKER_REQUEST_CEILING", "900")
    try:
        loaded = config.reload_settings(env="test")
        assert loaded.timeouts.worker_request_ceiling == 900
        assert config.WORKER_REQUEST_CEILING == 900
    finally:
        monkeypatch.delenv("TAU_WORKER_REQUEST_CEILING", raising=False)
        config.reload_settings(env="test")
    assert config.WORKER_REQUEST_CEILING == 1800


@pytest.mark.parametrize("bad", ["abc", "", "1.5"])
def test_a_bad_ceiling_value_names_the_variable(monkeypatch, bad):
    monkeypatch.setenv("TAU_WORKER_REQUEST_CEILING", bad)
    try:
        with pytest.raises(ConfigurationError, match="TAU_WORKER_REQUEST_CEILING"):
            config.reload_settings(env="test")
    finally:
        monkeypatch.delenv("TAU_WORKER_REQUEST_CEILING", raising=False)
        config.reload_settings(env="test")


@pytest.mark.parametrize("value", [0, -5])
def test_the_ceiling_must_be_positive(value):
    with pytest.raises(ConfigurationError, match=SETTING):
        config.TimeoutSettings(worker_request_ceiling=value).validate()


def test_the_refusal_of_another_timeout_names_its_field():
    with pytest.raises(ConfigurationError) as caught:
        config.TimeoutSettings(comm_timeout=0).validate()
    assert str(caught.value) == "Timeout 'comm_timeout' must be greater than zero (got 0)."


def test_the_ceiling_may_not_undercut_the_validation_ceiling(monkeypatch):
    with pytest.raises(ConfigurationError, match=SETTING):
        config.TimeoutSettings(validation_ceiling=600,
                               worker_request_ceiling=599).validate()
    config.TimeoutSettings(validation_ceiling=600, worker_request_ceiling=600).validate()
    monkeypatch.setenv("TAU_WORKER_REQUEST_CEILING", "300")
    try:
        with pytest.raises(ConfigurationError, match=SETTING):
            config.reload_settings(env="test")
    finally:
        monkeypatch.delenv("TAU_WORKER_REQUEST_CEILING", raising=False)
        config.reload_settings(env="test")


# --- the session takes the ceiling --------------------------------------------

def test_a_session_with_no_limit_takes_the_ceiling(tmp_path, ceiling):
    s = spec.SpeculationSession(worker=_worker(tmp_path, "silent()"))
    try:
        assert s._timeout == ceiling
    finally:
        s.kill()


@pytest.mark.parametrize("op", ["init", "revise", "step", "state"])
@pytest.mark.parametrize("timeout", ["unset", None])
def test_a_request_with_no_limit_ends_at_the_ceiling(tmp_path, ceiling, op, timeout):
    s = spec.SpeculationSession(worker=_worker(tmp_path, "silent()"))
    kwargs = {} if timeout == "unset" else {"timeout": timeout}
    call = {
        "init": lambda: s.init(RULE, **kwargs),
        "revise": lambda: s.revise(RULE, "c", **kwargs),
        "step": lambda: s.step({}, **kwargs),
        "state": lambda: s.state(**kwargs),
    }[op]
    seen = _bounded(call, cleanup=s.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    assert f"within {ceiling:g}s ({SETTING})" in str(seen["exc"])
    assert seen["elapsed"] < ceiling + 3
    _assert_gone(s)


@pytest.mark.parametrize("where", ["session", "call"])
def test_a_limit_of_the_caller_names_no_setting(tmp_path, ceiling, where):
    session_limit = 0.3 if where == "session" else None
    s = spec.SpeculationSession(timeout=session_limit, worker=_worker(tmp_path, "silent()"))
    kwargs = {"timeout": 0.3} if where == "call" else {}
    seen = _bounded(lambda: s.state(**kwargs), cleanup=s.kill)
    exc = seen.get("exc")
    assert isinstance(exc, spec.WorkerTimeout), seen
    assert (exc.limit, exc.setting) == (0.3, None)
    assert str(exc) == "worker gave no answer within 0.3s"
    _assert_gone(s)


def test_a_ceiling_timeout_carries_its_limit_and_setting(tmp_path, ceiling):
    s = spec.SpeculationSession(worker=_worker(tmp_path, "silent()"))
    seen = _bounded(s.state, cleanup=s.kill)
    exc = seen.get("exc")
    assert isinstance(exc, spec.WorkerTimeout), seen
    assert (exc.limit, exc.setting) == (ceiling, SETTING)
    _assert_gone(s)


# --- the request write has the same limit -------------------------------------

def test_a_worker_that_never_reads_times_out_on_a_large_request(tmp_path, ceiling):
    s = spec.SpeculationSession(worker=_worker(tmp_path, _NEVER_READS))
    seen = _bounded(lambda: s.init(BIG), cleanup=s.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    assert f"within {ceiling:g}s ({SETTING})" in str(seen["exc"])
    assert seen["elapsed"] < ceiling + 3
    _assert_gone(s)


def test_one_deadline_covers_the_write_and_the_read(tmp_path):
    # The write takes 1.4 s of the 2 s, so the read has 0.6 s, not 2 s.
    s = spec.SpeculationSession(timeout=2.0, worker=_worker(tmp_path, '''
        time.sleep(1.4)
        silent()
    '''))
    seen = _bounded(lambda: s.init(BIG), cleanup=s.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    assert "gave no answer within 2s" in str(seen["exc"])
    assert 1.9 <= seen["elapsed"] < 3.0
    _assert_gone(s)


def test_a_write_that_ends_just_before_the_limit_keeps_the_answer(tmp_path):
    s = spec.SpeculationSession(timeout=2.0, worker=_worker(tmp_path, '''
        time.sleep(1.2)
        while True:
            req = read()
            if req is None or req.get("op") == "close": break
            answer(req)
    '''))
    assert s.init(BIG)["ok"]
    assert s.close() == 0


@pytest.mark.parametrize("kind", KINDS)
def test_a_worker_that_dies_during_the_write_is_lost(tmp_path, kind):
    with _opened(tmp_path, kind, '''
        sys.stdin.buffer.read(1000)
        os._exit(0)
    ''', "conn.recv(1000)") as s:
        seen = _bounded(lambda: s.init(BIG), cleanup=s.kill)
        assert isinstance(seen.get("exc"), spec.WorkerLost), seen
        assert not isinstance(seen["exc"], spec.WorkerTimeout)
        _assert_closed(s)


def test_a_request_that_json_refuses_does_not_lose_the_worker(tmp_path):
    s = spec.SpeculationSession(timeout=10, worker=_worker(tmp_path, _SILENT_ON))
    try:
        with pytest.raises(ValueError, match="integer string conversion"):
            s.step({"1": 10 ** 5000})
        assert s.state()["ok"]
    finally:
        s.kill()


@pytest.mark.parametrize("kind", KINDS)
def test_a_kill_from_another_thread_ends_the_write(tmp_path, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s:
        killer = threading.Timer(0.5, s.kill)
        killer.start()
        seen = _bounded(lambda: s.init(BIG), cleanup=s.kill)
        killer.join()
        assert isinstance(seen.get("exc"), spec.WorkerLost), seen
        assert not isinstance(seen["exc"], spec.WorkerTimeout)
        assert seen["elapsed"] < 5
        _assert_closed(s)


@pytest.mark.parametrize("kind", KINDS)
def test_a_close_ends_a_write_in_flight(tmp_path, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s:
        seen = {}
        writer = threading.Thread(daemon=True, target=lambda: seen.update(
            _bounded(lambda: s.init(BIG), cleanup=s.kill)))
        writer.start()
        _wait_for_a_write_in_flight(s)
        closed = _bounded(lambda: s.close(timeout=1.0), cleanup=s.kill)
        writer.join(BOUND + 10)
        assert "exc" not in closed, closed
        assert closed["elapsed"] < 1.0 + 3
        assert isinstance(seen.get("exc"), spec.WorkerLost), seen
        assert not isinstance(seen["exc"], spec.WorkerTimeout)
        _assert_closed(s)


@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupt_during_the_write_closes_the_session(tmp_path, kind):
    with _opened(tmp_path, kind, _NEVER_READS, _CHILD_NEVER_READS) as s:
        with _interrupt_when(lambda: _wait_for_a_write_in_flight(s)):
            with pytest.raises(_Interrupt):
                s.init(BIG)
        _assert_closed(s)
        _assert_the_next_request_fails_at_once(s)


# 0: the request is sent and no answer came. 2 cuts the header, 40 the body.
@pytest.mark.parametrize("cut", [0, 2, 40])
@pytest.mark.parametrize("kind", KINDS)
def test_an_interrupt_during_the_read_closes_the_session(tmp_path, kind, cut):
    answer = f'frame({{"diagnostics": "x" * 100}})[:{cut}]'
    with _opened(tmp_path, kind, f'''
        read()
        os.write(FD, {answer})
        silent()
    ''', f"conn.recv(65536); conn.sendall({answer}); conn.recv(65536)") as s:
        s._result = counted = _Counted(s._result, cut)
        with _interrupt_when(lambda: counted.reached.wait(BOUND)):
            with pytest.raises(_Interrupt):
                s.state()
        _assert_closed(s)
        _assert_the_next_request_fails_at_once(s)


@pytest.mark.parametrize("end", ["dumps", "loads"])
def test_an_interrupt_outside_the_frames_keeps_the_session(tmp_path, monkeypatch, end):
    """Before the first byte of the request, and after the last byte of the
    answer, the channel is at the start of a frame."""
    def interrupt(*_):
        raise _Interrupt

    s = spec.SpeculationSession(timeout=10, worker=_worker(tmp_path, _SILENT_ON))
    try:
        with monkeypatch.context() as patch:
            patch.setattr(spec, "json", types.SimpleNamespace(
                **{"dumps": json.dumps, "loads": json.loads, end: interrupt}))
            with pytest.raises(_Interrupt):
                s.state()
        assert s.state()["ok"]
    finally:
        s.kill()


@pytest.mark.parametrize("bad", ['b"{{{"', 'b\'{"request_id": 99, "state_revision": 1}\''])
def test_a_protocol_error_keeps_the_session(tmp_path, bad):
    s = spec.SpeculationSession(timeout=10, worker=_worker(tmp_path, f'''
        read()
        os.write(FD, _HDR.pack(len({bad})) + {bad})
        answer(read())
        silent()
    '''))
    try:
        with pytest.raises(spec.SpeculationProtocolError):
            s.state()
        assert s.state()["ok"]
    finally:
        s.kill()


@needs_pipe_size
@pytest.mark.parametrize("extra", [-8, 0, 1])
def test_a_frame_of_the_pipe_size_is_written_whole(tmp_path, extra):
    s = spec.SpeculationSession(timeout=10, worker=_worker(tmp_path, _SILENT_ON))
    try:
        import fcntl
        size = fcntl.fcntl(s._proc.stdin.fileno(), fcntl.F_GETPIPE_SZ)
        overhead = len(spec._HDR.pack(0)) + len(
            '{"op": "init", "spec": "", "request_id": 1}')
        assert s.init("y" * (size - overhead + extra))["ok"]
        assert s.state()["ok"]
    finally:
        s.kill()


def test_a_signal_during_the_write_does_not_break_the_request(tmp_path):
    hits = []
    old = signal.signal(signal.SIGUSR1, lambda *_: hits.append(1))
    s = spec.SpeculationSession(timeout=10, worker=_worker(tmp_path, '''
        time.sleep(0.5)
        while True:
            req = read()
            if req is None or req.get("op") == "close": break
            answer(req)
    '''))
    stop = threading.Event()
    main = threading.main_thread().ident

    def ring():
        while not stop.wait(0.02):
            signal.pthread_kill(main, signal.SIGUSR1)

    ringer = threading.Thread(target=ring, daemon=True)
    try:
        assert threading.current_thread() is threading.main_thread()
        ringer.start()
        assert s.init(BIG)["ok"]
    finally:
        stop.set()
        ringer.join(5)
        signal.signal(signal.SIGUSR1, old)
        s.kill()
    assert hits


def test_two_threads_send_whole_frames(tmp_path):
    s = spec.SpeculationSession(timeout=10, worker=_worker(tmp_path, _SILENT_ON))
    results = []

    def call():
        results.append(s.init(BIG)["ok"])

    callers = [threading.Thread(target=call, daemon=True) for _ in range(2)]
    try:
        for caller in callers:
            caller.start()
        for caller in callers:
            caller.join(BOUND)
        assert results == [True, True]
        assert s.state()["ok"]
    finally:
        s.kill()


def _fill(fd, send):
    """Write until the channel holds no more."""
    with contextlib.suppress(BlockingIOError):
        while True:
            send(fd, b"\0" * 65536)


def test_a_close_waits_no_longer_than_its_timeout_for_a_worker_that_does_not_read(
        tmp_path, ceiling):
    s = spec.SpeculationSession(worker=_worker(tmp_path, _NEVER_READS))
    fd = s._proc.stdin.fileno()
    was = os.get_blocking(fd)
    os.set_blocking(fd, False)
    _fill(fd, os.write)
    os.set_blocking(fd, was)
    seen = _bounded(lambda: s.close(timeout=1.0), cleanup=s.kill)
    assert "exc" not in seen, seen
    assert seen["elapsed"] < 1.0 + 3
    _assert_gone(s)


@pytest.mark.parametrize("cut", ["header", "body"])
def test_a_worker_that_stops_inside_a_frame_times_out(tmp_path, cut):
    s = spec.SpeculationSession(timeout=CEILING, worker=_worker(tmp_path, f'''
        req = read()
        whole = frame({{"ok": True, "request_id": req["request_id"], "state_revision": 1,
                        "diagnostics": "x" * 100}})
        os.write(FD, whole[:2] if "{cut}" == "header" else whole[:40])
        silent()
    '''))
    seen = _bounded(s.state, cleanup=s.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    assert seen["elapsed"] < CEILING + 3
    _assert_gone(s)


def test_a_worker_that_dies_inside_a_frame_is_lost_not_timed_out(tmp_path, ceiling):
    s = spec.SpeculationSession(worker=_worker(tmp_path, '''
        req = read()
        whole = frame({"ok": True, "request_id": req["request_id"], "state_revision": 1})
        os.write(FD, whole[:6])
        os._exit(0)
    '''))
    seen = _bounded(s.state, cleanup=s.kill)
    assert isinstance(seen.get("exc"), spec.WorkerLost), seen
    assert not isinstance(seen["exc"], spec.WorkerTimeout)
    _assert_gone(s)


@pytest.mark.parametrize("sent", [0, 2])
def test_a_worker_that_dies_before_a_whole_header_closed_the_channel(
        tmp_path, ceiling, sent):
    s = spec.SpeculationSession(worker=_worker(tmp_path, f'''
        req = read()
        os.write(FD, frame({{"request_id": req["request_id"]}})[:{sent}])
        os._exit(0)
    '''))
    seen = _bounded(s.state, cleanup=s.kill)
    assert isinstance(seen.get("exc"), spec.WorkerLost), seen
    assert "closed the result channel" in str(seen["exc"])
    _assert_gone(s)


def test_a_frame_in_parts_inside_the_limit_is_read_whole(tmp_path):
    s = spec.SpeculationSession(timeout=3, worker=_worker(tmp_path, '''
        while True:
            req = read()
            if req is None or req.get("op") == "close": break
            whole = frame({"ok": True, "request_id": req["request_id"],
                           "state_revision": 1, "diagnostics": "y" * 300_000})
            for start in range(0, len(whole), 100_000):
                time.sleep(0.2)
                os.write(FD, whole[start:start + 100_000])
    '''))
    try:
        assert len(s.state()["diagnostics"]) == 300_000
        assert len(s.state()["diagnostics"]) == 300_000
    finally:
        s.kill()


def test_an_answer_just_before_the_limit_is_kept(tmp_path):
    s = spec.SpeculationSession(timeout=1.5, worker=_worker(tmp_path, '''
        while True:
            req = read()
            if req is None or req.get("op") == "close": break
            time.sleep(1.0)
            answer(req)
    '''))
    assert s.state()["ok"]
    assert s.close() == 0


def test_a_second_session_after_a_timeout_works(tmp_path, ceiling):
    first = spec.SpeculationSession(worker=_worker(tmp_path, "silent()", name="a.py"))
    seen = _bounded(first.state, cleanup=first.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    _assert_gone(first)
    with pytest.raises(spec.WorkerLost, match="closed"):
        first.state()
    assert first.close() == first._proc.returncode
    second = spec.SpeculationSession(worker=_worker(tmp_path, _SILENT_ON, name="b.py"))
    assert second.state()["ok"]
    assert second.close() == 0


# --- the worker session -------------------------------------------------------

def test_a_step_with_no_request_budget_ends_at_the_ceiling(tmp_path, ceiling):
    raw, session = _worker_session(tmp_path, "silent()")
    assert session.request_budget is None
    seen = _bounded(lambda: session.evaluate({1: "5"}), cleanup=raw.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    assert seen["elapsed"] < ceiling + 3
    _assert_gone(raw)


def test_a_fork_with_no_request_budget_ends_at_the_ceiling(tmp_path, ceiling):
    raw, session = _worker_session(tmp_path, "silent()")
    seen = _bounded(lambda: session.fork(allocation=_allocation()), cleanup=raw.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    _assert_gone(raw)


@needs_worker_fork
def test_a_fork_takes_the_limit_of_its_parent(tmp_path, ceiling):
    raw, session = _worker_session(tmp_path, _FORKS_A_SILENT_CHILD)
    child = None
    try:
        child = session.fork(allocation=_allocation())
        seen = _bounded(lambda: child.evaluate({1: "5"}), cleanup=child.dispose)
        assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
        assert child._spec._timeout == raw._timeout == ceiling
        assert seen["elapsed"] < ceiling + 3
        assert child._spec._pidfd is None and child._spec._result.closed
        assert raw.state()["ok"], "the loss of the fork reached its parent"
    finally:
        if child is not None:
            child.dispose()
        raw.kill()


@needs_worker_fork
def test_a_fork_child_that_never_reads_times_out_on_a_large_request(tmp_path, ceiling):
    raw, session = _worker_session(tmp_path, _FORKS_A_CHILD_THAT_NEVER_READS)
    child = None
    try:
        child = session.fork(allocation=_allocation())
        seen = _bounded(lambda: child._spec.revise(BIG, "c"), cleanup=child.dispose)
        assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
        assert f"within {ceiling:g}s ({SETTING})" in str(seen["exc"])
        assert seen["elapsed"] < ceiling + 3
        assert child._spec._pidfd is None and child._spec._result.closed
        assert raw.state()["ok"], "the loss of the fork reached its parent"
    finally:
        if child is not None:
            child.dispose()
        raw.kill()


@needs_worker_fork
def test_a_fork_close_waits_no_longer_than_its_timeout(tmp_path, ceiling):
    raw, session = _worker_session(tmp_path, _FORKS_A_CHILD_THAT_NEVER_READS)
    forked = None
    pidfd = None
    try:
        forked = session.fork(allocation=_allocation())._spec
        pidfd = os.pidfd_open(forked.pid)
        _fill(forked._sock, lambda sock, data: sock.send(data, socket.MSG_DONTWAIT))
        seen = _bounded(lambda: forked.close(timeout=1.0), cleanup=forked.kill)
        assert "exc" not in seen, seen
        assert seen["elapsed"] < 1.0 + 3
        assert forked._pidfd is None and forked._result.closed
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        assert poller.poll(0), "the fork child still runs after the close"
    finally:
        if forked is not None:
            forked.kill()
        raw.kill()
        if pidfd is not None:
            os.close(pidfd)


@needs_worker_fork
def test_a_write_to_a_closed_fork_session_is_a_lost_worker(tmp_path, ceiling):
    raw, session = _worker_session(tmp_path, _FORKS_A_SILENT_CHILD)
    try:
        forked = session.fork(allocation=_allocation())._spec
        forked.kill()
        with pytest.raises(spec.WorkerLost, match="channel to the fork child is closed"):
            forked._send({"op": "close"}, spec._Deadline(1.0))
        assert raw.state()["ok"]
    finally:
        raw.kill()


def test_a_wait_on_a_bad_channel_is_a_lost_worker_not_a_timeout():
    with pytest.raises(spec.WorkerLost, match="channel unusable") as caught:
        spec._Deadline(1.0).wait(-1, select.POLLIN, "gave no answer")
    assert not isinstance(caught.value, spec.WorkerTimeout)


def test_a_wait_past_the_deadline_names_the_limit_and_its_setting():
    read_end, write_end = os.pipe()
    try:
        deadline = spec._Deadline(0.0, SETTING)
        with pytest.raises(spec.WorkerTimeout) as caught:
            deadline.wait(read_end, select.POLLIN, "gave no answer")
    finally:
        os.close(read_end)
        os.close(write_end)
    assert str(caught.value) == f"worker gave no answer within 0s ({SETTING})"
    assert (caught.value.limit, caught.value.setting) == (0.0, SETTING)


def test_a_request_budget_wins_over_the_ceiling(tmp_path, monkeypatch):
    slow = '''
        while True:
            req = read()
            if req is None or req.get("op") == "close": break
            time.sleep(1.0)
            answer(req, outputs={"o1": "1"})
    '''
    _set_ceiling(monkeypatch, 0.3)
    raw, session = _worker_session(tmp_path, slow)
    session.request_budget = 5
    assert session.evaluate({1: "5"}, target=1) == "1"
    raw.kill()

    _set_ceiling(monkeypatch, 30)
    raw, session = _worker_session(tmp_path, slow)
    session.request_budget = 0.3
    seen = _bounded(lambda: session.evaluate({1: "5"}), cleanup=raw.kill)
    assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
    assert seen["elapsed"] < 3
    _assert_gone(raw)


# --- the genesis commit -------------------------------------------------------

def _genesis(monkeypatch):
    owner = auth.AuthoritativeTauOwner(ready=threading.Event(),
                                       program_baseline="always ( o0[t] = 1 ).")
    monkeypatch.setattr("chain_state.get_tau_restore_plan", lambda **_: [
        {"text": RULE, "persist": False, "label": "r"}])
    return owner


@pytest.mark.parametrize("silent_op", ["init", "revise", "state"])
def test_a_silent_genesis_worker_leaves_the_owner_unavailable(
        temp_database, monkeypatch, ceiling, spawned, silent_op):
    monkeypatch.setenv("SILENT_OP", silent_op)
    owner = _genesis(monkeypatch)
    seen = _bounded(lambda: owner.rebuild_genesis("g" * 64),
                    cleanup=_kill_all(spawned))
    assert isinstance(seen.get("exc"), auth.AuthorityUnavailable), seen
    assert seen["elapsed"] < ceiling + 5
    assert owner.state == auth.UNAVAILABLE
    assert f"no answer within {ceiling:g}s ({SETTING})" in owner.reason
    assert owner.reason.startswith({
        "init": "could not start the genesis worker: ",
        "revise": "the genesis worker was lost: ",
        "state": "the genesis worker could not report its state: ",
    }[silent_op])
    assert "proposal" not in owner.reason
    assert spawned
    for session in spawned:
        _assert_gone(session)
    assert owner.store.latest_block_commit() is None


def test_a_genesis_state_answer_for_another_request_is_no_lost_worker(
        temp_database, monkeypatch, spawned):
    monkeypatch.setenv("WRONG_ID_OP", "state")
    owner = _genesis(monkeypatch)
    seen = _bounded(lambda: owner.rebuild_genesis("g" * 64),
                    cleanup=_kill_all(spawned))
    assert isinstance(seen.get("exc"), auth.AuthorityUnavailable), seen
    assert owner.state == auth.UNAVAILABLE
    assert owner.reason.startswith(
        "the genesis worker could not report its state: response is for request")
    assert "was lost" not in owner.reason
    assert spawned
    for session in spawned:
        _assert_gone(session)
    assert owner.store.latest_block_commit() is None


# --- the policy pool ----------------------------------------------------------

def _stop_pool(ev):
    """Kill each worker that the hung request holds, also the one of its retry.
    `ev.close()` would wait for the lock that the request holds."""
    for _ in range(40):
        if ev._lock.acquire(blocking=False):
            ev._lock.release()
            return
        worker = ev._worker
        if worker is not None:
            worker.kill()
        time.sleep(0.25)


def test_a_policy_request_with_no_limit_ends_at_the_ceiling(tmp_path, ceiling):
    ev = tau_policy.PolicyEvaluator(pool="apply", worker=_worker(tmp_path, "silent()"))
    try:
        for timeout in ("unset", None):
            kwargs = {} if timeout == "unset" else {"timeout": timeout}
            seen = _bounded(lambda: ev.validate("o5[t] = 1", **kwargs),
                            cleanup=lambda: _stop_pool(ev))
            assert isinstance(seen.get("exc"), spec.WorkerTimeout), seen
            assert seen["elapsed"] < 2 * ceiling + 4
    finally:
        _stop_pool(ev)
        ev.close()


# --- what the owners say ------------------------------------------------------

def _ceiling_timeout():
    return spec.WorkerTimeout(f"worker gave no answer within {CEILING:g}s ({SETTING})",
                              limit=CEILING, setting=SETTING)


def test_the_boundary_passes_on_the_limit_and_the_setting():
    proposal = wl._proposal(wl._LostSession(None))
    proposal.open_tx = "T1"
    with pytest.raises(EvaluatorLost) as caught:
        with tau_proposal.boundary(proposal, label="test"):
            raise _ceiling_timeout()
    assert caught.value.timed_out and caught.value.tx_id == "T1"
    assert (caught.value.limit, caught.value.setting) == (CEILING, SETTING)


def _defer(exc, caplog):
    rows = [{"id": 10, "tx_hash": "h0"}]
    with caplog.at_level(logging.WARNING, logger=createblock.logger.name):
        createblock._defer_lost(exc, [{"tx_id": "h0"}], [10], rows)
    deferred = set(createblock._deferred)
    createblock._deferred.clear()
    return deferred


def test_a_ceiling_overrun_outside_a_transaction_names_the_ceiling(caplog):
    exc = EvaluatorLost("x", tx_id=None, timed_out=True, limit=1800, setting=SETTING)
    assert _defer(exc, caplog) == set()
    assert f"outran the 1800s worker request ceiling ({SETTING})" in caplog.text
    assert "mining budget" not in caplog.text


def test_a_ceiling_overrun_in_a_transaction_names_the_ceiling(caplog):
    exc = EvaluatorLost("x", tx_id="h0", timed_out=True, limit=1800, setting=SETTING)
    assert _defer(exc, caplog) == {"h0"}
    assert f"h0 outran the 1800s worker request ceiling ({SETTING})" in caplog.text
    assert "mining budget" not in caplog.text


def test_a_budget_overrun_in_a_transaction_still_names_the_mining_budget(caplog):
    exc = EvaluatorLost("x", tx_id="h0", timed_out=True, limit=config.MINING_BUDGET)
    assert _defer(exc, caplog) == {"h0"}
    assert f"h0 outran the {config.MINING_BUDGET}s mining budget" in caplog.text
    assert "worker request ceiling" not in caplog.text


def _ingest_raising(enabled_owner, caplog, make, tx=None):
    def apply(self, active_view, block, parent, *, session=None, replay_mode=False,
              proposal=None, block_bytes=None):
        if tx is not None:
            proposal.transaction(tx)
        raise make()

    with caplog.at_level(logging.ERROR, logger="chain_state"):
        accepted, _, worker, _ = wl._ingest_with(enabled_owner, apply=apply)
    assert accepted is False
    assert worker.disposed
    return [r.getMessage() for r in caplog.records if "exceeded" in r.getMessage()]


def test_a_ceiling_overrun_in_block_level_work_names_the_ceiling(
        node_state, enabled_owner, caplog):
    lines = _ingest_raising(enabled_owner, caplog, _ceiling_timeout)
    assert len(lines) == 1, caplog.text
    assert (f"a block-level request exceeded the {CEILING:g}s worker request "
            f"ceiling ({SETTING}); not accepted now") in lines[0]
    assert "validation ceiling" not in caplog.text


def test_a_ceiling_overrun_in_a_transaction_names_the_ceiling_not_the_budget(
        node_state, enabled_owner, caplog):
    lines = _ingest_raising(enabled_owner, caplog, _ceiling_timeout, tx="TX1")
    assert len(lines) == 1, caplog.text
    assert (f"transaction TX1 exceeded the {CEILING:g}s worker request ceiling "
            f"({SETTING})") in lines[0]
    assert "validation ceiling" not in caplog.text


def test_a_budget_overrun_in_a_transaction_names_the_validation_ceiling(
        node_state, enabled_owner, caplog):
    def budget_timeout():
        return spec.WorkerTimeout("worker gave no answer within 600s",
                                  limit=config.VALIDATION_CEILING)

    lines = _ingest_raising(enabled_owner, caplog, budget_timeout, tx="TX1")
    assert len(lines) == 1, caplog.text
    expected = f"TX1 exceeded the {config.VALIDATION_CEILING}s validation ceiling"
    assert expected in lines[0]
    assert SETTING not in caplog.text
