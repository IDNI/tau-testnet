"""Client for the speculative Tau evaluator (see tau_speculation_worker.py).

Two lifecycles, deliberately distinct (C1):

* **one-shot validation** -- a worker that answers once and must then EXIT 0. A
  success message followed by a crash is not success.
* **persistent session** -- a worker that stays alive to serve later requests. Its
  success condition is a valid per-request receipt with matching identities and an
  operational session; requiring process exit per response would make a session
  impossible.

Responses are read from a dedicated fd, so native chatter on stdout can never be
parsed as an authoritative result. Every response must carry back the request id
and a state revision that has not gone backwards.
"""
from __future__ import annotations

import json
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

_HDR = struct.Struct("!I")

# A per-call `timeout` left unset, or None, takes the deadline of the session.
_SESSION_DEFAULT = object()

CEILING_SETTING = "TAU_WORKER_REQUEST_CEILING"


def _session_limit(timeout):
    """The limit of a session and the setting that gave it: `timeout` with no
    setting, or for None the worker request ceiling of the node config, so that
    no request to a worker waits without a limit."""
    if timeout is not None:
        return timeout, None
    import config
    return config.WORKER_REQUEST_CEILING, CEILING_SETTING

ACCEPTED_CHANGED = "ACCEPTED_CHANGED"
ACCEPTED_NOOP = "ACCEPTED_NOOP"
ACCEPTED = (ACCEPTED_CHANGED, ACCEPTED_NOOP)


class SpeculationError(RuntimeError):
    """The session could not answer. Operational: never a verdict about a rule."""


class SpeculationProtocolError(SpeculationError):
    """A malformed, mismatched or stale response. Fails closed."""


class WorkerLost(BaseException):
    """The worker is gone or can no longer serve. A BaseException so that no broad
    `except Exception` can report this node-local loss as a verdict on a rule or
    a transaction."""


class WorkerTimeout(WorkerLost):
    """A request outlived its deadline and the worker was killed. The answer is
    unknown, so it is as operational as any other lost worker.

    `limit` is the deadline in seconds. `setting` names the node setting that
    gave it, or is None for a limit of the caller.
    """

    def __init__(self, *args, limit=None, setting=None):
        super().__init__(*args)
        self.limit = limit
        self.setting = setting


class _Deadline:
    """The end of one request: its write and its read share it."""

    def __init__(self, limit, setting=None):
        self.limit = limit
        self.setting = setting
        self._end = time.monotonic() + max(limit, 0.0)

    def left(self) -> float:
        return max(self._end - time.monotonic(), 0.0)

    def wait(self, fd: int, event: int, what: str) -> None:
        """Block until `fd` is ready for `event`. WorkerTimeout at the deadline.
        poll, not select, which rejects fd numbers past FD_SETSIZE."""
        try:
            poller = select.poll()
            poller.register(fd, event)
            ready = poller.poll(self.left() * 1000)
        except (OSError, ValueError) as exc:
            raise WorkerLost(f"worker channel unusable: {exc}") from exc
        if not ready:
            named = f" ({self.setting})" if self.setting else ""
            raise WorkerTimeout(f"worker {what} within {self.limit:g}s{named}",
                                limit=self.limit, setting=self.setting)


def _why_unusable(resp: dict) -> str:
    detail = resp.get("error") or str(resp.get("diagnostics") or "")[:200]
    return detail or str(resp.get("phase") or "no detail given")


class RevisionReceipt(dict):
    """Positive evidence about ONE revision request."""

    @property
    def accepted(self) -> bool:
        return self.get("outcome") in ACCEPTED

    @property
    def changed(self) -> bool:
        return self.get("outcome") == ACCEPTED_CHANGED

    @property
    def usable(self) -> bool:
        """Acceptance is only meaningful when the diagnostics were fully read."""
        return self.accepted and bool(self.get("capture_complete"))


class SpeculationSession:
    """A persistent worker owning exactly one native execution history."""

    # True from the first byte of a request to the last byte of its answer.
    _unanswered = False

    def __init__(self, *, python=None, cwd=None, env=None, timeout=None,
                 stderr=None, worker=None):
        self._timeout, self._timeout_setting = _session_limit(timeout)
        self._next_id = 0
        self._last_state_revision = -1
        self._closed = False
        self._lock = threading.Lock()
        read_fd, write_fd = os.pipe()
        child_env = dict(env or os.environ)
        # `pass_fds` does NOT renumber: the child sees the fd at its original
        # number, so tell it which one rather than assuming 3.
        child_env["TAU_WORKER_RESULT_FD"] = str(write_fd)
        worker = worker or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "tau_speculation_worker.py"
        )
        self._proc = subprocess.Popen(
            [python or sys.executable, worker],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,   # diagnostics only; never a result channel
            stderr=(subprocess.DEVNULL if stderr is None else stderr),
            pass_fds=(write_fd,),
            cwd=cwd,
            env=child_env,
        )
        os.close(write_fd)
        # Non-blocking: the write waits in poll, so the deadline holds for it.
        os.set_blocking(self._proc.stdin.fileno(), False)
        # Unbuffered: a buffer could hold bytes that poll does not see.
        self._result = os.fdopen(read_fd, "rb", buffering=0)

    # --- framing --------------------------------------------------------------

    @staticmethod
    def _frame(payload: dict) -> bytes:
        blob = json.dumps(payload).encode("utf-8")
        return _HDR.pack(len(blob)) + blob

    def _write_frame(self, fd, write, frame: bytes, deadline: _Deadline) -> None:
        """Write one frame in the parts that the channel takes. A worker that
        does not read times out at the deadline."""
        self._unanswered = True
        data = memoryview(frame)
        while data:
            try:
                data = data[write(data):]
            except BlockingIOError:
                deadline.wait(fd, select.POLLOUT, "did not take the request")

    def _send(self, payload: dict, deadline: _Deadline) -> None:
        # Outside the try: a payload that JSON refuses is no lost worker.
        frame = self._frame(payload)
        try:
            fd = self._proc.stdin.fileno()
            self._write_frame(fd, lambda data: os.write(fd, data), frame, deadline)
        except (OSError, ValueError) as exc:
            raise WorkerLost(f"worker closed its request channel: {exc}") from exc

    def _read(self, size, deadline) -> bytes:
        """Up to `size` bytes, fewer only at the end of the channel. The deadline
        holds for each part, so a worker that stops inside a frame times out.
        With a limit of 0 only bytes already in the channel count, so the whole
        frame must be there. With no deadline the read does not wait in poll."""
        parts, got = [], 0
        try:
            while got < size:
                if deadline is not None:
                    deadline.wait(self._result.fileno(), select.POLLIN, "gave no answer")
                part = self._result.read(size - got)
                if not part:
                    break
                parts.append(part)
                got += len(part)
        except (OSError, ValueError) as exc:
            raise WorkerLost(f"result channel unreadable: {exc}") from exc
        return b"".join(parts)

    def _recv(self, deadline=None) -> dict:
        head = self._read(_HDR.size, deadline)
        if len(head) < _HDR.size:
            raise WorkerLost("worker closed the result channel")
        (size,) = _HDR.unpack(head)
        body = self._read(size, deadline)
        if len(body) < size:
            raise WorkerLost("truncated result frame")
        self._unanswered = False
        try:
            return json.loads(body.decode("utf-8"))
        except ValueError as exc:
            # A ValueError would read as a fault of the transaction at apply.
            raise SpeculationProtocolError(f"undecodable result frame: {exc}") from exc

    def _request(self, payload: dict, *, timeout=_SESSION_DEFAULT) -> dict:
        try:
            with self._lock:
                if self._closed:
                    raise WorkerLost("session is closed")
                self._next_id += 1
                rid = self._next_id
                payload["request_id"] = rid
                try:
                    if timeout is _SESSION_DEFAULT or timeout is None:
                        deadline = _Deadline(self._timeout, self._timeout_setting)
                    else:
                        deadline = _Deadline(timeout)
                    self._send(payload, deadline)
                    resp = self._recv(deadline)
                    # Before the identity checks: a worker that cannot serve may
                    # not even echo the request id (the startup refusal does not).
                    if resp.get("unavailable") or not resp.get("session_healthy", True):
                        raise WorkerLost(f"worker cannot serve: {_why_unusable(resp)}")
                except BaseException as exc:
                    # Closes the session too, so a later request fails at once
                    # instead of waiting on a channel nobody will write to, or
                    # that an interrupt left inside a frame.
                    if self._unanswered or isinstance(exc, WorkerLost):
                        self.kill()
                    raise
        finally:
            if self._closed:
                self._close_request()
                self._release_result()
        if resp.get("request_id") != rid:
            raise SpeculationProtocolError(
                f"response is for request {resp.get('request_id')!r}, expected {rid}"
            )
        state = resp.get("state_revision")
        if not isinstance(state, int) or state < self._last_state_revision:
            raise SpeculationProtocolError(
                f"state revision went backwards: {state} < {self._last_state_revision}"
            )
        self._last_state_revision = state
        return resp

    # --- operations -----------------------------------------------------------

    def init(self, spec_text: str, *, timeout=_SESSION_DEFAULT) -> dict:
        resp = self._request({"op": "init", "spec": spec_text}, timeout=timeout)
        if not resp.get("ok"):
            raise SpeculationError(
                f"interpreter construction failed: {resp.get('diagnostics', '')[:200]}"
            )
        return resp

    def revise(self, candidate: str, candidate_id: str = "", *,
               timeout=_SESSION_DEFAULT) -> RevisionReceipt:
        resp = self._request(
            {"op": "revise", "candidate": candidate, "candidate_id": candidate_id},
            timeout=timeout,
        )
        if resp.get("candidate_id") != candidate_id:
            raise SpeculationProtocolError("receipt names a different candidate")
        return RevisionReceipt(resp)

    def step(self, inputs: dict, *, timeout=_SESSION_DEFAULT) -> dict:
        return self._request({"op": "step", "inputs": inputs or {}}, timeout=timeout)

    def state(self, *, timeout=_SESSION_DEFAULT) -> dict:
        return self._request({"op": "state"}, timeout=timeout)

    def fork(self, *, timeout=_SESSION_DEFAULT) -> "ForkedSpeculationSession":
        """A copy of this worker at its current state, as a session of its own.

        This worker does not change. SpeculationError when it refuses to fork.
        """
        resp = self._request({"op": "fork"}, timeout=timeout)
        if not resp.get("ok"):
            raise SpeculationError(f"the worker did not fork: {_why_unusable(resp)}")
        # A session on the ceiling forks a session on the ceiling.
        return ForkedSpeculationSession(
            pid=int(resp["pid"]), address=str(resp["address"]),
            timeout=None if self._timeout_setting else self._timeout,
            state_revision=resp["state_revision"],
        )

    # --- disposal -------------------------------------------------------------

    def _send_close(self, deadline: _Deadline) -> None:
        """The close frame, unless a request is in flight: its frame may be
        written only in part."""
        if not self._lock.acquire(blocking=False):
            return
        try:
            self._send({"op": "close", "request_id": -1}, deadline)
        except (Exception, WorkerLost):
            pass
        finally:
            self._lock.release()

    def close(self, *, timeout: float = 5.0) -> int | None:
        """Close cleanly. A persistent session exits only here. A worker that
        is not gone after `timeout` seconds, also one that reads nothing, is
        killed. An interrupt kills it too, and goes on."""
        if self._closed:
            return self._proc.returncode
        try:
            self._closed = True
            deadline = _Deadline(timeout)
            self._send_close(deadline)
            self._close_request()
            try:
                code = self._proc.wait(timeout=deadline.left())
            except subprocess.TimeoutExpired:
                return self.kill()
            self._close_request()
            self._release_result()
            return code
        except BaseException:
            # A later close() returns at once, so nothing else ends the worker.
            self.kill()
            raise

    def kill(self) -> int | None:
        """Disposal for a rejected speculative attempt: there is no rollback, so
        the process IS the unit of rollback."""
        self._closed = True
        try:
            self._proc.kill()
        except Exception:
            pass
        try:
            return self._proc.wait(timeout=5.0)
        except Exception:
            return None
        finally:
            self._close_request()
            self._release_result()

    def _close_request(self) -> None:
        """Close the request channel unless a request is in flight, for the
        reason that `_release_result` gives."""
        if not self._lock.acquire(blocking=False):
            return
        try:
            self._proc.stdin.close()
        except (OSError, ValueError):
            # A dead worker or a parallel close (ValueError) fails the flush.
            pass
        finally:
            self._lock.release()

    def _release_result(self) -> None:
        """Close the result channel unless a request is in flight. Its reader may
        be parked in poll on the fd number, which a close would free for reuse;
        the request thread closes on its way out instead."""
        if not self._lock.acquire(blocking=False):
            return
        try:
            self._result.close()
        except Exception:
            pass
        finally:
            self._lock.release()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, *_):
        # An attempt that raised is disposed of, not reused.
        self.kill() if exc_type else self.close()
        return False


class ForkedSpeculationSession(SpeculationSession):
    """A fork child of a worker, on a Unix socket of its own. Its disposal
    kills only the child, and its loss does not touch the parent."""

    def __init__(self, *, pid: int, address: str, timeout=None, state_revision=-1):
        self._timeout, self._timeout_setting = _session_limit(timeout)
        self._next_id = 0
        self._last_state_revision = state_revision
        self._closed = False
        self._lock = threading.Lock()
        self._pid_lock = threading.Lock()
        self._result = None
        self._sock = None
        self.pid = pid
        self.address = address
        # Before the connect: the parent reaps a child only when it serves a
        # request, so here the pid still names the child.
        try:
            self._pidfd = os.pidfd_open(pid)
        except OSError as exc:
            raise WorkerLost(f"the fork child {pid} is gone: {exc}") from exc
        try:
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.connect(address)
        except OSError as exc:
            self.kill()
            raise WorkerLost(f"no connection to the fork child {pid}: {exc}") from exc
        finally:
            # A child killed before its accept leaves the folder behind.
            shutil.rmtree(os.path.dirname(address), ignore_errors=True)
        self._result = self._sock.makefile("rb", buffering=0)

    def _send(self, payload: dict, deadline: _Deadline) -> None:
        # MSG_NOSIGNAL: a child that is gone gives EPIPE, never SIGPIPE.
        flags = socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
        frame = self._frame(payload)
        try:
            fd = self._sock.fileno()
            if fd < 0:
                raise WorkerLost("the channel to the fork child is closed")
            self._write_frame(fd, lambda data: self._sock.send(data, flags),
                              frame, deadline)
        except OSError as exc:
            raise WorkerLost(f"the fork child closed its channel: {exc}") from exc

    def _close_request(self) -> None:
        # A shutdown frees no fd number, so it needs no lock.
        if self._sock is None:
            return
        try:
            self._sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _wait(self, timeout: float) -> bool:
        """True when the child is gone within `timeout` seconds."""
        with self._pid_lock:
            if self._pidfd is None:
                return True
            poller = select.poll()
            poller.register(self._pidfd, select.POLLIN)
            return bool(poller.poll(timeout * 1000))

    def close(self, *, timeout: float = 5.0) -> None:
        try:
            self._closed = True
            deadline = _Deadline(timeout)
            self._send_close(deadline)
            self._close_request()
            if not self._wait(deadline.left()):
                return self.kill()
            self._release_result()
            return None
        except BaseException:
            self.kill()
            raise

    def kill(self) -> None:
        self._closed = True
        with self._pid_lock:
            if self._pidfd is not None:
                try:
                    signal.pidfd_send_signal(self._pidfd, signal.SIGKILL)
                except OSError:
                    pass
        try:
            self._wait(5.0)
        finally:
            self._release_result()
        return None

    def _release_result(self) -> None:
        if not self._lock.acquire(blocking=False):
            return
        try:
            for channel in (self._result, self._sock):
                if channel is not None:
                    try:
                        channel.close()
                    except Exception:
                        pass
            with self._pid_lock:
                # The field first: a closed number in it can name another file.
                pidfd, self._pidfd = self._pidfd, None
                if pidfd is not None:
                    os.close(pidfd)
        finally:
            self._lock.release()


def validate_once(spec_text: str, candidate: str, *, cwd=None, env=None,
                  timeout: float = 120.0, worker=None) -> RevisionReceipt:
    """One-shot validation: build, revise, and require a CLEAN PROCESS EXIT.

    This is the lifecycle where exit status is part of the success condition.
    """
    session = SpeculationSession(cwd=cwd, env=env, timeout=timeout, worker=worker)
    try:
        session.init(spec_text)
        receipt = session.revise(candidate, candidate_id="one-shot")
    except BaseException:
        session.kill()
        raise
    code = session.close()
    if code != 0:
        raise SpeculationError(
            f"validation worker exited {code!r} after reporting a result"
        )
    return receipt
