"""Policy clause evaluator: one build or one step of `always ( <body> ).`.

A clause body reads the current step only, so its verdict is a pure function of
(body, inputs). The evaluator owns a worker process holding a cache of built
interpreters and replaces it on loss (also when it reports an internal error,
which marks its session broken), on a build failure that a fresh process
might not share, on a refused step that a fresh process might not share, and
when it has served enough builds, steps or memory. It drops the worker after a
clause that does not build.

Each call has one time budget, its timeout. Every worker request of the call
gets what is left of it, and a call with no time left gives no answer.
"""
from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass

from blake3 import blake3

from tau_speculation import (
    _SESSION_DEFAULT,
    SpeculationError,
    SpeculationProtocolError,
    SpeculationSession,
    WorkerLost,
    WorkerTimeout,
    _Deadline,
    _session_limit,
)

DEFAULT_CACHE_SIZE = 256
PIN_BUILD_SECONDS = 0.100
RECYCLE_BUILDS = 500
RECYCLE_STEPS = 20_000
RECYCLE_RSS_BYTES = 1 << 30
POOL_NAMES = ("apply", "admission", "conflict")

# Without an injected probe, worker memory is read this often (in requests).
RSS_PROBE_EVERY = 64

# The memory read before a call takes at most this part of the call's budget.
RSS_PROBE_SHARE = 0.1

_O5_VALUE = re.compile(
    r"^\{?\s*(?:#x([0-9a-fA-F]+)|#b([01]+)|(\d+))\s*\}?(?::bv\[\d+\])?$"
)


class PolicyBuildError(SpeculationError):
    """A clause failed to build even in a fresh worker."""

    def __init__(self, error: str):
        super().__init__(f"policy clause does not build: {error[:200]}")
        self.error = error


class PolicyStepError(SpeculationError):
    """A clause built but the engine refused to step it. The message is fixed;
    the engine's diagnostics stay on `.error`."""

    MESSAGE = "policy clause cannot be evaluated on these inputs"

    def __init__(self, error: str):
        super().__init__(self.MESSAGE)
        self.error = error


@dataclass(frozen=True)
class PolicyBuild:
    """`retry` says that a failed build can give another answer on a second call."""

    ok: bool
    error: str = ""
    built: bool = False
    build_seconds: float = 0.0
    pinned: bool = False
    retry: bool = False


@dataclass(frozen=True)
class PolicyCore:
    """`core` is the clashing conjuncts, empty for no clash, None for no verdict.
    A warning means a sub-check or the whole check gave no verdict. `retry` says
    that a second call on the same text can give another answer."""

    core: tuple | None
    warnings: tuple = ()
    error: str = ""
    retry: bool = False


@dataclass(frozen=True)
class PolicyVerdict:
    blocked: bool
    o5: str | None
    built: bool


def clause_key(body: str) -> str:
    return blake3(body.encode("utf-8")).hexdigest()


def clause_spec(body: str) -> str:
    return f"always ( {body} )."


def parse_o5(value: str | None) -> int | None:
    if value is None:
        return None
    match = _O5_VALUE.match(str(value).strip())
    if not match:
        raise SpeculationProtocolError(f"unreadable o5 value {value!r}")
    hex_digits, bin_digits, dec_digits = match.groups()
    if hex_digits is not None:
        return int(hex_digits, 16)
    if bin_digits is not None:
        return int(bin_digits, 2)
    return int(dec_digits)


class _Worker(SpeculationSession):
    """A session plus what the host has seen it do."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.builds = 0
        self.steps = 0
        self.requests = 0

    @property
    def pid(self) -> int:
        return self._proc.pid

    def dispose(self) -> None:
        self.kill()

    def call(self, payload: dict, timeout) -> dict:
        self.requests += 1
        return self._request(payload, timeout=timeout)


_NO_ANSWER = "policy worker gave no answer"


class PolicyEvaluator:
    def __init__(self, *, pool="apply", cache_size=DEFAULT_CACHE_SIZE,
                 pin_build_seconds=PIN_BUILD_SECONDS, recycle_builds=RECYCLE_BUILDS,
                 recycle_steps=RECYCLE_STEPS, recycle_rss_bytes=RECYCLE_RSS_BYTES,
                 timeout=None, rss_probe=None, worker=None, python=None, cwd=None,
                 env=None, clock=None):
        self.pool = pool
        self._cache_size = cache_size
        self._pin_build_seconds = pin_build_seconds
        self._recycle_builds = recycle_builds
        self._recycle_steps = recycle_steps
        self._recycle_rss_bytes = recycle_rss_bytes
        self._timeout = timeout
        self._rss_probe = rss_probe
        self._clock = clock or time.monotonic
        self._worker_path = worker or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "tau_policy_worker.py"
        )
        self._python = python
        self._cwd = cwd
        self._env = env
        self._lock = threading.RLock()
        self._worker: _Worker | None = None
        self._closed = False
        self.spawns = 0
        self.recycles = 0
        self.retries = 0
        self.fresh_fallbacks = 0

    # --- public ---------------------------------------------------------------

    def validate(self, body: str, *, timeout=_SESSION_DEFAULT) -> PolicyBuild:
        resp = self._run(
            {"op": "build", "key": clause_key(body), "text": body, "probe": True},
            timeout,
        )
        if resp.get("ok"):
            return PolicyBuild(
                ok=True, built=bool(resp.get("built")),
                build_seconds=float(resp.get("build_seconds") or 0.0),
                pinned=bool(resp.get("pinned")),
            )
        if resp.get("phase") != "build":
            raise SpeculationError(_failure_text(resp))
        # With no worker flag, a failed build can change.
        return PolicyBuild(ok=False, error=str(resp.get("error") or ""),
                           retry=bool(resp.get("retry", True)))

    def verdict(self, body: str, inputs: dict, *,
                timeout=_SESSION_DEFAULT) -> PolicyVerdict:
        resp = self._run(
            {"op": "step", "key": clause_key(body), "text": body,
             "inputs": dict(inputs or {})},
            timeout,
        )
        if not resp.get("ok"):
            if resp.get("phase") == "build":
                raise PolicyBuildError(str(resp.get("error") or ""))
            if resp.get("phase") == "step":
                raise PolicyStepError(str(resp.get("error") or ""))
            raise SpeculationError(f"policy step failed: {_failure_text(resp)}")
        o5 = resp.get("o5")
        value = parse_o5(o5)
        return PolicyVerdict(blocked=value == 0, o5=o5, built=bool(resp.get("built")))

    def unsat_core(self, body: str, *, timeout=_SESSION_DEFAULT) -> PolicyCore:
        # The engine keeps the stream widths of a core call or a failed build in
        # the process, so a later build of another width in this worker fails.
        with self._lock:
            try:
                resp = self._run({"op": "unsat_core", "text": body}, timeout)
            finally:
                self._retire()
        if not resp.get("ok"):
            raise SpeculationError(f"policy unsat core failed: {_failure_text(resp)}")
        core = resp.get("core")
        return PolicyCore(
            core=None if core is None else tuple(str(c) for c in core),
            warnings=tuple(str(w) for w in resp.get("warnings") or ()),
            error=str(resp.get("error") or ""),
            # With no worker flag, a missing verdict can change.
            retry=core is None and bool(resp.get("retry", True)),
        )

    def retire(self) -> None:
        """Drops the current worker, if any; the next request spawns a fresh one."""
        with self._lock:
            self._retire()

    def stats(self) -> dict:
        with self._lock:
            out = {}
            if self._worker is not None:
                out = dict(self._worker.call({"op": "stats"}, self._timeout))
                for field in ("request_id", "state_revision", "session_healthy", "ok"):
                    out.pop(field, None)
            out.update(pool=self.pool, spawns=self.spawns, recycles=self.recycles,
                       retries=self.retries, fresh_fallbacks=self.fresh_fallbacks)
            return out

    def worker_pid(self) -> int | None:
        with self._lock:
            return self._worker.pid if self._worker is not None else None

    def close(self) -> None:
        with self._lock:
            self._closed = True
            worker, self._worker = self._worker, None
        if worker is not None:
            worker.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
        return False

    # --- worker lifecycle -----------------------------------------------------

    def _spawn(self) -> _Worker:
        env = dict(self._env or os.environ)
        env["TAU_POLICY_CACHE_SIZE"] = str(self._cache_size)
        env["TAU_POLICY_PIN_SECONDS"] = str(self._pin_build_seconds)
        self.spawns += 1
        return _Worker(python=self._python, cwd=self._cwd, env=env,
                       timeout=self._timeout, worker=self._worker_path)

    def _replace(self) -> _Worker:
        old = self._worker
        self._worker = self._spawn()
        if old is not None:
            old.dispose()
        return self._worker

    def _retire(self) -> None:
        """Drops the current worker; the next request spawns a fresh one."""
        worker, self._worker = self._worker, None
        if worker is not None:
            self.recycles += 1
            worker.dispose()

    def _drop(self, worker: _Worker) -> None:
        """Drops a worker that failed a request. It counts as no recycle."""
        worker.dispose()
        if self._worker is worker:
            self._worker = None

    def _current(self) -> _Worker:
        if self._closed:
            raise WorkerLost("policy evaluator is closed")
        if self._worker is None:
            self._worker = self._spawn()
        return self._worker

    def _needs_recycle(self, worker: _Worker, budget: _Deadline) -> bool:
        if worker.builds >= self._recycle_builds or worker.steps >= self._recycle_steps:
            return True
        if self._rss_probe is not None:
            return self._rss_probe() >= self._recycle_rss_bytes
        if worker.requests and worker.requests % RSS_PROBE_EVERY == 0:
            own, _ = _session_limit(self._timeout)
            part = min(own, budget.limit * RSS_PROBE_SHARE, budget.left())
            try:
                rss = worker.call({"op": "stats"}, part).get("rss_bytes")
            except WorkerLost:
                return True
            return isinstance(rss, int) and rss >= self._recycle_rss_bytes
        return False

    # --- request path ---------------------------------------------------------

    def _budget(self, timeout) -> _Deadline:
        if timeout is _SESSION_DEFAULT or timeout is None:
            timeout = self._timeout
        limit, setting = _session_limit(timeout)
        return _Deadline(limit, setting, clock=self._clock)

    def _exchange(self, payload: dict, budget: _Deadline):
        """One request within `budget`. A lost worker gets one respawn-and-retry
        while time is left; a timed-out one is dropped. Returns the response and
        how many clauses the answering worker had built before."""
        worker = self._current()
        prior = worker.builds
        try:
            return worker.call(dict(payload), budget.left()), worker, prior
        except WorkerTimeout as exc:
            self._drop(worker)
            raise budget.timeout(_NO_ANSWER) from exc
        except WorkerLost as first:
            if budget.left() <= 0:
                self._drop(worker)
                raise
            self.retries += 1
            worker = self._replace()
            try:
                return worker.call(dict(payload), budget.left()), worker, 0
            except WorkerTimeout as exc:
                self._drop(worker)
                raise budget.timeout(_NO_ANSWER) from exc
            except WorkerLost:
                self._drop(worker)
                raise first from None

    @staticmethod
    def _tally(worker: _Worker, resp: dict) -> None:
        if resp.get("built") or resp.get("phase") == "unsat_core":
            worker.builds += 1
        if resp.get("phase") == "step" and resp.get("ok"):
            worker.steps += 1

    def _run(self, payload: dict, timeout) -> dict:
        with self._lock:
            budget = self._budget(timeout)
            worker = self._current()
            if self._needs_recycle(worker, budget):
                self.recycles += 1
                self._replace()
            resp, worker, prior = self._exchange(payload, budget)
            if not resp.get("ok") and resp.get("phase") in ("build", "step") and prior >= 1:
                # A fresh worker can answer otherwise, so the warm failure is
                # no answer of the call.
                if budget.left() <= 0:
                    self._drop(worker)
                    raise budget.timeout(_NO_ANSWER)
                self.fresh_fallbacks += 1
                self._replace()
                resp, worker, _ = self._exchange(payload, budget)
            self._tally(worker, resp)
            if resp.get("phase") == "build" and not resp.get("ok") and not resp.get("built"):
                # A failed build keeps the stream widths it typed in the
                # process, so a later build of another width fails here.
                self._retire()
            return resp


def _failure_text(resp: dict) -> str:
    return str(resp.get("error") or resp.get("diagnostics") or resp.get("phase"))[:200]


_pools: dict = {}
_pools_lock = threading.Lock()


def get_policy_evaluator(pool: str) -> PolicyEvaluator:
    if pool not in POOL_NAMES:
        raise ValueError(f"unknown policy pool {pool!r}; expected one of {POOL_NAMES}")
    with _pools_lock:
        if pool not in _pools:
            _pools[pool] = PolicyEvaluator(pool=pool)
        return _pools[pool]


def close_policy_evaluators() -> None:
    with _pools_lock:
        evaluators = list(_pools.values())
        _pools.clear()
    for evaluator in evaluators:
        evaluator.close()
