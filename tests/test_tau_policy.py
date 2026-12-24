"""Policy evaluator host logic, driven against a fake worker (no native engine)."""
import os
import subprocess
import sys
import textwrap
import types

import pytest

import tau_policy
import tau_policy_worker
from consensus.policy_mock import MOCK_NO_VERDICT, MockPolicyEvaluator
from tau_speculation import SpeculationError, WorkerLost, WorkerTimeout

FAKE = textwrap.dedent('''
    import json, os, struct, sys, time
    _HDR = struct.Struct("!I")
    FD = int(os.environ["TAU_WORKER_RESULT_FD"])
    MARKER = os.environ.get("FAKE_MARKER_DIR", "")

    def read():
        head = sys.stdin.buffer.read(_HDR.size)
        if not head or len(head) < _HDR.size:
            return None
        (n,) = _HDR.unpack(head)
        return json.loads(sys.stdin.buffer.read(n).decode())

    def write(payload):
        blob = json.dumps(payload).encode()
        os.write(FD, _HDR.pack(len(blob)) + blob)

    def first_time(name):
        path = os.path.join(MARKER, name)
        if os.path.exists(path):
            return False
        open(path, "w").close()
        return True

    built = {}
    steps = 0
    rev = 0
    healthy = True
    while True:
        req = read()
        if req is None:
            break
        rev += 1
        op = req["op"]
        text = req.get("text", "")
        out = {"ok": True}
        if op in ("build", "step"):
            if "DIE_ONCE" in text and first_time("die"):
                os._exit(1)
            if "DIE" in text and "DIE_ONCE" not in text:
                os._exit(1)
            if "SLOW_ONCE" in text and first_time("slow"):
                time.sleep(30)
            if "SLOW" in text and "SLOW_ONCE" not in text:
                time.sleep(30)
            if "LAG_FRESH" in text and not built:
                time.sleep(30)
            key = req["key"]
            hit = key in built
            failed = "FAIL_ALWAYS" in text or ("FAIL_WARM" in text and len(built) > 0)
            probe_failed = op == "build" and req.get("probe") and (
                "NOINPUT" in text and "NOINPUT_WARM" not in text
                or ("NOINPUT_WARM" in text and len(built) > 0))
            if "PHASE_WORKER" in text:
                # As tau_policy_worker: an exception marks the session broken.
                healthy = False
                out = {"ok": False, "phase": "worker", "error": "fake worker error",
                       "pid": os.getpid()}
            elif probe_failed:
                out = {"ok": False, "phase": "build", "built": True,
                       "error": "clause cannot be evaluated: it reads no input stream",
                       "pid": os.getpid()}
            elif not hit and failed:
                out = {"ok": False, "phase": "build", "error": "fake build failure",
                       "built": False, "pid": os.getpid()}
                if "RETRY_" in text:
                    out["retry"] = "RETRY_YES" in text
            else:
                built[key] = True
                out.update(phase="build", built=not hit, build_seconds=0.001,
                           pinned=False, pid=os.getpid())
                if op == "step":
                    if "STEPFAIL_WARM" in text and len(built) > 1 or (
                            "STEPFAIL" in text and "STEPFAIL_WARM" not in text):
                        out.update(ok=False, phase="step", error="fake step failure")
                    else:
                        steps += 1
                        out["phase"] = "step"
                        out["o5"] = ("#x000000" if "BLOCKHEX" in text else
                                     "0" if "BLOCK" in text else
                                     None if "ABSENT" in text else "1")
        elif op == "unsat_core":
            if "SLOW" in text:
                time.sleep(30)
            if "CORE_FAIL" in text:
                # As tau_policy_worker: an exception marks the session broken.
                healthy = False
                out = {"ok": False, "phase": "worker", "error": "fake core failure"}
            elif "CORE_NONE" in text:
                out.update(phase="unsat_core", core=None, warnings=[],
                           error="fake no verdict")
                if "CORE_NONE_FIXED" in text:
                    out["retry"] = False
            else:
                out.update(phase="unsat_core",
                           core=["always a", "always b"] if "CORE_CLASH" in text else [],
                           warnings=["fake warning"] if "CORE_WARN" in text else [])
        elif op == "stats":
            if os.environ.get("FAKE_SLOW_STATS"):
                time.sleep(30)
            out.update(builds=len(built), steps=steps, rss_bytes=0)
        elif op == "close":
            write({"ok": True, "request_id": req["request_id"], "closing": True})
            break
        out["request_id"] = req["request_id"]
        out["state_revision"] = rev
        out["session_healthy"] = healthy
        write(out)
''')


@pytest.fixture
def fake_worker(tmp_path):
    path = tmp_path / "fake_policy_worker.py"
    path.write_text(FAKE)
    return str(path)


@pytest.fixture
def make(fake_worker, tmp_path):
    made = []
    marker = tmp_path / "markers"
    marker.mkdir()

    def factory(**kwargs):
        env = dict(os.environ)
        env["FAKE_MARKER_DIR"] = str(marker)
        kwargs.setdefault("worker", fake_worker)
        kwargs.setdefault("env", env)
        evaluator = tau_policy.PolicyEvaluator(**kwargs)
        made.append(evaluator)
        return evaluator

    yield factory
    for evaluator in made:
        evaluator.close()


class _Clock:
    """A clock for the budget of a call. It moves by the timeout of each
    worker request that times out, and after each request by the next value
    of `after`."""

    def __init__(self):
        self.now = 100.0
        self.after = []
        self.requests = []

    def __call__(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    clk = _Clock()
    real = tau_policy._Worker.call

    def call(worker, payload, timeout):
        clk.requests.append((payload["op"], timeout))
        try:
            return real(worker, payload, timeout)
        except WorkerTimeout:
            clk.now += timeout
            raise
        finally:
            if clk.after:
                clk.now += clk.after.pop(0)

    monkeypatch.setattr(tau_policy._Worker, "call", call)
    return clk


# --- worker cache ---------------------------------------------------------------

def test_cache_evicts_least_recently_used_first():
    cache = tau_policy_worker._InterpreterCache(3)
    for key in "abc":
        cache.put(key, object())
    cache.get("a")
    cache.put("d", object())
    assert cache.keys() == ["c", "a", "d"]
    assert cache.evictions == 1
    assert "b" not in cache


def test_cache_never_evicts_pinned_entries():
    cache = tau_policy_worker._InterpreterCache(2)
    cache.put("slow", object(), pinned=True)
    for key in "abcd":
        cache.put(key, object())
    assert "slow" in cache
    assert cache.pinned_count() == 1
    assert len(cache) == 2
    assert cache.evictions == 3


def test_cache_keeps_the_newest_entry_when_everything_else_is_pinned():
    cache = tau_policy_worker._InterpreterCache(1)
    cache.put("p", object(), pinned=True)
    cache.put("n", object())
    assert "n" in cache and "p" in cache
    assert len(cache) == 2


def test_importing_the_worker_does_not_load_the_native_module():
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = "import sys, tau_policy_worker; sys.exit(1 if 'tau_native' in sys.modules else 0)"
    done = subprocess.run([sys.executable, "-c", code], cwd=repo, timeout=60)
    assert done.returncode == 0


# --- verdict mapping ------------------------------------------------------------

def test_verdict_blocked_allowed_and_absent(make):
    ev = make()
    blocked = ev.verdict("BLOCK", {})
    assert blocked.blocked and blocked.o5 == "0" and blocked.built
    assert ev.verdict("BLOCKHEX", {}).blocked
    allowed = ev.verdict("PASS", {})
    assert not allowed.blocked and allowed.o5 == "1"
    absent = ev.verdict("ABSENT", {})
    assert not absent.blocked and absent.o5 is None
    assert not ev.verdict("PASS", {}).built


def test_step_failure_is_not_a_build_error(make):
    ev = make()
    with pytest.raises(tau_policy.PolicyStepError) as info:
        ev.verdict("STEPFAIL", {})
    assert not isinstance(info.value, tau_policy.PolicyBuildError)
    assert isinstance(info.value, SpeculationError)
    assert info.value.error == "fake step failure"
    assert str(info.value) == "policy clause cannot be evaluated on these inputs"


def test_validate_reports_build_failure_without_raising(make):
    ev = make()
    ok = ev.validate("PASS")
    assert ok.ok and ok.built
    bad = ev.validate("FAIL_ALWAYS")
    assert not bad.ok and "fake build failure" in bad.error


def test_validate_maps_the_retry_flag_of_a_failed_build(make):
    ev = make()
    assert ev.validate("FAIL_ALWAYS RETRY_YES") == tau_policy.PolicyBuild(
        ok=False, error="fake build failure", retry=True)
    assert ev.validate("FAIL_ALWAYS RETRY_NO") == tau_policy.PolicyBuild(
        ok=False, error="fake build failure")
    # With no worker flag, a failed build can change.
    assert ev.validate("FAIL_ALWAYS").retry is True
    assert ev.validate("PASS").retry is False


def test_verdict_raises_policy_build_error(make):
    ev = make()
    with pytest.raises(tau_policy.PolicyBuildError) as info:
        ev.verdict("FAIL_ALWAYS", {})
    assert "fake build failure" in info.value.error
    assert isinstance(info.value, SpeculationError)


def test_unsat_core_maps_the_worker_answer(make):
    ev = make()
    assert ev.unsat_core("x") == tau_policy.PolicyCore(core=())
    assert ev.unsat_core("CORE_CLASH").core == ("always a", "always b")
    assert ev.unsat_core("CORE_CLASH CORE_WARN").warnings == ("fake warning",)
    assert ev.unsat_core("CORE_NONE") == tau_policy.PolicyCore(
        core=None, error="fake no verdict", retry=True)
    assert ev.unsat_core("CORE_NONE_FIXED") == tau_policy.PolicyCore(
        core=None, error="fake no verdict")
    with pytest.raises(WorkerLost, match="fake core failure"):
        ev.unsat_core("CORE_FAIL")
    assert ev.unsat_core("x").core == ()


def test_worker_unsat_core_reads_the_binding_result():
    class _Report:
        errors, warnings, codes = ["bad"], ["slow"], [15]
        has_error, awaiting_input = True, False
        code_names = ["Solver error."]

        def __str__(self):
            return ""

    class _Result:
        def __init__(self, value):
            self.value, self.report = value, _Report()

        def __bool__(self):
            return self.value is not None

    class _Tau:
        def __init__(self, value):
            self.value, self.calls = value, []

        def unsat_core(self, spec, realizability):
            self.calls.append((spec, realizability))
            return _Result(self.value)

    tau = _Tau(["always a"])
    out = tau_policy_worker._PolicyWorker(tau, 4, 0.1).unsat_core("o5[t] = 0")
    assert tau.calls == [("always ( o5[t] = 0 ).", True)]
    assert out["core"] == ["always a"] and out["warnings"] == ["slow"]
    assert "error" not in out and "retry" not in out
    out = tau_policy_worker._PolicyWorker(_Tau(None), 4, 0.1).unsat_core("x")
    assert out["core"] is None and out["error"] == "bad"
    assert out["retry"] is True


@pytest.mark.parametrize("names,retry", [
    (["Parse error."], False),
    (["Type error.", "Parse error."], False),
    (["Invalid argument."], False),
    (["Missing type information."], False),
    (["Solver error."], True),
    (["Parse error.", "Solver error."], True),
    (["Out of range."], True),
    (["Time.", "Count."], True),
    ([], True),
    (None, True),
    (["Invalid input stream."], False),
    (["Invalid output stream."], False),
    (["Unknown character class."], False),
    (["Unsupported operation."], False),
    (["Unsatisfiable."], False),
    (["Invalid input stream.", "Parse error."], False),
    (["Type error.", "Type error.", "Parse error.", "Time.", "Count."], False),
    (["Parse error.", "Info.", "Memory.", "Scope."], False),
    (["Info."], True),
    (["Type error.", "A label that the engine adds later."], True),
] + [(["Type error.", name], True) for name in (
    "Unknown.", "Internal error.", "I/O error.", "Invalid state.", "Not found.",
    "Invalid memory access.", "Out of range.", "Runtime error.", "No grammar.",
    "Server path.", "Warning.")])
def test_worker_unsat_core_with_no_verdict_names_a_retry(names, retry):
    class _Report:
        errors, warnings, codes = ["no verdict"], [], []
        has_error, awaiting_input = True, False

        def __str__(self):
            return ""

    report = _Report()
    if names is not None:
        report.code_names = names

    class _Result:
        value = None

        def __init__(self):
            self.report = report

        def __bool__(self):
            return False

    class _Tau:
        def unsat_core(self, spec, realizability):
            return _Result()

    out = tau_policy_worker._PolicyWorker(_Tau(), 4, 0.1).unsat_core("x")
    assert out["core"] is None
    assert out["retry"] is retry


class _BuildReport:
    def __init__(self, names, errors=("no build",)):
        self.errors, self.warnings, self.codes = list(errors), [], []
        self.has_error, self.awaiting_input = bool(errors), False
        if names is not None:
            self.code_names = list(names)

    def __str__(self):
        return ""


class _BuildResult:
    def __init__(self, value, report):
        self.value, self.report = value, report

    def __bool__(self):
        return self.value is not None


class _Slot:
    def __init__(self, name):
        self.name = name


class _BuildTau:
    """Fails at `stage` (build, prep or step) with the engine labels `names`."""

    def __init__(self, names, stage="build", asked=("i1",)):
        self.names, self.stage, self.asked = names, stage, asked

    def _fail(self):
        return _BuildResult(None, _BuildReport(self.names))

    def get_interpreter(self, spec):
        if self.stage == "build":
            return self._fail()
        return _BuildResult(object(), _BuildReport([], errors=()))

    def get_inputs_for_step(self, itp):
        if self.stage == "prep":
            return self._fail()
        return _BuildResult([_Slot(n) for n in self.asked], _BuildReport([], errors=()))

    def step(self, itp, values):
        if self.stage == "step":
            return self._fail()
        return _BuildResult({}, _BuildReport([], errors=()))


_BUILD_LABELS = [
    (["Runtime error."], True),
    (["Solver error."], True),
    (["Parse error."], False),
    (["Type error.", "Type error.", "Parse error."], False),
    (["Time.", "Info.", "Unsatisfiable.", "Unsatisfiable."], False),
    (["Type error.", "Runtime error."], True),
    (["Time.", "Info."], True),
    ([], True),
    (None, True),
]


@pytest.mark.parametrize("names,retry", _BUILD_LABELS)
def test_worker_build_failure_names_a_retry(names, retry):
    out = tau_policy_worker._PolicyWorker(_BuildTau(names), 4, 0.1).build("k", "x", True)
    assert out["ok"] is False and out["built"] is False
    assert out["retry"] is retry


@pytest.mark.parametrize("names,retry", _BUILD_LABELS)
def test_worker_probe_failure_names_a_retry(names, retry):
    tau = _BuildTau(names, stage="step")
    out = tau_policy_worker._PolicyWorker(tau, 4, 0.1).build("k", "x", True)
    assert out["ok"] is False and out["built"] is True
    assert out["error"] == "clause cannot be evaluated"
    assert out["retry"] is retry


def test_worker_probe_of_a_clause_with_no_input_stream_is_final():
    # The labels of the real engine for `o5[t]:bv[8] = { 1 }:bv[8]`.
    tau = _BuildTau(["Time.", "Invalid state."], stage="step", asked=())
    out = tau_policy_worker._PolicyWorker(tau, 4, 0.1).build("k", "x", True)
    assert out["error"] == "clause cannot be evaluated: it reads no input stream"
    assert out["retry"] is False


@pytest.mark.parametrize("names,retry", [(["Runtime error."], True), (["Parse error."], False)])
def test_worker_probe_with_a_refused_input_list_names_a_retry(names, retry):
    tau = _BuildTau(names, stage="prep")
    out = tau_policy_worker._PolicyWorker(tau, 4, 0.1).build("k", "x", True)
    # Admission and block apply show this text, so it stays.
    assert out["error"] == "clause cannot be evaluated: it reads no input stream"
    assert out["retry"] is retry


def test_worker_build_that_succeeds_names_no_retry():
    worker = tau_policy_worker._PolicyWorker(_BuildTau([], stage="none"), 4, 0.1)
    out = worker.build("k", "x", True)
    assert out["ok"] is True
    assert "retry" not in out


def test_o5_parsing():
    assert tau_policy.parse_o5("0") == 0
    assert tau_policy.parse_o5("#x000000") == 0
    assert tau_policy.parse_o5("{ #x000001 }:bv[24]") == 1
    assert tau_policy.parse_o5(None) is None
    with pytest.raises(SpeculationError):
        tau_policy.parse_o5("maybe")


def test_clause_helpers():
    assert tau_policy.clause_spec("x") == "always ( x )."
    key = tau_policy.clause_key("x")
    assert len(key) == 64 and key == tau_policy.clause_key("x")
    assert key != tau_policy.clause_key("y")


# --- recycling ------------------------------------------------------------------

def test_recycle_after_builds(make):
    ev = make(recycle_builds=2)
    pids = set()
    for i in range(5):
        ev.verdict(f"PASS{i}", {})
        pids.add(ev.worker_pid())
    assert ev.stats()["recycles"] >= 2
    assert len(pids) >= 3


def test_recycle_after_steps(make):
    ev = make(recycle_steps=3)
    ev.verdict("PASS", {})
    first = ev.worker_pid()
    for _ in range(3):
        ev.verdict("PASS", {})
    assert ev.worker_pid() != first
    assert ev.stats()["recycles"] == 1


def test_recycle_on_rss(make):
    readings = [10, 10, 5000]
    ev = make(recycle_rss_bytes=1000, rss_probe=lambda: readings.pop(0) if len(readings) > 1 else readings[0])
    ev.verdict("PASS", {})
    first = ev.worker_pid()
    ev.verdict("PASS", {})
    assert ev.worker_pid() == first
    ev.verdict("PASS", {})
    assert ev.worker_pid() != first
    assert ev.stats()["recycles"] == 1


@pytest.mark.parametrize("body", ["x", "CORE_CLASH", "CORE_NONE", "CORE_FAIL"])
def test_a_core_call_retires_its_worker(make, body):
    ev = make()
    ev.verdict("PASS", {})
    first = ev.worker_pid()
    if body == "CORE_FAIL":
        with pytest.raises(WorkerLost, match="fake core failure"):
            ev.unsat_core(body)
    else:
        ev.unsat_core(body)
    assert ev.worker_pid() is None
    assert not ev.verdict("PASS", {}).blocked
    assert ev.worker_pid() not in (None, first)
    stats = ev.stats()
    if body == "CORE_FAIL":
        # The broken worker is replaced once, and the fresh one fails too.
        assert stats["retries"] == 1 and stats["recycles"] == 0
        assert stats["spawns"] == 3
    else:
        assert stats["retries"] == 0 and stats["recycles"] == 1
        assert stats["spawns"] == 2


def test_retire_drops_the_worker_that_a_good_build_kept(make):
    ev = make()
    assert ev.validate("PASS").ok
    first = ev.worker_pid()
    assert first is not None
    ev.retire()
    assert ev.worker_pid() is None
    ev.retire()
    assert ev.validate("x").ok
    assert ev.worker_pid() not in (None, first)
    stats = ev.stats()
    assert stats["recycles"] == 1 and stats["spawns"] == 2


def _ask(ev, op, body):
    if op == "validate":
        return ev.validate(body).ok
    return not ev.verdict(body, {}).blocked


@pytest.mark.parametrize("op", ["validate", "verdict"])
def test_a_worker_error_drops_the_worker(make, op):
    ev = make()
    assert _ask(ev, op, "PASS")
    first = ev.worker_pid()
    with pytest.raises(WorkerLost, match="fake worker error"):
        _ask(ev, op, "PHASE_WORKER")
    assert ev.worker_pid() is None
    assert _ask(ev, op, "x")
    assert ev.worker_pid() not in (None, first)
    stats = ev.stats()
    assert stats["retries"] == 1 and stats["spawns"] == 3


STUB_ENGINE = textwrap.dedent('''
    import sys, types
    sys.path.insert(0, {repo!r})

    class Result:
        def __init__(self, value):
            self.value = value
            self.report = None

    def get_interpreter(spec):
        if "RAISE" in spec:
            raise RuntimeError("stub engine fault")
        return Result(object())

    def unsat_core(spec, realizability):
        if "RAISE" in spec:
            raise RuntimeError("stub engine fault")
        return Result([])

    tau = types.SimpleNamespace(
        get_interpreter=get_interpreter,
        unsat_core=unsat_core,
        get_inputs_for_step=lambda itp: Result([]),
        step=lambda itp, values: Result({{}}),
    )
    sys.modules["tau_native"] = types.SimpleNamespace(load_tau_module=lambda: tau)
    import tau_policy_worker
    sys.exit(tau_policy_worker.main())
''')


@pytest.mark.parametrize("op", ["validate", "verdict"])
def test_the_real_worker_loop_is_dropped_after_an_engine_exception(tmp_path, op):
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    stub = tmp_path / "stub_policy_worker.py"
    stub.write_text(STUB_ENGINE.format(repo=repo))
    ev = tau_policy.PolicyEvaluator(pool="admission", worker=str(stub), timeout=60)
    try:
        assert _ask(ev, op, "x")
        first = ev.worker_pid()
        with pytest.raises(WorkerLost, match="stub engine fault"):
            _ask(ev, op, "RAISE")
        assert ev.worker_pid() is None
        assert _ask(ev, op, "y")
        assert ev.worker_pid() not in (None, first)
        stats = ev.stats()
        assert stats["retries"] == 1 and stats["spawns"] == 3
        assert stats["builds"] == 1 and stats["recycles"] == 0
    finally:
        ev.close()


def test_the_real_worker_loop_reports_an_unsat_core_exception_as_lost(tmp_path):
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    stub = tmp_path / "stub_policy_worker.py"
    stub.write_text(STUB_ENGINE.format(repo=repo))
    ev = tau_policy.PolicyEvaluator(pool="admission", worker=str(stub), timeout=60)
    try:
        assert ev.unsat_core("x").core == ()
        with pytest.raises(WorkerLost, match="stub engine fault"):
            ev.unsat_core("RAISE")
        assert ev.worker_pid() is None
        assert ev.unsat_core("y").core == ()
        stats = ev.stats()
        assert stats["retries"] == 1 and stats["spawns"] == 4
        assert stats["recycles"] == 2
    finally:
        ev.close()


def test_a_core_call_counts_as_a_build():
    worker = types.SimpleNamespace(builds=0, steps=0)
    tau_policy.PolicyEvaluator._tally(worker, {"ok": True, "phase": "unsat_core", "core": []})
    tau_policy.PolicyEvaluator._tally(worker, {"ok": True, "phase": "build", "built": False})
    assert worker.builds == 1 and worker.steps == 0


@pytest.mark.parametrize("worker_alive", [True, False])
def test_a_disposed_worker_leaves_no_file_open(fake_worker, worker_alive):
    worker = tau_policy._Worker(worker=fake_worker, timeout=10)
    assert worker.call({"op": "stats"}, 10)["ok"]
    if not worker_alive:
        worker._proc.kill()
        worker._proc.wait(timeout=10)
    worker.dispose()
    assert worker._proc.stdin.closed
    assert worker._result.closed
    assert worker._proc.returncode is not None


def test_no_recycle_below_limits(make):
    ev = make(rss_probe=lambda: 1)
    for _ in range(4):
        ev.verdict("PASS", {})
    assert ev.stats()["recycles"] == 0
    assert ev.stats()["spawns"] == 1


# --- lost and timed-out workers -------------------------------------------------

def test_lost_worker_is_respawned_and_retried(make):
    ev = make()
    ev.verdict("PASS", {})
    first = ev.worker_pid()
    assert not ev.verdict("DIE_ONCE", {}).blocked
    assert ev.worker_pid() != first
    stats = ev.stats()
    assert stats["retries"] == 1 and stats["spawns"] == 2


def test_lost_twice_raises_worker_lost(make):
    ev = make()
    with pytest.raises(WorkerLost) as info:
        ev.verdict("DIE", {})
    assert not isinstance(info.value, WorkerTimeout)
    assert ev.stats()["retries"] == 1


def test_a_timeout_ends_the_call_and_drops_the_worker(make, clock):
    ev = make(timeout=0.5, clock=clock)
    start = clock.now
    with pytest.raises(WorkerTimeout) as info:
        ev.verdict("SLOW_ONCE", {})
    assert clock.requests == [("step", 0.5)]
    assert clock.now - start <= 0.5
    assert info.value.limit == 0.5 and info.value.setting is None
    assert ev.worker_pid() is None
    assert not ev.verdict("SLOW_ONCE", {}).blocked
    stats = ev.stats()
    assert stats["retries"] == 0 and stats["spawns"] == 2


def test_a_slow_worker_gives_one_timeout_with_the_full_limit(make):
    ev = make(timeout=0.5)
    with pytest.raises(WorkerTimeout) as info:
        ev.verdict("SLOW", {})
    assert info.value.limit == 0.5 and info.value.setting is None
    assert "0.5s" in str(info.value)
    assert ev.stats()["retries"] == 0


def test_a_lost_worker_is_tried_again_with_the_rest_of_the_budget(make, clock):
    ev = make(clock=clock)
    clock.after = [2.0]
    assert not ev.verdict("DIE_ONCE", {}, timeout=10).blocked
    assert clock.requests == [("step", 10.0), ("step", pytest.approx(8.0))]
    assert ev.stats()["retries"] == 1


def test_a_lost_worker_at_the_end_of_the_budget_is_not_tried_again(make, clock):
    ev = make(clock=clock)
    clock.after = [10.0]
    with pytest.raises(WorkerLost) as info:
        ev.verdict("DIE_ONCE", {}, timeout=10)
    assert not isinstance(info.value, WorkerTimeout)
    assert clock.requests == [("step", 10.0)]
    assert ev.worker_pid() is None
    stats = ev.stats()
    assert stats["retries"] == 0 and stats["spawns"] == 1


def test_a_second_try_that_runs_out_of_time_names_the_full_limit(make, clock):
    ev = make(clock=clock)
    clock.after = [0.2]
    start = clock.now
    with pytest.raises(WorkerTimeout) as info:
        ev.verdict("DIE_ONCE SLOW", {}, timeout=0.5)
    assert clock.requests == [("step", 0.5), ("step", pytest.approx(0.3))]
    assert clock.now - start == pytest.approx(0.5)
    assert info.value.limit == 0.5 and info.value.setting is None
    assert ev.worker_pid() is None
    assert ev.retries == 1


def test_the_default_budget_is_the_worker_request_ceiling(make, clock, monkeypatch):
    import config
    monkeypatch.setattr(config, "WORKER_REQUEST_CEILING", 0.5)
    ev = make(timeout=None, clock=clock)
    start = clock.now
    with pytest.raises(WorkerTimeout) as info:
        ev.verdict("SLOW", {})
    assert clock.requests == [("step", 0.5)]
    assert clock.now - start == pytest.approx(0.5)
    assert info.value.limit == 0.5
    assert info.value.setting == "TAU_WORKER_REQUEST_CEILING"
    assert "TAU_WORKER_REQUEST_CEILING" in str(info.value)


@pytest.mark.parametrize("own,given,part", [(0.3, 30, 0.3), (None, None, 0.2)])
def test_a_slow_memory_read_uses_only_its_part_of_the_budget(
        make, clock, monkeypatch, own, given, part):
    import config
    monkeypatch.setattr(config, "WORKER_REQUEST_CEILING", 2)
    monkeypatch.setattr(tau_policy, "RSS_PROBE_EVERY", 1)
    ev = make(timeout=own, clock=clock, env=dict(os.environ, FAKE_SLOW_STATS="1"))
    kwargs = {} if given is None else {"timeout": given}
    assert not ev.verdict("PASS", {}, **kwargs).blocked
    first = ev.worker_pid()
    clock.requests.clear()
    assert not ev.verdict("PASS", {}, **kwargs).blocked
    limit = 2 if given is None else given
    assert clock.requests == [("stats", pytest.approx(part)),
                              ("step", pytest.approx(limit - part))]
    assert ev.worker_pid() not in (None, first)
    assert ev.recycles == 1


@pytest.mark.parametrize("op", ["validate", "unsat_core"])
def test_a_slow_conflict_check_raises_worker_timeout(make, op):
    ev = make(timeout=None)
    with pytest.raises(WorkerTimeout):
        getattr(ev, op)("SLOW", timeout=0.5)


def test_per_call_timeout_overrides_default(make):
    ev = make(timeout=None)
    with pytest.raises(WorkerTimeout):
        ev.verdict("SLOW", {}, timeout=0.5)


# --- fresh-worker fallback ------------------------------------------------------

def test_warm_build_failure_succeeds_in_a_fresh_worker(make):
    ev = make()
    ev.verdict("PASS", {})
    warm = ev.worker_pid()
    result = ev.verdict("FAIL_WARM BLOCK", {})
    assert result.blocked
    assert ev.worker_pid() != warm
    assert ev.stats()["fresh_fallbacks"] == 1


def test_warm_build_failure_that_fails_fresh_is_the_answer(make):
    ev = make()
    ev.verdict("PASS", {})
    with pytest.raises(tau_policy.PolicyBuildError):
        ev.verdict("FAIL_ALWAYS", {})
    stats = ev.stats()
    assert stats["fresh_fallbacks"] == 1 and stats["spawns"] == 2


def test_warm_step_refusal_succeeds_in_a_fresh_worker(make):
    ev = make()
    ev.verdict("PASS", {})
    warm = ev.worker_pid()
    result = ev.verdict("STEPFAIL_WARM BLOCK", {})
    assert result.blocked
    assert ev.worker_pid() != warm
    assert ev.stats()["fresh_fallbacks"] == 1


def test_warm_step_refusal_that_fails_fresh_is_the_answer(make):
    ev = make()
    ev.verdict("PASS", {})
    with pytest.raises(tau_policy.PolicyStepError):
        ev.verdict("STEPFAIL", {})
    stats = ev.stats()
    assert stats["fresh_fallbacks"] == 1 and stats["spawns"] == 2


_WARM_FAILURES = [("verdict", "FAIL_WARM BLOCK"), ("verdict", "STEPFAIL_WARM BLOCK"),
                  ("validate", "FAIL_WARM"), ("validate", "NOINPUT_WARM")]


def _ask_within(ev, op, body, timeout):
    if op == "validate":
        return ev.validate(body, timeout=timeout)
    return ev.verdict(body, {}, timeout=timeout)


@pytest.mark.parametrize("op,body", _WARM_FAILURES)
def test_a_warm_failure_with_no_time_left_gives_no_answer(make, clock, op, body):
    ev = make(clock=clock)
    ev.verdict("PASS", {})
    clock.requests.clear()
    clock.after = [10.0]
    with pytest.raises(WorkerTimeout) as info:
        _ask_within(ev, op, body, 10)
    assert info.value.limit == 10 and info.value.setting is None
    assert [request for request, _ in clock.requests] == [
        "build" if op == "validate" else "step"]
    assert ev.worker_pid() is None
    stats = ev.stats()
    assert stats["fresh_fallbacks"] == 0 and stats["spawns"] == 1


@pytest.mark.parametrize("op,body", _WARM_FAILURES)
def test_a_fresh_fallback_gets_only_the_rest_of_the_budget(make, clock, op, body):
    ev = make(clock=clock)
    ev.verdict("PASS", {})
    clock.requests.clear()
    clock.after = [0.2]
    start = clock.now
    with pytest.raises(WorkerTimeout) as info:
        _ask_within(ev, op, body + " LAG_FRESH", 0.5)
    assert [timeout for _, timeout in clock.requests] == [
        0.5, pytest.approx(0.3)]
    assert clock.now - start == pytest.approx(0.5)
    assert info.value.limit == 0.5 and info.value.setting is None
    assert ev.worker_pid() is None
    stats = ev.stats()
    assert stats["fresh_fallbacks"] == 1 and stats["spawns"] == 2


def test_refused_step_in_a_fresh_worker_is_not_retried(make):
    ev = make()
    with pytest.raises(tau_policy.PolicyStepError):
        ev.verdict("STEPFAIL", {})
    stats = ev.stats()
    assert stats["fresh_fallbacks"] == 0 and stats["spawns"] == 1


def test_validate_refuses_a_clause_that_cannot_be_stepped(make):
    ev = make()
    bad = ev.validate("NOINPUT")
    assert not bad.ok
    assert bad.error == "clause cannot be evaluated: it reads no input stream"
    assert ev.stats()["fresh_fallbacks"] == 0


def test_a_clause_that_is_not_probed_still_gives_verdicts(make):
    ev = make()
    assert not ev.verdict("NOINPUT PASS", {}).blocked


def test_probe_failure_in_a_warm_worker_is_retried_fresh(make):
    ev = make()
    ev.validate("PASS")
    assert ev.validate("NOINPUT_WARM").ok
    assert ev.stats()["fresh_fallbacks"] == 1


def test_validate_falls_back_to_a_fresh_worker(make):
    ev = make()
    ev.validate("PASS")
    assert ev.validate("FAIL_WARM").ok
    assert ev.stats()["fresh_fallbacks"] == 1


def test_build_failure_in_a_fresh_worker_is_final(make):
    ev = make()
    bad = ev.validate("FAIL_ALWAYS")
    assert not bad.ok
    stats = ev.stats()
    assert stats["fresh_fallbacks"] == 0 and stats["spawns"] == 1


def test_a_failed_build_drops_its_worker(make):
    ev = make()
    assert not ev.validate("FAIL_ALWAYS").ok
    assert ev.worker_pid() is None
    assert ev.validate("PASS").ok
    stats = ev.stats()
    assert stats["spawns"] == 2 and stats["recycles"] == 1
    assert stats["fresh_fallbacks"] == 0


def test_a_failed_verdict_build_drops_its_worker(make):
    ev = make()
    with pytest.raises(tau_policy.PolicyBuildError):
        ev.verdict("FAIL_ALWAYS", {})
    assert ev.worker_pid() is None
    assert not ev.verdict("PASS", {}).blocked
    assert ev.stats()["spawns"] == 2


def test_a_build_that_fails_also_fresh_drops_the_fresh_worker(make):
    ev = make()
    ev.verdict("PASS", {})
    assert not ev.validate("FAIL_ALWAYS").ok
    assert ev.worker_pid() is None
    stats = ev.stats()
    assert stats["fresh_fallbacks"] == 1 and stats["spawns"] == 2
    assert stats["recycles"] == 1


def test_a_build_that_succeeds_fresh_keeps_the_fresh_worker(make):
    ev = make()
    ev.verdict("PASS", {})
    assert ev.validate("FAIL_WARM").ok
    assert ev.worker_pid() is not None
    assert ev.stats()["recycles"] == 0


def test_a_clause_that_builds_but_cannot_be_stepped_keeps_its_worker(make):
    ev = make()
    assert not ev.validate("NOINPUT").ok
    assert ev.worker_pid() is not None
    assert ev.stats()["recycles"] == 0


def test_a_refused_step_keeps_its_worker(make):
    ev = make()
    with pytest.raises(tau_policy.PolicyStepError):
        ev.verdict("STEPFAIL", {})
    assert ev.worker_pid() is not None
    assert ev.stats()["recycles"] == 0


# --- pools ----------------------------------------------------------------------

def test_pools_never_share_a_worker(make):
    apply_pool = make(pool="apply")
    admission = make(pool="admission")
    apply_pool.verdict("PASS", {})
    admission.verdict("PASS", {})
    assert apply_pool.worker_pid() != admission.worker_pid()
    assert apply_pool.stats()["pool"] == "apply"
    assert admission.stats()["pool"] == "admission"


def test_pool_registry_is_a_singleton_per_name():
    try:
        a = tau_policy.get_policy_evaluator("apply")
        assert a is tau_policy.get_policy_evaluator("apply")
        b = tau_policy.get_policy_evaluator("admission")
        assert b is not a
        c = tau_policy.get_policy_evaluator("conflict")
        assert c is not a and c is not b
        assert c.pool == "conflict"
        with pytest.raises(ValueError):
            tau_policy.get_policy_evaluator("other")
    finally:
        tau_policy.close_policy_evaluators()
    assert tau_policy.get_policy_evaluator("apply") is not a
    tau_policy.close_policy_evaluators()


# --- mock parity ----------------------------------------------------------------

def test_mock_has_the_same_public_surface():
    real = {n for n in dir(tau_policy.PolicyEvaluator) if not n.startswith("_")}
    mock = {n for n in dir(MockPolicyEvaluator) if not n.startswith("_")}
    assert {"validate", "verdict", "unsat_core", "retire", "stats", "close"} <= real & mock


def test_mock_behaviour():
    mock = MockPolicyEvaluator()
    assert mock.validate("x").ok
    assert not mock.validate("").ok
    mock.fail_build("bad", "nope")
    assert mock.validate("bad") == tau_policy.PolicyBuild(ok=False, error="nope")
    mock.fail_build("limit", "Runtime error", retry=True)
    assert mock.validate("limit") == tau_policy.PolicyBuild(
        ok=False, error="Runtime error", retry=True)
    with pytest.raises(tau_policy.PolicyBuildError):
        mock.verdict("bad", {})
    assert not mock.verdict("x", {"i1": "1"}).blocked
    mock.set_verdict("x", "0")
    assert mock.verdict("x", {}).blocked
    mock.set_verdict("y", lambda inputs: "0" if inputs.get("i1") == "9" else "1")
    assert mock.verdict("y", {"i1": "9"}).blocked
    assert not mock.verdict("y", {"i1": "8"}).blocked
    assert mock.verdict_calls[1] == ("x", {"i1": "1"})
    assert set(mock.stats()) >= {"pool", "spawns", "recycles", "retries", "fresh_fallbacks"}
    mock.fail_step("refused", "engine says no")
    with pytest.raises(tau_policy.PolicyStepError):
        mock.verdict("refused", {})
    assert mock.validate("refused").ok
    assert mock.unsat_core("x") == tau_policy.PolicyCore(core=None, error=MOCK_NO_VERDICT)
    assert mock.unsat_core("bad") == tau_policy.PolicyCore(core=None, error="nope")
    mock.set_core("x", [])
    assert mock.unsat_core("x") == tau_policy.PolicyCore(core=())
    mock.set_core("y", ["always a"], ["w"])
    assert mock.unsat_core("y") == tau_policy.PolicyCore(core=("always a",), warnings=("w",))
    mock.set_core("y", None)
    assert mock.unsat_core("y") == tau_policy.PolicyCore(core=None, retry=True)
    mock.set_core("bad", ["always c"])
    assert mock.unsat_core("bad").core == ("always c",)
    assert mock.core_calls == ["x", "bad", "x", "y", "y", "bad"]
    mock.retire()
    mock.retire()
    assert mock.retire_calls == 2
    mock.close()
    assert mock.closed
