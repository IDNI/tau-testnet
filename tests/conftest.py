"""Shared pytest fixtures and libp2p test helpers for the Tau Testnet test-suite.

Test helpers (`wait_for_addrs`, `connect_peers`, `stream_rpc`) live here and
delegate to `network.libp2p_compat` for the underlying primitives. Tests should
import these instead of inlining their own listen-addr / connect / RPC helpers.
"""
from __future__ import annotations

import errno
import contextlib
import importlib
import os
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import List

import multiaddr
import pytest
import trio

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
import db
import tau_logging


@pytest.fixture(scope="session", autouse=True)
def test_environment(tmp_path_factory) -> Iterator[None]:
    """Ensure tests run with the dedicated 'test' configuration and logging."""
    original_env = os.environ.get("TAU_ENV")
    os.environ["TAU_ENV"] = "test"
    # Orchestration/network/state tests default to the deterministic test
    # validator (mock) — running the real engine on them is meaningless and,
    # for rule-accumulating stress tests, pathologically slow. The tests that
    # actually validate Tau semantics opt into the real engine themselves,
    # either by instantiating tau_native.TauInterface directly or by setting
    # TAU_FORCE_TEST=0 in their own setup.
    os.environ.setdefault("TAU_FORCE_TEST", "1")

    # Per-worker default DB so tests that never pick a path don't share a repo-root file.
    original_db_path = os.environ.get("TAU_DB_PATH")
    os.environ["TAU_DB_PATH"] = str(tmp_path_factory.mktemp("default_db") / "node.db")
    # In-process Tau calls write their status file outside the checkout.
    original_data_dir = os.environ.get("TAU_DATA_DIR")
    os.environ["TAU_DATA_DIR"] = str(tmp_path_factory.mktemp("default_data"))

    config.reload_settings(env="test")
    tau_logging.configure(config.LOGGING, force=True)

    yield

    if original_db_path is None:
        os.environ.pop("TAU_DB_PATH", None)
    else:
        os.environ["TAU_DB_PATH"] = original_db_path
    if original_data_dir is None:
        os.environ.pop("TAU_DATA_DIR", None)
    else:
        os.environ["TAU_DATA_DIR"] = original_data_dir
    if original_env is None:
        os.environ.pop("TAU_ENV", None)
        config.reload_settings(env="development")
    else:
        os.environ["TAU_ENV"] = original_env
        config.reload_settings(env=original_env)


def worker_fork_unavailable() -> str | None:
    """The feature that a fork of a speculation worker needs and this platform lacks."""
    if not hasattr(os, "pidfd_open"):
        return "os.pidfd_open"
    if not os.path.isdir("/proc/self/task"):
        return "/proc/self/task"
    return None


_MISSING_FOR_FORK = worker_fork_unavailable()
needs_worker_fork = pytest.mark.skipif(
    _MISSING_FOR_FORK is not None,
    reason=f"a speculation worker cannot fork here: {_MISSING_FOR_FORK} is missing",
)


def pipe_size_unavailable() -> str | None:
    """The call that reads the buffer size of a pipe and this platform lacks."""
    try:
        import fcntl
    except ImportError:
        return "fcntl"
    if not hasattr(fcntl, "F_GETPIPE_SZ"):
        return "fcntl.F_GETPIPE_SZ"
    return None


_MISSING_FOR_PIPE_SIZE = pipe_size_unavailable()
needs_pipe_size = pytest.mark.skipif(
    _MISSING_FOR_PIPE_SIZE is not None,
    reason=f"the pipe buffer size cannot be read here: {_MISSING_FOR_PIPE_SIZE} is missing",
)


def tau_manager_threads() -> List[threading.Thread]:
    """Live threads that run `tau_manager.start_and_manage_tau_process`."""
    return [
        t for t in threading.enumerate()
        if t.name.endswith("(start_and_manage_tau_process)")
    ]


def stop_tau_manager_thread(thread: threading.Thread, timeout: float = 30.0) -> bool:
    """Stop and join one manager thread. Return True when it ended."""
    import tau_manager

    tau_manager.request_shutdown()
    thread.join(timeout)
    return not thread.is_alive()


def _fail_on_new_tau_manager_threads(before: set, where: str) -> None:
    leaked = [t for t in tau_manager_threads() if t not in before]
    if not leaked:
        return
    stuck = [t.name for t in leaked if not stop_tau_manager_thread(t)]
    pytest.fail(
        f"{where} left Tau manager threads alive: {[t.name for t in leaked]}"
        + (f"; these did not stop: {stuck}" if stuck else ""),
        pytrace=False,
    )


@pytest.fixture(autouse=True)
def no_leaked_tau_manager_thread(request) -> Iterator[None]:
    """Fail a test that leaves a Tau manager thread alive.

    A left-over manager reads the database that a later test closes, and
    SQLite then crashes the whole process.
    """
    before = set(tau_manager_threads())
    yield
    _fail_on_new_tau_manager_threads(before, request.node.nodeid)


@pytest.fixture(autouse=True, scope="module")
def no_leaked_tau_manager_thread_in_module(request) -> Iterator[None]:
    """The same check for a manager that setUpClass or a module fixture starts."""
    before = set(tau_manager_threads())
    yield
    _fail_on_new_tau_manager_threads(before, request.node.nodeid)


def active_patches() -> list:
    """Started `unittest.mock` patches that no `stop()` ended, oldest first."""
    from unittest import mock

    # Python has no public API for this list. patch.stopall() reads the same list.
    return list(mock._patch._active_patches)


def _describe_patch(started) -> List[str]:
    if hasattr(started, "in_dict"):
        if started.in_dict is os.environ:
            return ["os.environ"]
        return [f"dict {type(started.in_dict).__name__}"]
    # patch.multiple keeps its other attributes in additional_patchers.
    names = []
    for one in [started] + list(started.additional_patchers):
        target = getattr(one, "target", None)
        names.append(f"{getattr(target, '__name__', type(target).__name__)}.{one.attribute}")
    return names


def _fail_on_new_patches(before: set, where: str) -> None:
    leaked = [p for p in active_patches() if p not in before]
    if not leaked:
        return
    names = sorted(name for p in leaked for name in _describe_patch(p))
    # Two patches of one attribute restore the original only in reverse order.
    for started in reversed(leaked):
        started.stop()
    pytest.fail(f"{where} left mock patches active: {names}", pytrace=False)


@pytest.fixture(autouse=True)
def no_leaked_patch(request) -> Iterator[None]:
    """Fail a test that leaves a `unittest.mock` patch active.

    A left-over patch changes the module globals of every later test.
    """
    before = set(active_patches())
    yield
    _fail_on_new_patches(before, request.node.nodeid)


@pytest.fixture(autouse=True, scope="class")
def no_leaked_patch_in_class(request) -> Iterator[None]:
    """The same check for a patch that setUpClass or a class fixture starts."""
    before = set(active_patches())
    yield
    _fail_on_new_patches(before, request.node.nodeid)


@pytest.fixture(autouse=True, scope="module")
def no_leaked_patch_in_module(request) -> Iterator[None]:
    """The same check for a patch that a module fixture starts."""
    before = set(active_patches())
    yield
    _fail_on_new_patches(before, request.node.nodeid)


@pytest.fixture(autouse=True)
def reset_tau_stream_types() -> Iterator[None]:
    """Start every test from an engine that has typed no stream.

    Stream types are process-global and the first spec that types a stream
    pins it, so without this a test's outcome depends on which tests ran
    before it in the same process: one that types o5 as bv[16] leaves
    every later bv[24] o5 spec uncompilable for the rest of the run.
    Interpreters already built keep their own streams. Tau builds that
    predate reset_definitions() are left as they are.
    """
    reset = getattr(sys.modules.get("tau"), "reset_definitions", None)
    if reset is not None:
        reset()
    yield


@pytest.fixture(autouse=True)
def reset_estimate_limits() -> Iterator[None]:
    """The estimate budget of each sender key is process-global."""
    sendtx = sys.modules.get("commands.sendtx")
    if sendtx is not None:
        sendtx.reset_estimate_limits()
    yield


@pytest.fixture(autouse=True)
def reset_clause_build_limits() -> Iterator[None]:
    """The failed clause builds of each sender key are process-global."""
    sendtx = sys.modules.get("commands.sendtx")
    if sendtx is not None:
        sendtx.reset_clause_build_limits()
    yield


@pytest.fixture(autouse=True)
def restore_lifecycle_manager() -> Iterator[None]:
    """Keep the validator set of one test out of later tests.

    Tests rebind the manager or assign its fields in place. A left-over set
    without the local miner makes block production refuse to propose.
    """
    import chain_state

    manager = chain_state._lifecycle_manager
    fields = dict(vars(manager))
    yield
    vars(manager).update(fields)
    chain_state._lifecycle_manager = manager


@pytest.fixture(autouse=True)
def restore_genesis_reload_values(monkeypatch):
    """A reload reads these from the last genesis loaded, so one test's genesis must not reach the next."""
    import chain_state
    for name in ("_genesis_approval_slots_active", "_genesis_faucet_amount"):
        monkeypatch.setattr(chain_state, name, getattr(chain_state, name))


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "restore_thread: run the reorg mempool restore on its own thread, as a node does",
    )


@pytest.fixture(autouse=True)
def inline_reorg_restore(monkeypatch, request):
    """Run the reorg mempool restore inline: a test reads the mempool right
    after the reorg, and its tearDown closes the database that the restore reads."""
    import chain_state
    if request.node.get_closest_marker("restore_thread") is None:
        monkeypatch.setattr(chain_state._restore_worker, "submit", chain_state._restore_orphaned)
    yield
    idle = chain_state.wait_for_mempool_restore(timeout=60)
    if not idle:
        # Drop the open jobs, so the next test does not wait for them.
        chain_state.stop_mempool_restore(timeout=5)
    else:
        # A node stop in a test is final. The next test needs a live worker.
        chain_state.stop_mempool_restore(timeout=5, final=False)
    assert idle, "the reorg mempool restore did not end"


@pytest.fixture(autouse=True)
def mock_consensus_for_unrelated_tests(monkeypatch, request):
    """Automatically allow block creation turns in non-consensus tests to avoid breaking mempool/faucet tests."""
    if hasattr(request, "module") and request.module and "test_poa" not in request.module.__name__ and "test_network" not in request.module.__name__:
        try:
            monkeypatch.setattr("consensus.engine.TauConsensusEngine.query_eligibility", lambda *args, **kwargs: True)
        except AttributeError:
            pass


@pytest.fixture
def allow_history_rules(monkeypatch):
    """Let a rule that reads an earlier step through admission and apply.

    Evaluator-continuity tests need a stateful evaluator behind the real entry
    points, which the rule-fragment screen refuses for user rules.
    """
    import re
    from types import SimpleNamespace

    import consensus.admission

    def parse_without_screen(unit_text):
        found = re.search(r"i12\[t\]:bv\[384\] = \{ #x([0-9A-Fa-f]+) \}", unit_text)
        guard = int(found.group(1), 16) if found else None
        return SimpleNamespace(sender_guard=guard), None

    monkeypatch.setattr(consensus.admission, "screen_rule_fragment", lambda _unit_text: None)
    monkeypatch.setattr(consensus.admission, "_parse_fragment", parse_without_screen)


class FakeEngine:
    """Stand-in for `tau_native.TauInterface` that fails on concurrent entry.

    Mimics the FD-1 corruption the real capture produced: whoever finds another
    thread already inside raises the exact OSError. Shared by the engine-
    serialization and block-production-serialization suites; `dwell` widens the
    race window.
    """

    def __init__(self, dwell: float = 0.02):
        self._dwell = dwell
        self._counter_lock = threading.Lock()
        self._inside = 0
        self.max_concurrent = 0
        self.calls = 0
        self.overlaps: List[str] = []
        self.sources: List[str] = []

    def _enter(self, what: str) -> None:
        with self._counter_lock:
            self._inside += 1
            self.calls += 1
            self.max_concurrent = max(self.max_concurrent, self._inside)
            overlapping = self._inside > 1
        if overlapping:
            self.overlaps.append(what)
            with self._counter_lock:
                self._inside -= 1
            raise OSError(errno.EBADF, "Bad file descriptor")

    def _exit(self) -> None:
        with self._counter_lock:
            self._inside -= 1

    def _run(self, what: str, source: str = "-"):
        self.sources.append(source)
        self._enter(what)
        try:
            time.sleep(self._dwell)  # widen the race window
        finally:
            self._exit()

    # --- TauInterface surface used by tau_manager ---
    def communicate(self, rule_text=None, target_output_stream_index=0,
                    input_stream_values=None, source="unknown",
                    apply_rules_update=True, node_generated=False):
        self._run(f"communicate(o{target_output_stream_index})", source)
        return "1"

    def communicate_multi(self, rule_text=None, input_stream_values=None,
                          source="unknown", apply_rules_update=True,
                          node_generated=False):
        self._run("communicate_multi", source)
        return {1: "1", 6: "1", 7: "1"}

    def update_spec(self, new_spec):
        self._run("update_spec")

    def get_current_spec(self):
        return "always o0[t] = 1."

    @staticmethod
    def preprocess_spec_text(spec_text: str) -> str:
        return (spec_text or "").replace("\n", " ")


@pytest.fixture
def fake_engine(monkeypatch):
    """Install a FakeEngine under tau_manager's real (locking) comm paths."""
    import tau_evaluator_state
    import tau_manager

    engine = FakeEngine()
    monkeypatch.setattr(tau_manager, "tau_direct_interface", engine)
    monkeypatch.setattr(tau_manager, "tau_test_mode", False)
    monkeypatch.setattr(tau_manager, "_rules_handler", None)
    # The stream widths and the service state of an earlier interpreter in this
    # process do not describe the fake one.
    monkeypatch.setattr(tau_manager, "_evaluator_state",
                        tau_evaluator_state.EvaluatorState())
    monkeypatch.setattr(tau_manager, "_runtime_shrunk_streams", frozenset())
    monkeypatch.setattr(tau_manager, "_current_prepared_spec", None)
    was_ready = tau_manager.tau_ready.is_set()
    was_out_of_service = tau_manager.inprocess_out_of_service.is_set()
    tau_manager.tau_ready.set()
    tau_manager.inprocess_out_of_service.clear()
    yield engine
    if not was_ready:
        tau_manager.tau_ready.clear()
    if was_out_of_service:
        tau_manager.inprocess_out_of_service.set()
    else:
        tau_manager.inprocess_out_of_service.clear()


@contextlib.contextmanager
def fake_preflight_engine() -> Iterator:
    """A FakeEngine whose preflight worker admits each rule; yields the worker.

    The sendtx preflight runs in full and only the native worker process is
    fake, so a test needs no native build and can check what the worker got.
    """
    from unittest.mock import patch

    import tau_manager
    import tau_speculation

    receipt = tau_speculation.RevisionReceipt(
        outcome=tau_speculation.ACCEPTED_CHANGED, capture_complete=True
    )
    with patch.object(tau_manager, "tau_direct_interface", FakeEngine(dwell=0)), \
            patch.object(tau_speculation, "validate_once", autospec=True,
                         return_value=receipt) as worker:
        yield worker


def preflight_candidate(worker) -> str:
    """The rule text that the last call of the fake preflight worker got."""
    import inspect

    import tau_speculation

    bound = inspect.signature(tau_speculation.validate_once).bind(
        *worker.call_args.args, **worker.call_args.kwargs
    )
    return bound.arguments["candidate"]


@pytest.fixture
def node_state(tmp_path, monkeypatch, fake_engine):
    """Minimal in-process node: temp DB, genesis, dummy miner key, fake engine."""
    import chain_state

    prev_db_path = config.STRING_DB_PATH
    prev_conn = db._db_conn
    prev_privkey = config.MINER_PRIVKEY
    prev_chain_globals = (
        chain_state._balances,
        chain_state._sequence_numbers,
        chain_state._application_rules_state,
        chain_state._lifecycle_manager,
        chain_state._refused_blocks,
    )

    config.set_database_path(str(tmp_path / "node_state.sqlite"))
    db._db_conn = None
    db.init_db()
    db.clear_mempool()
    config.MINER_PRIVKEY = "0" * 63 + "1"
    # conftest defaults the suite to the mock validator; these tests exercise the
    # real admission / block-production paths, so they must actually call Tau.
    monkeypatch.setenv("TAU_FORCE_TEST", "0")

    from consensus.governance import ConsensusLifecycleManager
    chain_state._balances = {}
    chain_state._sequence_numbers = {}
    chain_state._application_rules_state = ""
    chain_state._refused_blocks = {}
    # A prior test that loaded genesis leaves active_validators populated, which
    # makes the PoA gate refuse to propose for our dummy miner.
    chain_state._lifecycle_manager = ConsensusLifecycleManager()
    chain_state.load_genesis("data/genesis.json")
    chain_state._lifecycle_manager = ConsensusLifecycleManager()

    yield fake_engine

    if db._db_conn is not None:
        db._db_conn.close()
    db._db_conn = prev_conn
    config.set_database_path(prev_db_path)
    config.MINER_PRIVKEY = prev_privkey
    (
        chain_state._balances,
        chain_state._sequence_numbers,
        chain_state._application_rules_state,
        chain_state._lifecycle_manager,
        chain_state._refused_blocks,
    ) = prev_chain_globals


@pytest.fixture()
def temp_database(tmp_path) -> Iterator[str]:
    """Provide a temporary SQLite database path and ensure cleanup."""
    original_path = config.STRING_DB_PATH
    db_path = tmp_path / "node.sqlite"
    config.set_database_path(str(db_path))

    if getattr(db, "_db_conn", None) is not None:
        db._db_conn.close()
        db._db_conn = None

    db.init_db()
    yield str(db_path)

    if getattr(db, "_db_conn", None) is not None:
        db._db_conn.close()
        db._db_conn = None
    config.set_database_path(original_path)


@pytest.fixture
def mock_policy_evaluators() -> Iterator[None]:
    """Serve o5 clause verdicts from the mock in both pools, whatever TAU_FORCE_TEST says."""
    from consensus import sender_policy
    from consensus.policy_mock import MockPolicyEvaluator

    pools = ("apply", "admission")
    for pool in pools:
        sender_policy.set_evaluator(pool, MockPolicyEvaluator(pool=pool))
    yield
    for pool in pools:
        sender_policy.set_evaluator(pool, None)


@contextlib.contextmanager
def chain_state_maps_restored() -> Iterator[None]:
    """Put the shared balance, sequence and transfer-time maps back as they were."""
    import chain_state

    maps = [getattr(chain_state, name)
            for name in ("_balances", "_sequence_numbers", "_last_transfer_ts")]
    saved = [dict(m) for m in maps]
    try:
        yield
    finally:
        for m, contents in zip(maps, saved):
            m.clear()
            m.update(contents)


@pytest.fixture(autouse=True)
def restore_chain_state_maps() -> Iterator[None]:
    """A test that credits an address directly must not change what a later test reads."""
    with chain_state_maps_restored():
        yield


@contextlib.contextmanager
def chain_state_globals_restored(monkeypatch) -> Iterator[None]:
    """Later modules read chain_state globals directly, so rebinds and refills must not leak."""
    import chain_state

    for name in (
        "_lifecycle_manager",
        "_application_rules_state",
        "_consensus_rules_state",
        "_active_consensus_id",
        "_tau_engine_state_hash",
        "_canonical_head_hash",
        "_genesis_accounts_state",
        "_genesis_active_validators",
        "_genesis_vote_quorum",
        "_genesis_eligibility_mode",
        "_genesis_fee_beneficiary",
        "_genesis_application_rules",
        "_genesis_consensus_rules",
        "_genesis_faucet_amount",
        "_genesis_approval_slots_active",
        "_sweep_owed",
        "_committed_head_hashes",
        "_dht_client",
    ):
        monkeypatch.setattr(chain_state, name, getattr(chain_state, name))

    # The module changes these in place and never rebinds them.
    shared_dicts = [
        getattr(chain_state, name)
        for name in ("_balances", "_sequence_numbers", "_last_transfer_ts",
                     "_refused_blocks")
    ]
    saved = [dict(d) for d in shared_dicts]
    try:
        yield
    finally:
        for d, contents in zip(shared_dicts, saved):
            d.clear()
            d.update(contents)


@pytest.fixture
def isolated_chain_state(monkeypatch) -> Iterator[None]:
    with chain_state_globals_restored(monkeypatch):
        yield


@pytest.fixture
def isolate_db(tmp_path) -> Iterator[None]:
    """Give the test its own SQLite DB with the genesis state loaded."""
    import chain_state as chain_state_module
    import config as config_module
    import db as db_module

    orig_env = os.environ.get("TAU_DB_PATH")
    os.environ["TAU_DB_PATH"] = str(tmp_path / "p2p_test.db")

    # Close any existing connection before reloading to avoid leaks
    if getattr(db_module, "_db_conn", None):
        try:
            db_module._db_conn.close()
        except Exception:
            pass

    importlib.reload(config_module)
    importlib.reload(db_module)
    importlib.reload(chain_state_module)

    db_module.init_db()
    chain_state_module.load_genesis("data/genesis.json")

    genesis_hash = db_module.get_genesis_hash()
    db_module.save_canonical_state_atomically(genesis_hash, 0, {}, {}, "", "", "", [], [], [], [])
    chain_state_module._canonical_head_hash = genesis_hash
    yield

    if getattr(db_module, "_db_conn", None):
        try:
            db_module._db_conn.close()
        except Exception:
            pass

    if orig_env is None:
        os.environ.pop("TAU_DB_PATH", None)
    else:
        os.environ["TAU_DB_PATH"] = orig_env
    importlib.reload(config_module)
    importlib.reload(db_module)


# --------------------------------------------------------------------------
# libp2p test helpers (A8) — single source of truth, sourced from
# network.libp2p_compat where possible.
# --------------------------------------------------------------------------


async def wait_for_addrs(host, *, timeout: float = 5.0) -> List[multiaddr.Multiaddr]:
    """Poll until the host reports at least one observed listen address.

    Thin wrapper over `network.libp2p_compat.wait_for_listening` so tests can
    import this single name from conftest.
    """
    from network.libp2p_compat import wait_for_listening
    return await wait_for_listening(host, timeout=timeout)


async def connect_peers(host_a, host_b) -> None:
    """Resolve host_b's listen addrs, register them in host_a's peerstore, connect."""
    from libp2p.peer.peerinfo import PeerInfo
    addrs_b = await wait_for_addrs(host_b)
    peer_info = PeerInfo(host_b.get_id(), addrs_b)
    host_a.get_peerstore().add_addrs(peer_info.peer_id, peer_info.addrs, 60)
    await host_a.connect(peer_info)


async def stream_rpc(
    host,
    peer_id,
    protocol: str,
    payload: bytes,
    *,
    read_timeout: float = 5.0,
) -> bytes:
    """Open a new stream to `peer_id`, write payload, read response, close."""
    stream = await host.new_stream(peer_id, [protocol])
    await stream.write(payload)
    try:
        with trio.fail_after(read_timeout):
            data = await stream.read()
    finally:
        await stream.close()
    return data or b""


_exit_status = 0

def pytest_sessionfinish(session, exitstatus):
    global _exit_status
    _exit_status = exitstatus

def pytest_unconfigure(config):
    """
    Bypass standard Python exit to avoid native segfaults caused by 
    upstream tau-lang destructors when tearing down global test state.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(_exit_status)
