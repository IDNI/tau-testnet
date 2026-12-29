"""A real SIGKILL of a process that runs a reorg, then a plain restart in a new
process. The stored state is the complete old state or the complete new state,
so the restart needs no flag and the committed anchors agree."""
import contextlib
import ctypes
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from unittest.mock import patch

import pytest

import chain_state
import config
import db
import tau_authority as auth
from test_replay_state_isolation import (  # noqa: F401 - the engine fixture
    PROPOSER, REPO, _env, _failing_replay, _fork, _native_available, _owner, engine,
)

THIS = os.path.relpath(__file__, REPO)
CHILD_SECONDS = 600
PREFIX = "REORG_KILL "
_OUTPUT = []  # the last output lines of a child, for a failure message
GENESIS_SEEDS = ("_genesis_accounts_state", "_genesis_active_validators", "_genesis_vote_quorum",
                 "_genesis_eligibility_mode", "_genesis_fee_beneficiary")


def _say(line):
    print(f"{PREFIX}{line}", flush=True)


def _stop_here(point):
    _say(f"AT {point}")
    threading.Event().wait()


@contextlib.contextmanager
def _hold_at(point, block_hash):
    if point == "replay":
        def hold(blk):
            if blk.block_hash == block_hash:
                _stop_here(point)
        with _failing_replay([], on_replay=hold):
            yield
    elif point == "swap":
        real_write = db._write_canonical_state_rows

        def write(*a, **k):
            real_write(*a, **k)
            _stop_here(point)  # inside the swap transaction, before its commit
        with patch.object(db, "_write_canonical_state_rows", write):
            yield
    else:
        with patch.object(db, "_confirm_rule_clauses", lambda canonical: _stop_here(point)):
            yield


@pytest.mark.skipif("REORG_KILL_POINT" not in os.environ, reason="runs only as a child")
def test_kill_child(engine):
    if engine != "native":
        pytest.skip("the child runs on native")
    point = os.environ["REORG_KILL_POINT"]
    chain = _announce(_chain_with_validators())
    with _hold_at(point, chain["n2"].block_hash):
        chain_state.maybe_update_canonical_head()
    _say("END")


def _chain_with_validators():
    """The fork of the isolation tests, with the validator set that a real start needs."""
    chain_state._genesis_active_validators = [PROPOSER]
    chain_state._lifecycle_manager.active_validators = [PROPOSER]
    return _fork()


def _announce(chain):
    _say(f"DB {config.STRING_DB_PATH}")
    _say(" ".join(f"{name}={blk.block_hash}" for name, blk in chain.items()))
    _say("SEEDS " + json.dumps({name: getattr(chain_state, name) for name in GENESIS_SEEDS}))
    return chain


def _forget(tip=None):
    """No journal and no records, or only those of the blocks before `tip`."""
    where, args = (" WHERE tip = ?", (tip,)) if tip else ("", ())
    with db._db_lock, db._db_conn:
        db._db_conn.execute("DELETE FROM tau_journal_v1" + where, args)
        db._db_conn.execute("DELETE FROM block_commits_v1" + where, args)


@pytest.mark.skipif("REORG_START_MODE" not in os.environ, reason="runs only as a child")
def test_start_kill_child(engine):
    if engine != "native":
        pytest.skip("the child runs on native")
    mode, point = os.environ["REORG_START_MODE"], os.environ["REORG_KILL_POINT"]
    chain = _chain_with_validators()
    _forget(chain["o1"].block_hash if mode == auth.REBUILD_DISCARD else None)
    _announce(chain)
    owner = _owner()
    auth.reset(owner)
    with _hold_at(point, chain["o1"].block_hash):
        owner.initialize(cwd=REPO, env=_env(), rebuild=mode)
    _say("END")


@pytest.mark.skipif("REORG_RESTART_DB" not in os.environ, reason="runs only as a child")
def test_restart_child():
    """The start of server.py: the state load, then the authority from the committed state."""
    prev_path, prev_conn = config.STRING_DB_PATH, db._db_conn
    config.set_database_path(os.environ["REORG_RESTART_DB"])
    db._db_conn = None
    db.init_db()
    try:
        chain_state.initialize_persistent_state(authority=True)
        # A start replay seeds from the genesis values of the test chain.
        for name, value in json.loads(os.environ["REORG_RESTART_SEEDS"]).items():
            setattr(chain_state, name, value)
        auth.reset(None)
        owner = auth.owner()
        owner.initialize(baseline=auth.program_baseline(),
                         rebuild=auth.rebuild_mode_from_env(os.environ.get("REORG_RESTART_MODE")))
        owner.verify_committed_anchors()
        _say(f"HEAD {db.get_canonical_head()['block_hash']} "
             f"TIP {db.latest_block_commit()['tip']} "
             f"MEM {chain_state._canonical_head_hash} ACTIVE {owner.active}")
    finally:
        auth.reset(None)
        db._db_conn.close()
        db._db_conn = prev_conn
        config.set_database_path(prev_path)


def _die_with_parent():
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


def _run_child(extra_env, nodeid, kill_at=None):
    """Run one child test in its own bounded unit. Return its prefixed lines."""
    unit = f"reorg-kill-{uuid.uuid4().hex[:12]}"
    env = _env()
    env.update(extra_env, TAU_FORCE_TEST="0")
    cmd = ["systemd-run", "--user", "--scope", "--quiet", "--collect", f"--unit={unit}",
           "-p", "TasksMax=60", "-p", "MemoryMax=1500M", "-p", "MemorySwapMax=0",
           "-p", f"RuntimeMaxSec={CHILD_SECONDS}",
           sys.executable, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", nodeid]
    proc = subprocess.Popen(cmd, cwd=REPO, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            preexec_fn=_die_with_parent
                            if sys.platform.startswith("linux") else None)
    lines, killed, pending = [], False, b""
    deadline = time.monotonic() + CHILD_SECONDS
    try:
        while not killed and time.monotonic() < deadline:
            ready, _, _ = select.select([proc.stdout], [], [], deadline - time.monotonic())
            if not ready:
                break
            # A buffered readline can keep a line where select does not see it.
            chunk = os.read(proc.stdout.fileno(), 65536)
            # At the end, a last line with no newline still counts.
            *complete, pending = (pending + chunk).split(b"\n") if chunk else (pending, b"")
            for raw in complete:
                line = raw.decode("utf-8", "replace")
                _OUTPUT.append(line.rstrip())
                del _OUTPUT[:-40]
                if line.startswith(PREFIX):
                    lines.append(line[len(PREFIX):].strip())
                    if kill_at is not None and lines[-1] == kill_at:
                        os.kill(proc.pid, signal.SIGKILL)
                        killed = True
                        break
            if not chunk:
                break
        proc.wait(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        subprocess.run(["systemctl", "--user", "stop", unit], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if kill_at is not None:
        assert killed, f"the child never reached {kill_at}: {lines}"
        assert proc.returncode == -signal.SIGKILL
    return lines


@pytest.mark.parametrize("point, survivor", [
    ("replay", "o1"), ("swap", "o1"), ("after", "n2"),
])
def test_a_kill_during_a_reorg_then_a_plain_restart(point, survivor):
    _kill_then_restart({"REORG_KILL_POINT": point}, "test_kill_child[native]", point,
                       survivor, restart_mode=None)


def _kill_then_restart(child_env, child, point, survivor, *, restart_mode):
    if not _native_available():
        pytest.skip("native tau module not built")
    if shutil.which("systemd-run") is None:
        pytest.skip("the child needs systemd-run for its bound")
    lines = _run_child(child_env, f"{THIS}::{child}", kill_at=f"AT {point}")
    db_path = lines[0][3:]
    chain = dict(item.split("=") for item in lines[1].split())
    restart_env = {"REORG_RESTART_DB": db_path, "REORG_RESTART_SEEDS": lines[2][6:]}
    if restart_mode:
        restart_env["REORG_RESTART_MODE"] = restart_mode
    restart = _run_child(restart_env, f"{THIS}::test_restart_child")
    head = chain[survivor]
    assert restart[-1:] == [f"HEAD {head} TIP {head} MEM {head} ACTIVE True"], \
        "\n".join(_OUTPUT)


# A start keeps its head. After a kill, start again with the same flag,
# or with no flag after the swap commit.
@pytest.mark.parametrize("mode, point, restart_mode", [
    ("1", "replay", "1"), ("1", "swap", "1"), ("1", "after", None),
    ("discard", "replay", "discard"), ("discard", "after", None),
])
def test_a_kill_during_a_start_rebuild_then_a_start_again(mode, point, restart_mode):
    rebuild = auth.rebuild_mode_from_env(mode)
    _kill_then_restart({"REORG_START_MODE": rebuild, "REORG_KILL_POINT": point},
                       "test_start_kill_child[native]", point, "o1", restart_mode=restart_mode)
