"""A rebuild, a reorg and a restart give the same active consensus id as the live node.

Each case runs in its own child process: the native engine keeps process-global
stream typing and crashes on interpreter teardown.
"""
import ctypes
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys

import pytest

from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, pubkey_hex

_REPO = pathlib.Path(__file__).resolve().parent.parent
_DEMO = _REPO / "tests" / "fixtures" / "stake_switch"
_GENESIS = _REPO / "data" / "genesis.json"
_SENTINEL = "CONSENSUS_ID_RESULT "


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


def _flatten(text: str) -> str:
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    return " ".join(lines)


_MODES = [
    pytest.param("1", id="mock"),
    pytest.param("0", id="native", marks=pytest.mark.skipif(
        not _native_available(), reason="native tau module not built")),
]

_PRELUDE = r'''
import json, os, sys, tempfile
os.environ["TAU_ENV"] = "test"
os.environ["TAU_FORCE_TEST"] = %(force)r
import config
config.set_database_path(os.environ["CONSENSUS_ID_DB"])
import db
db.init_db()
import tau_manager
import chain_state
from consensus.engine import TauConsensusEngine

def emit(obj):
    print("\n" + %(sentinel)r + json.dumps(obj))
    sys.stdout.flush()
    os._exit(0)

def persisted_id():
    return db.load_chain_state()[4]

ROUTER = "((!(i0[t] = 0)) ? ( u[t] = i0[t] && o0[t] = 0 ) : o0[t] = 1)"
boot = tempfile.NamedTemporaryFile("w", suffix=".tau", delete=False)
boot.write(ROUTER + "\n")
boot.close()
config.TAU_PROGRAM_FILE = boot.name
if os.environ["TAU_FORCE_TEST"] == "1":
    tau_manager.tau_test_mode = True
else:
    import tau_native
    tau_manager.tau_direct_interface = tau_native.TauInterface(boot.name)
    tau_manager.tau_test_mode = False
tau_manager.last_known_tau_spec = None
tau_manager._current_prepared_spec = None
tau_manager._runtime_shrunk_streams = frozenset()
tau_manager.tau_ready.set()
TauConsensusEngine.verify_block_header = lambda self, *a, **kw: True
'''

# A fresh node provisions block 0 from the genesis artifact, then rebuilds.
_GENESIS_CASE = r'''
chain_state.initialize_persistent_state(os.environ["CONSENSUS_ID_GENESIS"])
live = chain_state._active_consensus_id
stored = persisted_id()
result = chain_state.rebuild_state_from_blockchain(0)
emit({"live": live, "stored": stored, "rebuilt": chain_state._active_consensus_id,
      "rebuild_ok": result.ok, "reason": result.reason})
'''

# A chain whose update (block 1, votes in blocks 2 and 3) activates at height H.
_CHAIN = r'''
from consensus.governance import ConsensusRuleUpdate
from consensus.state import TauStateSnapshot, compute_consensus_state_hash
from block import Block, sha256_hex
from bls_keys import SK_ALICE, SK_BOB, sign_tx

V1, V2, V3 = %(V1)r, %(V2)r, %(V3)r
GENESIS_RULES = %(GENESIS_RULES)r
REVISION = %(REVISION)r
H = 5

chain_state._genesis_accounts_state = {"d" * 96: 200000, V1: 0, V2: 0, V3: 0}
chain_state._genesis_active_validators = [V1, V2, V3]
chain_state._genesis_vote_quorum = ""
chain_state._genesis_eligibility_mode = ""
chain_state._genesis_application_rules = ""
chain_state._genesis_consensus_rules = GENESIS_RULES
chain_state.rebuild_state_from_blockchain(0)

genesis = Block.create(block_number=0, previous_hash="0" * 64, transactions=[],
                       proposer_pubkey="0" * 96, state_hash="", timestamp=1700000000)
db.add_block(genesis)
chain_state._canonical_head_hash = genesis.block_hash
chain_state.commit_state_to_db(genesis.block_hash, 0)

update = ConsensusRuleUpdate(rule_revisions=[REVISION], activate_at_height=H,
                             host_contract_patch={"eligibility_mode": "stake"})
PREFIX = update.update_id_hex[:16]
TXS = {
    1: [sign_tx({"tx_id": "u1", "tx_type": "consensus_rule_update", "sender_pubkey": V1,
                 "rule_revisions": [REVISION], "activate_at_height": H,
                 "host_contract_patch": {"eligibility_mode": "stake"}}, SK_ALICE)],
    2: [sign_tx({"tx_id": "v1", "tx_type": "consensus_rule_vote", "sender_pubkey": V1,
                 "sequence_number": 1, "update_id": update.update_id_hex, "approve": True}, SK_ALICE)],
    3: [sign_tx({"tx_id": "v2", "tx_type": "consensus_rule_vote", "sender_pubkey": V2,
                 "update_id": update.update_id_hex, "approve": True}, SK_BOB)],
}

def parent_snapshot():
    app = (chain_state._application_rules_state or "").encode()
    cons = (chain_state._consensus_rules_state or "").encode()
    acc = chain_state.compute_accounts_hash(chain_state._balances, chain_state._sequence_numbers)
    meta = chain_state._lifecycle_manager.consensus_meta_hash()
    return TauStateSnapshot(
        state_hash=compute_consensus_state_hash(cons, app, acc, meta), tau_bytes=app,
        metadata={"source": "chain_state", "balances": chain_state._balances,
                  "sequence_numbers": chain_state._sequence_numbers,
                  "lifecycle_manager": chain_state._lifecycle_manager,
                  "active_consensus_id": chain_state._active_consensus_id,
                  "consensus_rules_state": chain_state._consensus_rules_state})

def candidate(height, prev, ts):
    cand = Block.create(block_number=height, previous_hash=prev, transactions=TXS.get(height, []),
                        proposer_pubkey=V1, state_hash="", timestamp=ts)
    cand.consensus_proof = "00" * 96
    return cand

def keep_tau_spec(run):
    """Run `run` and give the live engine its spec back, as after a dry run."""
    iface = tau_manager.tau_direct_interface
    saved = iface.get_current_spec() if hasattr(iface, "get_current_spec") else None
    shrunk = tau_manager.get_runtime_shrunk_streams()
    try:
        return run()
    finally:
        if saved is not None:
            tau_manager.restore_full_tau_spec(saved, runtime_shrunk_streams=shrunk)

def mine(height, prev, ts):
    """Mine like the producer: a dry run gives the state hash, then the block commits."""
    cand = candidate(height, prev, ts)
    engine = TauConsensusEngine()
    parent = parent_snapshot()
    dry = keep_tau_spec(
        lambda: engine.apply_block(engine.derive_active_consensus(parent, height), cand, parent))
    cand.header.state_hash = dry.next_snapshot.state_hash
    cand.block_hash = sha256_hex(cand.header.canonical_bytes())
    if not chain_state.process_new_block(cand):
        emit({"error": f"block {height} did not commit"})
    return cand

hashes = [genesis.block_hash]
'''

_ACTIVATION_CASE = _CHAIN + r'''
for height in range(1, H + 2):
    hashes.append(mine(height, hashes[-1], 1700000000 + 10 * height).block_hash)
live = chain_state._active_consensus_id
result = chain_state.rebuild_state_from_blockchain(0)
emit({"prefix": PREFIX, "live": live, "rebuilt": chain_state._active_consensus_id,
      "rebuild_ok": result.ok, "reason": result.reason})
'''

# The startup rebuild commits its state, and the next start loads it.
_RESTART_CASE = _CHAIN + r'''
for height in range(1, H + 2):
    hashes.append(mine(height, hashes[-1], 1700000000 + 10 * height).block_hash)
result = chain_state.rebuild_state_from_blockchain(0)
chain_state.commit_state_to_db(hashes[-1], H + 1)
chain_state._active_consensus_id = "unloaded"
chain_state.load_state_from_db()
emit({"prefix": PREFIX, "restarted": chain_state._active_consensus_id,
      "rebuild_ok": result.ok, "reason": result.reason})
'''

# Memory goes back to block 3, then an incremental rebuild replays 4..H+1.
_INCREMENTAL_CASE = _CHAIN + r'''
for height in range(1, H + 2):
    hashes.append(mine(height, hashes[-1], 1700000000 + 10 * height).block_hash)
to_three = chain_state.rebuild_state_from_blockchain(0, path_hashes=hashes[:4])
result = chain_state.rebuild_state_from_blockchain(start_block=4)
emit({"prefix": PREFIX, "at_three": to_three.ok, "rebuilt": chain_state._active_consensus_id,
      "rebuild_ok": result.ok, "reason": result.reason})
'''

# The node mines a short branch with no activation, then reorgs onto a longer
# branch that activates the update at height H.
_REORG_CASE = _CHAIN + r'''
from state_hash_helpers import head_snapshot, seal

for height in range(1, 4):
    hashes.append(mine(height, hashes[-1], 1700000000 + 10 * height).block_hash)
# Seal the long branch on the state after block 3, before the short tip.
long_branch, state, prev = [], head_snapshot(), hashes[-1]
for height in range(4, H + 2):
    block = candidate(height, prev, 1700000000 + 10 * height)
    state = keep_tau_spec(lambda: seal(block, state))
    long_branch.append(block)
    prev = block.block_hash
short_tip = mine(4, hashes[-1], 1700000045)
before = chain_state._active_consensus_id
for block in long_branch:
    db.add_block(block)
verdict = chain_state.maybe_update_canonical_head()
emit({"prefix": PREFIX, "before": before, "verdict": verdict,
      "on_long_branch": chain_state._canonical_head_hash == prev,
      "live": chain_state._active_consensus_id, "stored": persisted_id()})
'''


_CHILD_LIMIT = 300


def _child_bound():
    if not hasattr(signal, "alarm"):
        return None
    prctl = None
    if sys.platform.startswith("linux"):
        try:
            prctl = ctypes.CDLL("libc.so.6", use_errno=True).prctl
        except (OSError, AttributeError):
            prctl = None

    def preexec():
        # The alarm ends the child also off Linux, after the test process dies.
        # It comes after the parent timeout, so a slow case reports a timeout.
        signal.alarm(_CHILD_LIMIT + 30)
        if prctl is not None:
            # The child dies with the test process, also after SIGKILL.
            prctl(1, signal.SIGKILL)

    return preexec


def _run_child(tmp_path, force, body):
    subs = {
        "force": force, "sentinel": _SENTINEL,
        "V1": pubkey_hex(SK_ALICE), "V2": pubkey_hex(SK_BOB), "V3": pubkey_hex(SK_CAROL),
        "GENESIS_RULES": _flatten((_DEMO / "genesis_consensus_demo.tau").read_text(encoding="utf-8")),
        "REVISION": _flatten((_DEMO / "stake_consensus_revision.tau.tmpl").read_text(
            encoding="utf-8").replace("__THRESHOLD__", "100000")),
    }
    script = tmp_path / "child.py"
    script.write_text((_PRELUDE + body) % subs)
    env = dict(os.environ)
    env["CONSENSUS_ID_DB"] = str(tmp_path / "chain.db")
    env["CONSENSUS_ID_GENESIS"] = str(_GENESIS)
    env["PYTHONPATH"] = os.pathsep.join([str(_REPO), str(_REPO / "tests"), env.get("PYTHONPATH", "")])
    cmd = [sys.executable, str(script)]
    if shutil.which("systemd-run"):
        cmd = ["systemd-run", "--user", "--scope", "--quiet", "--collect",
               "-p", "TasksMax=20", "-p", "MemoryMax=2G", "-p", f"RuntimeMaxSec={_CHILD_LIMIT}", *cmd]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=_CHILD_LIMIT,
                          cwd=tmp_path, stdin=subprocess.DEVNULL,
                          preexec_fn=_child_bound())
    line = next((l for l in proc.stdout.splitlines() if l.startswith(_SENTINEL)), None)
    assert line is not None, f"no result\nSTDOUT:\n{proc.stdout[-4000:]}\nSTDERR:\n{proc.stderr[-4000:]}"
    result = json.loads(line[len(_SENTINEL):])
    assert "error" not in result, result
    return result


@pytest.mark.parametrize("force", _MODES)
def test_fresh_genesis_node_and_rebuilt_node_agree(tmp_path, force):
    if not _GENESIS.exists():
        pytest.skip("data/genesis.json missing")
    r = _run_child(tmp_path, force, _GENESIS_CASE)
    assert r["rebuild_ok"], r
    assert r["stored"] == r["live"], r
    assert r["rebuilt"] == r["live"], r


@pytest.mark.parametrize("force", _MODES)
def test_rebuild_keeps_activated_consensus_id(tmp_path, force):
    r = _run_child(tmp_path, force, _ACTIVATION_CASE)
    assert r["live"] == r["prefix"], r
    assert r["rebuild_ok"], r
    assert r["rebuilt"] == r["prefix"], r


@pytest.mark.parametrize("force", _MODES)
def test_restart_after_rebuild_loads_activated_consensus_id(tmp_path, force):
    r = _run_child(tmp_path, force, _RESTART_CASE)
    assert r["rebuild_ok"], r
    assert r["restarted"] == r["prefix"], r


@pytest.mark.parametrize("force", _MODES)
def test_incremental_rebuild_takes_activated_consensus_id(tmp_path, force):
    r = _run_child(tmp_path, force, _INCREMENTAL_CASE)
    assert r["at_three"], r
    assert r["rebuild_ok"], r
    assert r["rebuilt"] == r["prefix"], r


@pytest.mark.parametrize("force", _MODES)
def test_reorg_onto_activation_branch_takes_its_consensus_id(tmp_path, force):
    r = _run_child(tmp_path, force, _REORG_CASE)
    assert r["before"] != r["prefix"], r
    assert r["verdict"] is True and r["on_long_branch"], r
    assert r["live"] == r["prefix"], r
    assert r["stored"] == r["prefix"], r
