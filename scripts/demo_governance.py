#!/usr/bin/env python3
import json
import time
import argparse
import sys
import os
import re

# Ensure we can import from the main node repository
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from py_ecc.bls import G2Basic
from consensus.tx_signing import genesis_hash_from_network, signing_digest
from consensus.serialization import compute_update_id
from tau_testnet_cli import rpc as rpc_mod
from tau_testnet_cli import tx as tx_mod


ACTIVATION_BUFFER_BLOCKS = 2

def get_genesis_hash(host, port) -> bytes:
    resp = rpc_command("getnetwork\r\n", host, port)
    assert_success(resp, "Get network")
    try:
        return genesis_hash_from_network(json.loads(resp).get("data"))
    except ValueError as exc:
        raise RuntimeError(f"Get network failed: {tx_mod.printable(exc)}") from exc

def sign(payload: dict, sk_int: int, host, port) -> str:
    return G2Basic.Sign(sk_int, signing_digest(payload, get_genesis_hash(host, port))).hex()

def _parse_privkey(sk_str: str) -> bytes:
    s = sk_str.strip()
    if s.lower().startswith('0x') or any(c in s for c in 'abcdefABCDEF'):
        h = s[2:] if s.lower().startswith('0x') else s
        raw = bytes.fromhex(h)
        if len(raw) != 32:
            raise ValueError(f"Invalid private key length: {len(raw)} bytes, expected 32.")
        return raw
    n = int(s, 10)
    if n < 0 or n >= 1 << (8 * 32):
        raise ValueError("Private key integer out of range for 32 bytes.")
    return n.to_bytes(32, 'big')

def _pk_from_sk(sk_bytes: bytes) -> str:
    return G2Basic.SkToPk(int.from_bytes(sk_bytes, 'big')).hex()

def rpc_command(cmd_str, host, port):
    # A transport failure raises rpc_mod.RpcError, so main stops with one line.
    return rpc_mod.send_command(cmd_str, host, port)

def _parse_envelope(resp_text: str):
    body = resp_text.strip()
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


# A failed check raises RuntimeError, so main stops with one stderr line.
# The node answer goes to stdout first: each caller prints it.
def assert_success(resp_text: str, context: str):
    env = _parse_envelope(resp_text)
    if not isinstance(env, dict) or env.get("status") != "ok":
        raise RuntimeError(f"{context} failed")


def _fail_with_state(reason: str, governance_state):
    # ASCII JSON has no character to escape: a shorter shown text is a cut.
    try:
        state = json.dumps(governance_state, sort_keys=True)
    except RecursionError:
        state = "the JSON nesting is too deep"
    shown = tx_mod.printable(state)
    if len(shown) < len(state):
        shown += f" ... ({len(state)} characters in all)"
    print(f"State: {shown}")
    raise RuntimeError(reason)


def rpc_json_command(cmd_str, host, port, prefix=None):
    resp = rpc_command(cmd_str, host, port)
    env = _parse_envelope(resp)
    if isinstance(env, dict) and env.get("status") == "ok":
        return env.get("data") or {}
    print(f"Raw response: {tx_mod.printable(resp.strip())}")
    if not isinstance(env, dict):
        raise RuntimeError(f"failed to parse JSON response for `{cmd_str.strip()}`")
    err = env.get("error")
    if not isinstance(err, dict):
        err = {}
    code = tx_mod.printable(err.get("code", "ERROR"))
    message = tx_mod.printable(err.get("message", ""))
    raise RuntimeError(f"node rejected {cmd_str.strip()}: {code} {message}".strip())


def _validate_update_id_hex(update_id: str) -> str:
    if not isinstance(update_id, str) or update_id.startswith("0x") or not re.fullmatch(r"[0-9a-f]{64}", update_id):
        raise ValueError("update_id must be exactly 64 lowercase hex characters with no 0x prefix")
    return update_id

def get_seq_and_tip(pk, host, port):
    """Sequence and tip height in one call: a transaction needs both."""
    seq, tip = tx_mod.get_sequence_and_tip(pk, host=host, port=port)
    if not tip:
        # A node without `tip_height` answers 0.
        # A deadline counted from 0 can be already past.
        tip = tx_mod.get_tip_height(host=host, port=port)
    return seq, tip


# Blocks a governance transaction stays includable for.
EXPIRY_BLOCKS = 1000


def get_governance_state(host, port):
    data = rpc_json_command("getgovernance\r\n", host, port)
    if not isinstance(data, dict):
        raise RuntimeError("unexpected getgovernance response: `data` is not an object")
    return data


def _int_field(governance_state, key):
    if key not in governance_state:
        raise RuntimeError(f"unexpected getgovernance response: no `{key}`")
    try:
        return int(governance_state[key])
    except (TypeError, ValueError, OverflowError):
        raise RuntimeError(
            f"unexpected getgovernance response: `{key}` is not an integer: "
            f"{tx_mod.printable(governance_state[key])}"
        ) from None


def _typed_field(governance_state, key, kind, default):
    value = governance_state.get(key, default)
    if not isinstance(value, kind):
        raise RuntimeError(f"unexpected getgovernance response: `{key}` is not a {kind.__name__}")
    return value


def _update_entries(governance_state, key):
    entries = _typed_field(governance_state, key, list, [])
    if not all(isinstance(entry, dict) for entry in entries):
        raise RuntimeError(f"unexpected getgovernance response: an entry of `{key}` is not an object")
    return entries


def get_tau_state(host, port):
    data = rpc_json_command("gettaustate\r\n", host, port)
    if isinstance(data, dict):
        rules_state = data.get("rules_state", "")
        if not isinstance(rules_state, str):
            raise RuntimeError("unexpected gettaustate response: `rules_state` is not a str")
        return rules_state
    raise RuntimeError("unexpected gettaustate response: `data` is not an object")

def submit_rule_update(host, port, privkey, activate_at, rule: list, patch=None):
    if not rule:
        raise ValueError("rule_revisions cannot be empty")
    if activate_at <= 0:
        raise ValueError("activate_at_height must be positive")
        
    sk_bytes = _parse_privkey(privkey)
    sk_int = int.from_bytes(sk_bytes, 'big')
    pk = _pk_from_sk(sk_bytes)
    seq, tip = get_seq_and_tip(pk, host, port)
    
    uid_bytes = compute_update_id(rule, activate_at, patch)
    uid_hex = uid_bytes.hex()
    print(f"[*] Computed canonical update_id: {uid_hex}")

    payload = {
        "tx_type": "consensus_rule_update",
        "sender_pubkey": pk,
        "sequence_number": seq,
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": tip + EXPIRY_BLOCKS,
        "fee_limit": "0",
        "rule_revisions": rule,
        "activate_at_height": activate_at
    }
    if patch is not None:
        payload["host_contract_patch"] = patch

    payload["signature"] = sign(payload, sk_int, host, port)
    
    blob = json.dumps(payload, separators=(",", ":"))
    print(f"[*] Submitting Governance Update: {rule}")
    resp = rpc_command(f"sendtx '{blob}'\r\n", host, port)
    print(f"[REPLY] {tx_mod.printable(resp.strip())}")
    assert_success(resp, "Submit Consensus Rule Update")
    return uid_hex

def submit_vote(host, port, privkey, update_id, approve=True):
    if not approve:
        raise ValueError("approve=False is rejected in v1")
    update_id = _validate_update_id_hex(update_id)
        
    sk_bytes = _parse_privkey(privkey)
    sk_int = int.from_bytes(sk_bytes, 'big')
    pk = _pk_from_sk(sk_bytes)
    seq, tip = get_seq_and_tip(pk, host, port)
    
    payload = {
        "tx_type": "consensus_rule_vote",
        "sender_pubkey": pk,
        "sequence_number": seq,
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": tip + EXPIRY_BLOCKS,
        "fee_limit": "0",
        "update_id": update_id,
        "approve": approve
    }
    
    payload["signature"] = sign(payload, sk_int, host, port)
    
    blob = json.dumps(payload, separators=(",", ":"))
    print(f"[*] Submitting Governance Vote for ID: {update_id[:16]}...")
    resp = rpc_command(f"sendtx '{blob}'\r\n", host, port)
    print(f"[REPLY] {tx_mod.printable(resp.strip())}")
    assert_success(resp, "Submit Consensus Rule Vote")


def compute_target_activation(governance_state, *, extra_buffer=ACTIVATION_BUFFER_BLOCKS):
    next_block_height = _int_field(governance_state, "next_block_height")
    validator_count = _int_field(governance_state, "active_validator_count")
    min_activation = next_block_height + validator_count
    target_activation = min_activation + max(1, int(extra_buffer))
    return target_activation, min_activation


def _has_update(governance_state, field_name, update_id):
    return any(entry.get("update_id") == update_id for entry in _update_entries(governance_state, field_name))


def assert_lifecycle(governance_state, update_id, expected_status, context):
    actual_status = _typed_field(governance_state, "lifecycle", dict, {}).get(update_id)
    if actual_status != expected_status:
        _fail_with_state(
            f"{context} expected lifecycle `{expected_status}` for {update_id}, got `{tx_mod.printable(actual_status)}`",
            governance_state,
        )

def run_e2e_scenario(host, port, privkey):
    print("\n=== E2E Governance Lifecycle Validation ===")

    governance_before = get_governance_state(host, port)
    target_activation, min_activation = compute_target_activation(governance_before)
    rule = "always ( o6[t]:bv[16] = { 0 }:bv[16] )."
    print(
        "[1] Staging new consensus rule update "
        f"(next_height={tx_mod.printable(governance_before['next_block_height'])}, "
        f"validators={tx_mod.printable(governance_before['active_validator_count'])}, "
        f"min_activation={min_activation}, target_activation={target_activation})..."
    )
    uid_hex = submit_rule_update(host, port, privkey, target_activation, [rule])
    
    # Mine Block 1 to include update
    print(f"\n[2] Mining Block 1 to include proposal...")
    resp = rpc_command("createblock\r\n", host, port)
    print(f"[BLOCK] {tx_mod.printable(resp.strip())}")
    assert_success(resp, "Mine Proposal Block")

    governance_after_proposal = get_governance_state(host, port)
    assert_lifecycle(governance_after_proposal, uid_hex, "pending", "After proposal block")
    if not _has_update(governance_after_proposal, "pending_updates", uid_hex):
        raise RuntimeError(f"Update {uid_hex} missing from pending_updates after proposal block")
    
    # 2. Vote
    print(f"\n[3] Voting to approve (latches to scheduled)...")
    submit_vote(host, port, privkey, uid_hex, approve=True)
    
    # Mine Block 2 to include vote
    print(f"\n[4] Mining Block 2 to record vote and latch approval...")
    resp = rpc_command("createblock\r\n", host, port)
    print(f"[BLOCK] {tx_mod.printable(resp.strip())}")
    assert_success(resp, "Mine Vote Block")

    governance_after_vote = get_governance_state(host, port)
    assert_lifecycle(governance_after_vote, uid_hex, "approved-and-scheduled", "After vote block")
    if _has_update(governance_after_vote, "pending_updates", uid_hex):
        raise RuntimeError(f"Update {uid_hex} still pending after approval")
    if not _has_update(governance_after_vote, "scheduled_updates", uid_hex):
        raise RuntimeError(f"Update {uid_hex} missing from scheduled_updates after approval")
    if not _has_update(governance_after_vote, "votes", uid_hex):
        raise RuntimeError(f"No recorded vote found for approved update {uid_hex}")
    
    # 3. Mine to activation boundary
    print("\n[5] Advancing chain to Activation Height delay...")
    current_height = _int_field(governance_after_vote, "head_number")
    while current_height < target_activation:
        next_height = current_height + 1
        print(f"Mining Block {next_height}...")
        # allow-empty: these delay blocks carry no transactions, and createblock
        # refuses to seal an empty block unless explicitly asked.
        resp = rpc_command("createblock allow-empty\r\n", host, port)
        print(f"[BLOCK] {tx_mod.printable(resp.strip())}")
        assert_success(resp, f"Mine Delay Block {next_height}")
        current_height = _int_field(get_governance_state(host, port), "head_number")
        
    print("\n[6] Post-Activation Verification...")
    governance_after_activation = get_governance_state(host, port)
    assert_lifecycle(governance_after_activation, uid_hex, "activated", "After activation height")
    if _has_update(governance_after_activation, "scheduled_updates", uid_hex):
        raise RuntimeError(f"Update {uid_hex} remained scheduled after activation")
    if rule.strip() not in _typed_field(governance_after_activation, "consensus_rules", str, ""):
        _fail_with_state(
            "Activated consensus rules do not contain the expected revision",
            governance_after_activation,
        )
    if governance_after_activation.get("active_consensus_id") != uid_hex[:16]:
        _fail_with_state(
            f"active_consensus_id did not move to the activated update {uid_hex[:16]}",
            governance_after_activation,
        )

    print("[SUCCESS] Governance update lifecycle verified:")
    print(f"  - pending after proposal")
    print(f"  - approved-and-scheduled after vote")
    print(f"  - activated at/after height {_int_field(governance_after_activation, 'head_number')}")
    print(f"  - active rules now include the submitted consensus revision")

def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    
    # Update command
    u = sub.add_parser("update")
    u.add_argument("--privkey", required=True)
    u.add_argument("--rule", required=True)
    u.add_argument("--activation", type=int, required=True)
    u.add_argument("--patch-json", help="Optional host contract patch as JSON string")
    u.add_argument("--host", default="127.0.0.1")
    u.add_argument("--port", type=int, default=65432)
    
    # Vote command
    v = sub.add_parser("vote")
    v.add_argument("--privkey", required=True)
    v.add_argument("--update-id", required=True)
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=65432)

    # Mine block command
    m = sub.add_parser("mine")
    m.add_argument("--host", default="127.0.0.1")
    m.add_argument("--port", type=int, default=65432)

    # State command (extended inspection via metadata API if available)
    s = sub.add_parser("state")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=65432)
    s.add_argument("--include-taustate", action="store_true")
    
    # E2E test
    e2e = sub.add_parser("e2e")
    e2e.add_argument("--privkey", required=True)
    e2e.add_argument("--host", default="127.0.0.1")
    e2e.add_argument("--port", type=int, default=65432)

    args = parser.parse_args(argv)

    try:
        if args.cmd == "update":
            patch_dict = json.loads(args.patch_json) if args.patch_json else None
            submit_rule_update(args.host, args.port, args.privkey, args.activation, [args.rule], patch_dict)
        elif args.cmd == "vote":
            submit_vote(args.host, args.port, args.privkey, args.update_id)
        elif args.cmd == "mine":
            # allow-empty: `mine` is used to advance height, mempool or not.
            resp = rpc_command("createblock allow-empty\r\n", args.host, args.port)
            print(f"[BLOCK] {tx_mod.printable(resp.strip())}")
            assert_success(resp, "Mine Block")
        elif args.cmd == "state":
            governance = get_governance_state(args.host, args.port)
            print(json.dumps(governance, indent=2, sort_keys=True))
            if args.include_taustate:
                print("\nTAUSTATE:")
                print(tx_mod.printable_lines(get_tau_state(args.host, args.port).strip()))
        elif args.cmd == "e2e":
            run_e2e_scenario(args.host, args.port, args.privkey)
    except (RuntimeError, rpc_mod.RpcError) as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
