#!/usr/bin/env python3
"""Pre-cutover audit of a node database for the nested authority chain.

    python scripts/audit_authority_cutover.py data/node.db --work-dir .local/audit \\
        [--genesis data/genesis.json] [--tip N] [--json]

The source database is opened read-only and copied with the sqlite backup API;
every later step uses the copy. Exits 1 unless the replay is ok, no stored
rule-change request carries a kind the old code ignored, and no account holds
a top rule that lets a key holder take over. Replay needs the native engine.
"""
import argparse
import contextlib
import json
import logging
import os
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tau_defs  # noqa: E402
from errors import ChainStateRefused, ConfigurationError, DatabaseError  # noqa: E402

VERDICT_UNSAFE = "UNSAFE"
VERDICT_OPEN = "OPEN"
VERDICT_SAFE = "SAFE"
TIME_NOTE = ("time-dependent bodies were evaluated only at one timestamp "
             "(the block after the tip)")


class AuditError(Exception):
    """The audit cannot run as asked."""


# --- 1. copy ------------------------------------------------------------------------

def copy_database(source, work_dir):
    """Copy `source` into `work_dir`/node.db; the source is only ever opened read-only."""
    source = Path(source).resolve()
    if not source.is_file():
        raise AuditError(f"no such database: {source}")
    work = Path(work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    target = work / "node.db"
    if target.exists():
        target.unlink()
    src = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
    try:
        dst = sqlite3.connect(target)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return target


# --- 2. replay ----------------------------------------------------------------------

def require_native():
    """Refuse a replay that would not run the engine the deployment runs."""
    if os.environ.get("TAU_FORCE_TEST", "0") != "0":
        raise AuditError(
            "refusing to replay: TAU_FORCE_TEST must be 0 (a mock replay proves "
            "nothing about the deployment)")
    try:
        import tau_native
        tau_native.load_tau_module()
    except Exception as exc:
        raise AuditError(
            f"refusing to replay: the native tau module is not importable ({exc})")


@contextlib.contextmanager
def replay_log(path):
    """Send the replay's stdout, stderr and logging records to `path`."""
    path = Path(path)
    root = logging.getLogger()
    with open(path, "w", encoding="utf-8") as sink:
        handler = logging.StreamHandler(sink)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
        try:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                yield
        finally:
            root.removeHandler(handler)
            handler.flush()
    print(f"replay narration: {path}", file=sys.stderr)


def replay(db_copy, genesis_path, tip=None):
    """Rebuild the state of the copy under the current code, through the tip or
    `tip`. Returns the RebuildResult and the replayed accepted-clause registry."""
    require_native()
    import config
    import db
    import chain_state
    import tau_authority

    config.set_database_path(str(db_copy))
    db._db_conn = None
    db.init_db()
    # The narration would bury the result lines and must keep --json stdout clean.
    with replay_log(Path(db_copy).parent / "replay.log"):
        chain_state.load_genesis(str(genesis_path), authority=True)
        owner = tau_authority.owner()
        owner.initialize(
            baseline=tau_authority.program_baseline(),
            rebuild=tau_authority.REBUILD_DISCARD)
        if tip is None:
            result = chain_state.rebuild_state_from_blockchain()
        else:
            blocks = db.get_canonical_blocks_at_or_after_height(0)
            hashes = [b["block_hash"] for b in blocks
                      if int(b["header"]["block_number"]) <= int(tip)]
            result = chain_state.rebuild_state_from_blockchain(0, path_hashes=hashes)
    registry = chain_state._lifecycle_manager.rule_offers.accepted_clauses
    return result, {key: body for key, body in registry.items()}


# --- 3. historical scan -------------------------------------------------------------

def canonical_chain(db_path, tip=None):
    """(block_hash, block_number, timestamp) of the canonical chain, oldest first,
    through `tip` or the head: the same ancestry the replay walks, minus forks."""
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        head = conn.execute(
            "SELECT value FROM chain_state WHERE key = 'canonical_head_hash'").fetchone()
        rows = {h: (p, int(n), int(t)) for h, n, p, t in conn.execute(
            "SELECT block_hash, block_number, previous_hash, timestamp FROM blocks")}
    finally:
        conn.close()
    chain, current = [], head[0] if head else None
    while current in rows:
        previous, number, stamp = rows[current]
        chain.append((current, number, stamp))
        current = previous
    chain.reverse()
    if tip is not None:
        chain = [entry for entry in chain if entry[1] <= int(tip)]
    return chain


def scan_history(db_path, chain):
    """Every rule_change_request on `chain` whose kind the old code ignored as
    invalid (outside 1..5), as dicts of block, tx_index, sender and kind."""
    out = []
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = []
        for block_hash, number, _ in chain:
            row = conn.execute(
                "SELECT block_data FROM blocks WHERE block_hash = ?", (block_hash,)).fetchone()
            rows.append((number, block_hash, row[0]))
    finally:
        conn.close()
    for number, block_hash, data in rows:
        try:
            txs = json.loads(data).get("transactions") or []
        except (ValueError, AttributeError):
            continue
        for index, tx in enumerate(txs):
            if not isinstance(tx, dict) or tx.get("tx_type") != "rule_change_request":
                continue
            kind = tx.get("kind")
            if isinstance(kind, int) and not isinstance(kind, bool) and 1 <= kind <= 5:
                continue
            out.append({
                "block": int(number), "block_hash": block_hash, "tx_index": index,
                "sender": tx.get("sender_pubkey"), "kind": kind,
            })
    return out


# --- 4. inventory -------------------------------------------------------------------

def inventory(clauses):
    """Accounts holding authority-index clauses: {account: {level: body}}, from
    an iterable of ((account, index), body) or (account, index, body)."""
    out = {}
    for item in clauses:
        key, body = (item[0], item[1]) if len(item) == 2 else ((item[0], item[1]), item[2])
        account, index = key
        slot = tau_defs.authority_slot(int(index))
        if slot is not None and slot[0] == tau_defs.ACCOUNT_CHAIN:
            out.setdefault(account, {})[slot[1]] = body
    return out


def part_chains(clauses):
    """{account: sorted parts that hold a chain of their own}, from the same
    items as `inventory`. Those chains are not classified."""
    out = {}
    for item in clauses:
        account, index = item[0] if len(item) == 2 else (item[0], item[1])
        slot = tau_defs.authority_slot(int(index))
        if slot is not None and slot[0] != tau_defs.ACCOUNT_CHAIN:
            out.setdefault(account, set()).add(slot[0])
    return {account: sorted(parts) for account, parts in out.items()}


def load_inventory_from_db(db_path):
    return inventory(load_clause_rows(db_path))


def load_clause_rows(db_path):
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT acceptor_pubkey, target_stream, clause_body FROM rule_clauses_v1"
        ).fetchall()
    finally:
        conn.close()
    return rows


def top_level(levels):
    top = 0
    while top + 1 in levels:
        top += 1
    return top


def tip_timestamp(chain):
    return chain[-1][2] if chain else 0


# --- 5. classification --------------------------------------------------------------

def judged_kinds(top):
    """Valid kinds the top rule judges."""
    kinds = []
    if top == 1:
        kinds += [tau_defs.RULE_CHANGE_KIND_SET_POLICY,
                  tau_defs.RULE_CHANGE_KIND_REVOKE_POLICY,
                  tau_defs.RULE_CHANGE_KIND_ACCEPT_OFFER]
    if top >= 2:
        kinds.append(tau_defs.authority_kind("set", top - 1))
    kinds += [tau_defs.authority_kind("set", top), tau_defs.authority_kind("revoke", top)]
    if top < tau_defs.MAX_AUTHORITY_LEVELS:
        kinds.append(tau_defs.authority_kind("set", top + 1))
    return kinds


def judged_pairs(top):
    """(kind, part) pairs the top rule judges; part is None for a kind that names none."""
    pairs = []
    for kind in judged_kinds(top):
        if tau_defs.kind_target(kind)[0] == 0:
            pairs += [(kind, part)
                      for part in range(1, tau_defs.MAX_POLICY_PARTS + 1)]
        else:
            pairs.append((kind, None))
    return pairs


def classify_account(levels, timestamp, *, pool="apply"):
    """Verdict for the top body of one account, evaluated by the real engine with
    every approval slot empty."""
    from consensus import sender_policy

    top = top_level(levels)
    if top == 0:
        return {"top": 0, "verdict": VERDICT_SAFE, "allowed": [], "blocked": [],
                "self_replaceable": False}
    body = levels[top]
    allowed, blocked = [], []
    for kind, part in judged_pairs(top):
        is_blocked, _ = sender_policy.clause_blocks(
            body, sender_policy.change_inputs(
                kind, timestamp, {},
                part=tau_defs.ACCOUNT_CHAIN if part is None else part),
            pool=pool)
        (blocked if is_blocked else allowed).append({"kind": kind, "part": part})
    grows = top < tau_defs.MAX_AUTHORITY_LEVELS
    takeover = ({"kind": tau_defs.authority_kind("set", top + 1), "part": None}
                in allowed) if grows else False
    if takeover and blocked:
        verdict = VERDICT_UNSAFE
    elif not blocked:
        verdict = VERDICT_OPEN
    else:
        verdict = VERDICT_SAFE
    return {"top": top, "verdict": verdict, "allowed": allowed, "blocked": blocked,
            "self_replaceable": {"kind": tau_defs.authority_kind("set", top),
                                 "part": None} in allowed}


# --- report and exit code -----------------------------------------------------------

def exit_code(report):
    replay_ok = bool(report.get("replay", {}).get("ok"))
    unsafe = any(a.get("verdict") == VERDICT_UNSAFE for a in report.get("accounts", []))
    return 0 if replay_ok and not report.get("historical") and not unsafe else 1


def _render_pairs(pairs):
    return ", ".join(
        f"kind {p['kind']}" if p["part"] is None else f"kind {p['kind']} part {p['part']}"
        for p in pairs) or "none"


def render(report):
    lines = []
    rep = report["replay"]
    if rep["ok"]:
        lines.append(f"replay: ok through block {rep.get('stopped_at_block')}")
    else:
        lines.append(
            f"replay: FAILED at block {rep.get('stopped_at_block')}: {rep.get('reason')} "
            f"(computed {rep.get('computed_hash')}, stored {rep.get('stored_hash')})")
    hist = report["historical"]
    lines.append(f"historical scan: {len(hist)} rule_change_request(s) with kind outside 1..5")
    for row in hist:
        lines.append(f"  block {row['block']} tx {row['tx_index']} "
                     f"sender {row['sender']} kind {row['kind']}")
    accounts = report["accounts"]
    lines.append(f"inventory: {len(accounts)} account(s) with authority rules")
    for acct in accounts:
        lines.append(
            f"  {acct['account']} levels {acct['levels']} top R{acct['top']}: "
            f"{acct['verdict']} (allowed with no approvals: "
            f"{_render_pairs(acct['allowed'])}, "
            f"blocked: {_render_pairs(acct['blocked'])})")
        if acct.get("self_replaceable"):
            lines.append("    warning: replaceable with no approvals")
    for account, parts in sorted(report.get("part_chains", {}).items()):
        for part in parts:
            lines.append(f"  {account} part {part} chain: not classified")
    lines.append(TIME_NOTE)
    lines.append("result: " + ("PASS" if report["exit_code"] == 0 else "FAIL"))
    return "\n".join(lines)


def run_audit(source, work_dir, genesis_path, tip=None, *, pool="apply"):
    copy = copy_database(source, work_dir)
    result, registry = replay(copy, genesis_path, tip)
    chain = canonical_chain(copy, tip)
    report = {
        "replay": {
            "ok": bool(result.ok), "stopped_at_block": result.stopped_at_block,
            "computed_hash": result.computed_hash, "stored_hash": result.stored_hash,
            "reason": result.reason,
        },
        "historical": scan_history(copy, chain),
        "accounts": [],
        "timestamp_note": TIME_NOTE,
    }
    rows = list(registry.items()) if result.ok else load_clause_rows(copy)
    rows = [row for row in rows if not tau_defs.is_setting_index(
        int(row[0][1] if len(row) == 2 else row[1]))]
    levels_by_account = inventory(rows)
    report["part_chains"] = part_chains(rows)
    ts = tip_timestamp(chain) + 1
    for account, levels in sorted(levels_by_account.items()):
        entry = {"account": account, "levels": sorted(levels)}
        entry.update(classify_account(levels, ts, pool=pool))
        report["accounts"].append(entry)
    report["exit_code"] = exit_code(report)
    return report


def get_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("db_path", help="Path to the node's SQLite database (read only)")
    parser.add_argument("--work-dir", required=True, help="Directory for the database copy")
    parser.add_argument("--genesis", default="data/genesis.json")
    parser.add_argument("--tip", type=int, default=None, help="Replay through this block")
    parser.add_argument("--pool", choices=["apply", "admission"], default="apply")
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    return parser.parse_args(argv)


def main(argv=None):
    args = get_args(argv)
    try:
        report = run_audit(args.db_path, args.work_dir, args.genesis, args.tip,
                           pool=args.pool)
    except (AuditError, ChainStateRefused, ConfigurationError, DatabaseError,
            sqlite3.Error, OSError) as exc:
        print(f"audit cannot run: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2) if args.json else render(report))
    return report["exit_code"]


if __name__ == "__main__":
    status = main()
    sys.stdout.flush()
    sys.stderr.flush()
    # The native engine can crash during interpreter teardown after the verdict is out.
    os._exit(status)
