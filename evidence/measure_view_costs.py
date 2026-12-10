#!/usr/bin/env python3
"""Reproducible cost measurements for the Bounty 02 view (issue #42).

Two numbers the design text reports, measured the same way here so a
reader can rerun them instead of trusting the thread:

1. Registry snapshot serialize+hash at commit: the canonical-JSON
   dumps + sha256 that db.record_registry_snapshot performs per block,
   for registry states with 10 and 1,000 clause rows shaped like
   load_rule_clauses rows. (The SQLite insert is not included; the
   text's figure is serialize+hash only.)
2. Survival-ledger read recompute at scale: db.get_survival_ledger
   loads every canonical feed step's spec_text_after at or before the
   height and replays the fragment diff. Measured over synthetic feed
   rows (1,000 steps, spec growing to ~1,000 fragments) in a temp DB,
   over a real linked canonical chain in the blocks table, so the
   one-walk canonicality resolution is included. This is the read
   path whose cost is O(feed steps x fragments); there is no engine
   call, the rows are loaded whole, and the recompute runs under
   db.LEDGER_READ_DEADLINE_SECONDS -- on expiry unit_status is
   withheld and labelled, never a partial ledger. The pruning
   horizon is still open, as stated in the design text.

Scripted/synthetic data only: this measures the recording and serving
machinery, not Tau semantics. Run from the repo root through the repo
venv (AGENTS.md: Python 3.15+ in ./venv; the system python3 lacks the
repo dependencies such as blake3 and crashes on import):

    ./venv/bin/python3 evidence/measure_view_costs.py
"""
import atexit
import hashlib
import json
import os
import shutil
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def registry_state(n_clauses):
    return {
        "clauses": [
            {
                "account": f"{i:096x}",
                "stream_index": 26,
                "clause_text": f"always ( o26[t]:bv[24] = {{ {i % 251} }}:bv[24] ).",
                "authority": 0,
            }
            for i in range(n_clauses)
        ],
        "rule_change_requests": [],
        "rule_clauses_root": "ab" * 32,
    }


def measure_registry(repeats=200):
    out = {}
    for n in (10, 1000):
        state = registry_state(n)
        times = []
        for _ in range(repeats):
            t0 = time.perf_counter()
            state_json = json.dumps(state, sort_keys=True,
                                    separators=(",", ":"))
            hashlib.sha256(state_json.encode("utf-8")).hexdigest()
            times.append((time.perf_counter() - t0) * 1000)
        out[n] = statistics.median(times)
    return out


def measure_ledger_read(steps=1000):
    import config
    import db

    tmp = tempfile.mkdtemp(prefix="b02-measure-")
    # The temp DB is ~18 MB; remove it on exit so repeated reruns
    # cannot fill a small /tmp and silently truncate the data.
    atexit.register(shutil.rmtree, tmp, ignore_errors=True)
    config.set_database_path(os.path.join(tmp, "node.sqlite"))
    if getattr(db, "_db_conn", None) is not None:
        db._db_conn.close()
        db._db_conn = None
    db.init_db()
    # A real linked canonical chain, one block per step, so the
    # measurement includes canonicality resolution (one walk back
    # from the head) instead of stubbing it away.
    with db._db_lock:
        prev = "00" * 32
        for i in range(steps):
            db._db_conn.execute(
                "INSERT INTO blocks (block_hash, block_number, "
                "previous_hash, timestamp, block_data) "
                "VALUES (?, ?, ?, ?, '{}')",
                (f"block-{i}", i + 1, prev, 1700000000 + i))
            prev = f"block-{i}"
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_hash', ?)", (prev,))
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_number', ?)", (str(steps),))
        db._db_conn.commit()
    fragments = []
    for i in range(steps):
        fragments.append(f"o{30 + i}[t]:bv[24] = {{ {i % 251} }}:bv[24]")
        text_after = "always ( " + " && ".join(fragments) + " )."
        db.record_spec_unit_feeds(
            f"block-{i}", i + 1,
            [{"unit_text": f"always ( {fragments[-1]} ).",
              "tx_hash": f"tx-{i}", "account": "alice",
              "spec_text_after": text_after}])
    times = []
    entries = []
    for _ in range(5):
        t0 = time.perf_counter()
        entries = db.get_survival_ledger()
        times.append((time.perf_counter() - t0) * 1000)
    if len(entries) != steps:
        raise SystemExit(
            f"ledger read returned {len(entries)} entries, expected "
            f"{steps}; the measurement data is incomplete, not a "
            f"faster read")
    return statistics.median(times), len(entries)


def main():
    reg = measure_registry()
    print(f"registry serialize+hash: 10 clauses {reg[10]:.3f} ms/block, "
          f"1000 clauses {reg[1000]:.3f} ms/block (median of 200)")
    ms, n = measure_ledger_read()
    print(f"ledger read recompute: 1000 feed steps, spec to ~1000 "
          f"fragments, {n} entries: {ms:.1f} ms (median of 5)")


if __name__ == "__main__":
    main()
