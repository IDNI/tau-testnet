"""The cutover audit's mock-safe pieces: copy, historical scan, inventory, exit
code, the refusal to replay on the mock engine, and the one line of `main` on a
refused genesis, database or stored chain state. Classification and the real
replay run in tests/test_authority_chain_native.py and the two-node E2E."""
import copy
import hashlib
import importlib.util
import json
import pathlib
import sqlite3
import types
from contextlib import closing

import pytest

import chain_state
import config
import db
import tau_defs
from block import Block
from errors import GenesisDatabaseRefused

REPO = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "audit_authority_cutover", REPO / "scripts" / "audit_authority_cutover.py")
audit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(audit)

ALICE, BOB = "a1" * 48, "b2" * 48


def _request(sender, kind, seq):
    return {"tx_type": "rule_change_request", "sender_pubkey": sender, "kind": kind,
            "sequence_number": seq, "expire_at_height": 100, "rule_text": "", "approvers": {}}


@pytest.fixture
def node_db(tmp_path):
    """A node database with two R1 guards, an R2, open requests and one stored
    block carrying a kind-6 request beside an ordinary kind-4 one."""
    path = tmp_path / "source" / "node.db"
    path.parent.mkdir()
    original = config.STRING_DB_PATH
    config.set_database_path(str(path))
    db._db_conn = None
    db.init_db()
    prev = "0" * 64
    for number, txs in enumerate((
        [],
        [_request(ALICE, 4, 1), {"tx_type": "user_tx", "sender_pubkey": BOB}],
        [_request(BOB, 6, 1)],
        [_request(ALICE, 12, 2), _request(ALICE, 3, 3)],
    )):
        block = Block.create(number, prev, txs, "0" * 96, timestamp=1_700_000_000 + number)
        db.add_block(block)
        prev = block.block_hash
        if number == 1:
            first = block.block_hash
        if number == 3:
            third = block.block_hash
    # A fork off block 1 stamped newest of all, and a canonical block past tip 3.
    fork = Block.create(2, first, [_request(ALICE, 7, 9)], "0" * 96,
                        timestamp=1_700_000_900)
    db.add_block(fork)
    head = Block.create(4, third, [_request(BOB, 9, 2)], "0" * 96,
                        timestamp=1_700_000_004)
    db.add_block(head)
    db._db_conn.execute(
        "INSERT OR REPLACE INTO chain_state VALUES ('canonical_head_hash', ?)",
        (head.block_hash,))
    db._db_conn.commit()
    db._db_conn.close()
    db._db_conn = None
    config.set_database_path(original)
    conn = sqlite3.connect(path)
    rows = [
        (ALICE, tau_defs.authority_index(1), "body-a1"),
        (ALICE, tau_defs.authority_index(2), "body-a2"),
        (BOB, tau_defs.authority_index(1), "body-b1"),
        (BOB, 5, "an o5 policy, not an authority rule"),
    ]
    conn.executemany("INSERT OR REPLACE INTO rule_clauses_v1 VALUES (?, ?, ?)", rows)
    conn.commit()
    conn.close()
    return path


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns


def test_the_copy_leaves_the_source_untouched(node_db, tmp_path):
    before = _digest(node_db)
    copy = audit.copy_database(node_db, tmp_path / "work")
    assert copy != node_db and copy.parent == (tmp_path / "work").resolve()
    audit.scan_history(copy, audit.canonical_chain(copy))
    audit.load_inventory_from_db(copy)
    assert _digest(node_db) == before
    with closing(sqlite3.connect(copy)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM blocks").fetchone()[0] == 6


def test_the_copy_of_a_missing_database_is_refused(tmp_path):
    with pytest.raises(audit.AuditError):
        audit.copy_database(tmp_path / "nope.db", tmp_path / "work")


def test_the_historical_scan_finds_the_kinds_the_old_code_ignored(node_db, tmp_path):
    copy = audit.copy_database(node_db, tmp_path / "work")
    found = audit.scan_history(copy, audit.canonical_chain(copy, tip=3))
    assert [(row["block"], row["tx_index"], row["sender"], row["kind"]) for row in found] == [
        (2, 0, BOB, 6), (3, 0, ALICE, 12)]


def test_the_scan_without_a_tip_runs_to_the_canonical_head_and_skips_forks(
        node_db, tmp_path):
    copy = audit.copy_database(node_db, tmp_path / "work")
    found = audit.scan_history(copy, audit.canonical_chain(copy))
    assert [(row["block"], row["kind"]) for row in found] == [(2, 6), (3, 12), (4, 9)]


def test_the_timestamp_is_the_tip_blocks_not_the_newest_stored(node_db, tmp_path):
    copy = audit.copy_database(node_db, tmp_path / "work")
    assert audit.tip_timestamp(audit.canonical_chain(copy, tip=3)) == 1_700_000_003
    assert audit.tip_timestamp(audit.canonical_chain(copy)) == 1_700_000_004


def test_the_inventory_lists_every_authority_entry_and_nothing_else(node_db, tmp_path):
    found = audit.load_inventory_from_db(audit.copy_database(node_db, tmp_path / "work"))
    assert found == {ALICE: {1: "body-a1", 2: "body-a2"}, BOB: {1: "body-b1"}}
    assert audit.top_level(found[ALICE]) == 2 and audit.top_level(found[BOB]) == 1


def test_a_level_gap_ends_the_top():
    assert audit.top_level({1: "a", 3: "c"}) == 1
    assert audit.top_level({}) == 0


def test_the_judged_kinds_follow_the_top():
    assert audit.judged_kinds(1) == [1, 2, 3, 4, 5, 6]
    assert audit.judged_kinds(2) == [4, 6, 7, 8]
    assert audit.judged_kinds(4) == [8, 10, 11]


def _report(replay_ok=True, historical=(), verdicts=()):
    return {"replay": {"ok": replay_ok}, "historical": list(historical),
            "accounts": [{"verdict": v} for v in verdicts]}


def test_exit_code_is_zero_only_for_a_clean_audit():
    assert audit.exit_code(_report(verdicts=("SAFE", "OPEN"))) == 0
    assert audit.exit_code(_report(replay_ok=False)) == 1
    assert audit.exit_code(_report(historical=[{"kind": 6}])) == 1
    assert audit.exit_code(_report(verdicts=("SAFE", "UNSAFE"))) == 1


def test_render_states_the_single_timestamp_caveat():
    report = _report(verdicts=("SAFE",))
    report["replay"].update(stopped_at_block=3, reason="")
    report["accounts"][0].update(account=ALICE, levels=[1], top=1, allowed=[], blocked=[{"kind": 1, "part": 1}])
    report["exit_code"] = audit.exit_code(report)
    text = audit.render(report)
    assert "one timestamp" in text and "result: PASS" in text


def test_replay_narration_goes_to_a_log_file_not_to_the_streams(tmp_path, capsys):
    import logging
    import sys

    log = tmp_path / "replay.log"
    with audit.replay_log(log):
        print("narration on stdout")
        print("narration on stderr", file=sys.stderr)
        logging.getLogger("tau_authority").warning(
            "authoritative evaluator unavailable: superseded by rebuilt block #7")
    captured = capsys.readouterr()
    text = log.read_text()
    assert "narration on stdout" in text and "narration on stderr" in text
    assert "superseded by rebuilt block #7" in text
    assert captured.out == ""
    assert captured.err.strip() == f"replay narration: {log}"
    root = logging.getLogger()
    assert not any(getattr(h, "stream", None) is not None and h.stream.closed
                   for h in root.handlers)


def test_a_mock_replay_is_refused(node_db, tmp_path, monkeypatch):
    monkeypatch.setenv("TAU_FORCE_TEST", "1")
    copy = audit.copy_database(node_db, tmp_path / "work")
    with pytest.raises(audit.AuditError, match="TAU_FORCE_TEST"):
        audit.replay(copy, tmp_path / "genesis.json")


def test_main_refuses_a_mock_replay_without_touching_the_source(
        node_db, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TAU_FORCE_TEST", "1")
    before = _digest(node_db)
    code = audit.main([str(node_db), "--work-dir", str(tmp_path / "work"),
                       "--genesis", str(tmp_path / "genesis.json")])
    assert code == 1
    assert "refusing to replay" in capsys.readouterr().err
    assert _digest(node_db) == before


# --- a refused genesis or stored chain state --------------------------

GENESIS = REPO / "networks" / "tau-testnet-v2" / "genesis.json"


@pytest.fixture
def mock_replay(temp_database, monkeypatch):
    """Lets the replay reach load_genesis on the mock engine. The refusals come
    before the engine runs, and the chain_state globals return after the test."""
    for name, value in list(vars(chain_state).items()):
        if name.startswith("_") and not name.startswith("__") and not callable(value) \
                and not isinstance(value, types.ModuleType):
            fresh = copy.copy(value) if isinstance(value, (dict, list, set)) else value
            monkeypatch.setattr(chain_state, name, fresh)
    monkeypatch.setattr(audit, "require_native", lambda: None)
    db._db_conn.close()
    db._db_conn = None


def _refused_genesis(tmp_path, change):
    data = json.loads(GENESIS.read_text())
    data = change(data) or data
    path = tmp_path / "refused-genesis.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return path


def _set_quorum(data, value):
    data["consensus_meta"]["mechanism_specific_metadata"]["vote_quorum"] = value


def _run_main(source, tmp_path, genesis, capsys):
    capsys.readouterr()
    code = audit.main([str(source), "--work-dir", str(tmp_path / "work"),
                       "--genesis", str(genesis)])
    return code, capsys.readouterr()


@pytest.mark.parametrize("change, reason", [
    (lambda d: _set_quorum(d, "count:0"), "genesis vote_quorum must be"),
    (lambda d: d.update(consensus_rules=None), "key 'consensus_rules' must be"),
    (lambda d: d.update(consensus_rules=["a"]), "key 'consensus_rules' must be"),
    (lambda d: [d], "key '$' must be an object"),
    (lambda d: "{not json", "Cannot read genesis artifact"),
], ids=["quorum-count-0", "rules-null", "rules-list", "genesis-list", "not-json"])
def test_main_gives_one_line_on_a_refused_genesis(
        mock_replay, tmp_path, capsys, change, reason):
    source = tmp_path / "empty.db"
    sqlite3.connect(source).close()
    code, captured = _run_main(source, tmp_path, _refused_genesis(tmp_path, change), capsys)
    assert code == 1
    assert captured.out == ""
    lines = captured.err.splitlines()
    assert len(lines) == 1 and lines[0].startswith("audit cannot run: FATAL: ")
    assert reason in lines[0]


def test_main_gives_one_line_on_a_refused_stored_chain_state(mock_replay, tmp_path, capsys):
    source = tmp_path / "source.db"
    config.set_database_path(str(source))
    chain_state.load_genesis(str(GENESIS))
    db.set_chain_state_value("quorum_policy", "count:0")
    db._db_conn.close()
    db._db_conn = None
    code, captured = _run_main(source, tmp_path, GENESIS, capsys)
    assert code == 1
    assert captured.out == ""
    lines = captured.err.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("audit cannot run: FATAL: stored quorum_policy must be")


@pytest.mark.parametrize("schema, reason", [
    ("CREATE TABLE blocks (block_number INTEGER)", "predates schema_version"),
    ("CREATE TABLE schema_version (version INTEGER NOT NULL);"
     "INSERT INTO schema_version VALUES (999)", "schema_version 999 != expected"),
], ids=["legacy-blocks", "other-schema-version"])
def test_main_gives_one_line_on_a_refused_database(mock_replay, tmp_path, capsys, schema, reason):
    source = tmp_path / "refused.db"
    with closing(sqlite3.connect(source)) as conn:
        conn.executescript(schema)
    code, captured = _run_main(source, tmp_path, GENESIS, capsys)
    assert code == 1
    lines = captured.err.splitlines()
    assert len(lines) == 1 and lines[0].startswith("audit cannot run: ")
    assert reason in lines[0]


def test_main_gives_one_line_on_a_refused_genesis_database(tmp_path, monkeypatch, capsys):
    def refuse(*args, **kwargs):
        raise GenesisDatabaseRefused("FATAL: Failed to initialize database")

    monkeypatch.setattr(audit, "run_audit", refuse)
    code, captured = _run_main(tmp_path / "any.db", tmp_path, GENESIS, capsys)
    assert code == 1
    assert captured.err == "audit cannot run: FATAL: Failed to initialize database\n"


def test_main_keeps_the_traceback_of_another_error(tmp_path, monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise RuntimeError("a defect of the audit")

    monkeypatch.setattr(audit, "run_audit", fail)
    with pytest.raises(RuntimeError, match="a defect of the audit"):
        _run_main(tmp_path / "any.db", tmp_path, GENESIS, capsys)
