"""The cutover audit's mock-safe pieces: copy, historical scan, inventory, exit
code and the refusal to replay on the mock engine. Classification and the real
replay run in tests/test_authority_chain_native.py and the two-node E2E."""
import hashlib
import importlib.util
import pathlib
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest

import chain_state
import config
import db
import tau_authority
import tau_defs
import tau_shrink
import tau_speculation
from block import Block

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
    db.set_chain_state_value("canonical_head_hash", head.block_hash)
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


@pytest.fixture
def stopped_start(node_db, tmp_path, monkeypatch):
    """Replay a copy whose start stops with this error, or call the tool on it."""
    original, conn = config.STRING_DB_PATH, db._db_conn

    def run(error, tip=None, *, tool=False):
        def initialize(**_kwargs):
            raise error

        monkeypatch.setattr(audit, "require_native", lambda: None)
        monkeypatch.setattr(chain_state, "load_genesis", lambda *a, **k: None)
        monkeypatch.setattr(tau_authority, "owner",
                            lambda: SimpleNamespace(initialize=initialize))
        if tool:
            return audit.main([str(node_db), "--work-dir", str(tmp_path / "work"),
                               "--genesis", str(tmp_path / "genesis.json")])
        copy = audit.copy_database(node_db, tmp_path / "work")
        return audit.replay(copy, tmp_path / "genesis.json", tip)[0]

    yield run
    if db._db_conn is not None:
        db._db_conn.close()
    db._db_conn = conn
    config.set_database_path(original)


@pytest.mark.parametrize("tip", [None, 3])
def test_a_rebuild_that_stops_at_no_known_block_is_the_result_of_the_replay(stopped_start, tip):
    result = chain_state.RebuildResult(ok=False, reason="unexpected")
    error = tau_authority.AuthorityMismatch("journal rebuild stopped", rebuild=result)
    assert stopped_start(error, tip) is result


def test_a_start_that_stops_with_no_rebuild_is_no_result(stopped_start):
    error = tau_authority.AuthorityMismatch("committed anchors disagree")
    with pytest.raises(tau_authority.AuthorityMismatch) as stop:
        stopped_start(error, None)
    assert stop.value is error


@pytest.mark.parametrize("error", [
    tau_authority.AuthorityMismatch("committed anchors disagree"),
    tau_authority.AuthorityUnavailable("no program baseline"),
    tau_speculation.WorkerLost("the worker is gone"),
    tau_shrink.ShrinkAuditFailure("a wrong edit"),
    MemoryError("no memory"),
    sqlite3.OperationalError("database is locked"),
], ids=lambda error: type(error).__name__)
def test_the_tool_gives_no_result_when_its_node_does_not_start(stopped_start, capsys, error):
    assert stopped_start(error, tool=True) == 1
    captured = capsys.readouterr()
    assert captured.err.splitlines()[-1] == f"audit cannot run: {error}"
    assert captured.out == ""


def test_the_tool_does_not_hide_a_fault_of_its_code(stopped_start):
    with pytest.raises(KeyError):
        stopped_start(KeyError("a fault"), tool=True)


def test_main_refuses_a_mock_replay_without_touching_the_source(
        node_db, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TAU_FORCE_TEST", "1")
    before = _digest(node_db)
    code = audit.main([str(node_db), "--work-dir", str(tmp_path / "work"),
                       "--genesis", str(tmp_path / "genesis.json")])
    assert code == 1
    assert "refusing to replay" in capsys.readouterr().err
    assert _digest(node_db) == before
