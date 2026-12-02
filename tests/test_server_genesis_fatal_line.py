"""A node that refuses its genesis or stored state stops with one critical line, no traceback."""
import copy
import json
import logging
import sqlite3
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import chain_state
import config
import db
import server
from consensus.retractable import KIND_HEIGHT

SOURCE = Path(__file__).resolve().parent.parent / "networks" / "tau-testnet-v2" / "genesis.json"


@pytest.fixture
def fresh_state(temp_database, monkeypatch):
    for name, value in list(vars(chain_state).items()):
        if name.startswith("_") and not name.startswith("__") and not callable(value) \
                and not isinstance(value, types.ModuleType):
            fresh = copy.copy(value) if isinstance(value, (dict, list, set)) else value
            monkeypatch.setattr(chain_state, name, fresh)
    return temp_database


@pytest.fixture
def tau_module(monkeypatch):
    tau = MagicMock()
    container = MagicMock()
    container.tau_manager = tau
    monkeypatch.setattr(sys, "argv", ["server.py"])
    monkeypatch.setattr(server.tau_logging, "configure", lambda *_a, **_k: None)
    monkeypatch.setattr(server, "_start_watchdog", lambda: None)
    monkeypatch.setattr(server.ServiceContainer, "build", lambda *a, **k: container)
    monkeypatch.setattr(server, "_NETWORK_FATAL", None)
    return tau


def _genesis(tmp_path, **meta):
    data = json.loads(SOURCE.read_text())
    data["consensus_meta"]["mechanism_specific_metadata"].update(meta)
    path = tmp_path / "genesis.json"
    path.write_text(json.dumps(data))
    return str(path)


def _main_records(caplog, tau_module):
    with caplog.at_level(logging.DEBUG, logger=server.logger.name):
        with pytest.raises(SystemExit) as excinfo:
            server.main()
    assert excinfo.value.code == 1
    tau_module.request_shutdown.assert_called_once_with()
    return [r for r in caplog.records if r.name == server.logger.name and r.levelno >= logging.ERROR]


@pytest.mark.parametrize("meta, reason", [
    ({"vote_quorum": "count:0"}, "FATAL: genesis vote_quorum must be"),
    ({"faucet_amount": -1}, "FATAL: genesis faucet_amount must be in"),
], ids=["vote_quorum", "faucet_amount"])
def test_a_refused_genesis_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, meta, reason):
    path = _genesis(tmp_path, **meta)
    monkeypatch.setattr(
        server, "_run_server", lambda _c: chain_state.initialize_persistent_state(path))

    records = _main_records(caplog, tau_module)

    assert len(records) == 1
    assert records[0].levelno == logging.CRITICAL
    assert reason in records[0].getMessage()
    assert records[0].exc_info is None


def test_a_tampered_retractable_row_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    path = _genesis(tmp_path)
    chain_state.load_genesis(path)
    tampered = (bytes(32), "aa" * 48, "bb" * 48, 10, 0, KIND_HEIGHT, 100)
    monkeypatch.setattr(db, "load_retractable_state", lambda: ([tampered], 0, bytes(32)))
    monkeypatch.setattr(
        server, "_run_server", lambda _c: chain_state.initialize_persistent_state(path))

    records = _main_records(caplog, tau_module)

    assert len(records) == 1
    assert records[0].levelno == logging.CRITICAL
    assert "FATAL: corrupt retractable transfer state" in records[0].getMessage()
    assert records[0].exc_info is None


def _assert_one_critical_line(records, reason):
    assert [(r.levelno, r.exc_info) for r in records] == [(logging.CRITICAL, None)]
    assert reason in records[0].getMessage()
    assert "\n" not in records[0].getMessage()


def _start_with_genesis(path, tau_module, monkeypatch, caplog):
    monkeypatch.setattr(
        server, "_run_server", lambda _c: chain_state.initialize_persistent_state(str(path)))
    return _main_records(caplog, tau_module)


@pytest.mark.parametrize("content, reason", [
    (None, "No such file or directory"),
    (b"{", "Expecting property name"),
    (b"\xff", "can't decode byte 0xff"),
], ids=["missing", "not_json", "not_utf8"])
def test_an_unreadable_genesis_file_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, content, reason):
    path = tmp_path / "genesis.json"
    if content is not None:
        path.write_bytes(content)

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: Cannot read genesis artifact {path}: ")
    assert reason in records[0].getMessage()


def test_a_folder_as_genesis_file_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    records = _start_with_genesis(tmp_path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: Cannot read genesis artifact {tmp_path}: ")


@pytest.mark.parametrize("balance", ["ten", None, float("inf")], ids=repr)
def test_a_genesis_balance_that_is_not_an_integer_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, balance):
    path = Path(_genesis(tmp_path))
    data = json.loads(path.read_text())
    data["accounts_state"]["ab" * 48] = balance
    path.write_text(json.dumps(data))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(
        records, f"FATAL: genesis balance of {'ab' * 48!r} is not an integer: {balance!r}")


def test_a_programming_error_in_the_genesis_load_keeps_its_traceback(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    path = _genesis(tmp_path)
    monkeypatch.setattr(json, "load", MagicMock(side_effect=TypeError("boom")))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    assert len(records) == 1
    assert records[0].getMessage() == "An unexpected server error occurred."
    assert isinstance(records[0].exc_info[1], TypeError)


@pytest.fixture
def start_database(tmp_path, tau_module, monkeypatch):
    """Start the server on a database path. The start never goes past init_db."""
    container = server.ServiceContainer.build()
    container.db = db
    container.chain_state.initialize_persistent_state.side_effect = AssertionError("init_db passed")
    path = tmp_path / "start.sqlite"
    monkeypatch.setattr(config, "STRING_DB_PATH", str(path))
    monkeypatch.setattr(db, "_db_conn", None)
    return path


def _execute(path, *statements):
    conn = sqlite3.connect(path)
    with conn:
        for statement in statements:
            conn.execute(statement)
    conn.close()


@pytest.mark.parametrize("statements, reason", [
    (["CREATE TABLE blocks (block_number INTEGER PRIMARY KEY, block_data TEXT)"],
     "predates schema_version"),
    (["CREATE TABLE mempool (id INTEGER PRIMARY KEY, payload TEXT, status TEXT,"
      " estimated_fee INTEGER, received_at INTEGER)"],
     "predates schema_version"),
    (["CREATE TABLE schema_version (version INTEGER NOT NULL)",
      f"INSERT INTO schema_version VALUES ({db.SCHEMA_VERSION + 1})"],
     f"DB schema_version {db.SCHEMA_VERSION + 1} != expected"),
], ids=["blocks", "mempool", "version"])
def test_a_refused_database_schema_gives_one_critical_line(
        start_database, tau_module, caplog, statements, reason):
    _execute(start_database, *statements)

    records = _main_records(caplog, tau_module)

    _assert_one_critical_line(records, "FATAL: D")
    assert reason in records[0].getMessage()


def test_an_unreadable_database_gives_one_critical_line(start_database, tau_module, caplog):
    start_database.mkdir()

    records = _main_records(caplog, tau_module)

    _assert_one_critical_line(
        records, f"FATAL: Failed to initialize database at {start_database}: ")


def test_a_programming_error_in_init_db_keeps_its_traceback(
        start_database, tau_module, monkeypatch, caplog):
    monkeypatch.setattr(db, "init_db", MagicMock(side_effect=TypeError("boom")))

    records = _main_records(caplog, tau_module)

    assert len(records) == 1
    assert records[0].getMessage() == "An unexpected server error occurred."
    assert isinstance(records[0].exc_info[1], TypeError)


def test_a_refused_genesis_is_still_a_value_error():
    from errors import ChainStateRefused
    assert issubclass(ChainStateRefused, ValueError)


def test_a_programming_error_keeps_its_traceback(tau_module, monkeypatch, caplog):
    monkeypatch.setattr(server, "_run_server", MagicMock(side_effect=ValueError("boom")))

    records = _main_records(caplog, tau_module)

    assert len(records) == 1
    assert records[0].getMessage() == "An unexpected server error occurred."
    assert records[0].exc_info is not None
    assert isinstance(records[0].exc_info[1], ValueError)
