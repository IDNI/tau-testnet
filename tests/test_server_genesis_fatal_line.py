"""A node that refuses its genesis or stored state stops with one critical line, no traceback."""
import copy
import json
import logging
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import chain_state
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
