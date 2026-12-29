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
SOURCE_STATE_HASH = json.loads(SOURCE.read_text())["block_0"]["header"]["state_hash"]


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


MISSING = object()
MECHANISM = "consensus_meta.mechanism_specific_metadata"


def _set_key(data, key_path, value):
    if not key_path:
        return value
    *parents, last = key_path.split(".")
    target = data
    for parent in parents:
        target = target[parent]
    if value is MISSING:
        del target[last]
    else:
        target[last] = value
    return data


@pytest.mark.parametrize("chain, key_path, value, named_key", [
    ("new", "", [], "$"),
    ("new", "", None, "$"),
    ("new", "accounts_state", [], "accounts_state"),
    ("new", "accounts_state", None, "accounts_state"),
    ("new", "accounts_state", MISSING, "accounts_state"),
    ("new", "application_rules", None, "application_rules"),
    ("new", "application_rules", [], "application_rules"),
    ("new", "application_rules", MISSING, "application_rules"),
    ("new", "consensus_rules", {}, "consensus_rules"),
    ("new", "consensus_rules", MISSING, "consensus_rules"),
    ("new", "consensus_meta", [1], "consensus_meta"),
    ("new", "consensus_meta", None, "consensus_meta"),
    ("new", "consensus_meta", MISSING, "consensus_meta"),
    ("new", "consensus_meta.active_validators", 1, "consensus_meta.active_validators"),
    ("new", "consensus_meta.active_validators", MISSING, "consensus_meta.active_validators"),
    ("new", MECHANISM, [1], MECHANISM),
    ("new", MECHANISM, None, MECHANISM),
    ("new", MECHANISM, [], MECHANISM),
    ("new", MECHANISM + ".eligibility_mode", [], MECHANISM + ".eligibility_mode"),
    ("new", MECHANISM + ".fee_beneficiary", {}, MECHANISM + ".fee_beneficiary"),
    ("new", "block_0", MISSING, "block_0"),
    ("new", "block_0", [], "block_0"),
    ("new", "block_0.header", [], "block_0.header"),
    ("new", "block_0.header.timestamp", [1], "block_0.header.timestamp"),
    ("new", "block_0.header.block_number", {"number": 0}, "block_0.header.block_number"),
    ("existing", "block_0", MISSING, "block_0"),
    ("existing", "block_0", [], "block_0"),
    ("existing", "block_0.hash", MISSING, "block_0.hash"),
    ("existing", "block_0.header", MISSING, "block_0.header"),
    ("existing", "block_0.header", [], "block_0.header"),
    ("restore", "consensus_meta", MISSING, "consensus_meta"),
    ("restore", "consensus_meta", None, "consensus_meta"),
    ("restore", "consensus_meta", [], "consensus_meta"),
    ("restore", "consensus_meta", False, "consensus_meta"),
    ("restore", "consensus_meta", "", "consensus_meta"),
], ids=lambda value: "missing" if value is MISSING else value if isinstance(value, str) else repr(value))
def test_a_genesis_key_fault_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, chain, key_path, value, named_key):
    path = Path(_genesis(tmp_path))
    if chain != "new":
        chain_state.load_genesis(str(path))
    if chain == "restore":
        db.set_chain_state_value("active_validators", "[]")
    path.write_text(json.dumps(_set_key(json.loads(path.read_text()), key_path, value)))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"genesis artifact {str(path)!r} key {named_key!r} must be ")


def test_a_genesis_that_is_nested_too_deep_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    path = tmp_path / "genesis.json"
    path.write_text("[" * 200000 + "]" * 200000)

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: Cannot read genesis artifact {path}: ")


@pytest.mark.parametrize("chain, key_path, value, reason", [
    ("new", "consensus_meta.active_validators", ["bad"], "exactly 96 hex chars"),
    ("new", "consensus_meta.active_validators", ["gg" * 48], "must be valid hex"),
    ("restore", "consensus_meta.active_validators", ["bad"], "exactly 96 hex chars"),
    ("new", "block_0.header.previous_hash", "bad", "Invalid hex string for previous_hash"),
    ("new", "block_0.header.merkle_root", "bad", "Invalid hex string for merkle_root"),
    ("new", "block_0.header.proposer_pubkey", "bad", "Invalid hex string for proposer_pubkey"),
    ("new", "block_0.header.state_hash", "bad", "Invalid hex string for state_hash"),
    ("new", "block_0.header.block_number", 1, "Block hash mismatch"),
    ("new", "block_0.header.timestamp", float("nan"), "cannot convert float NaN to integer"),
    ("new", "block_0.header.timestamp", float("inf"), "cannot convert float infinity to integer"),
    ("new", "block_0.header.timestamp", 10 ** 30, "int too big to convert"),
    ("new", "block_0.header.timestamp", -1, "can't convert negative int to unsigned"),
    ("new", "block_0.header.timestamp", 2 ** 63, "within the SQLite integer range"),
    ("new", "block_0.tx_ids", ["\ud800"], "text without lone surrogates"),
    ("new", "block_0.hash", "\ud800", "text without lone surrogates"),
    ("new", "accounts_state", {"a": 10 ** 30}, "within the SQLite integer range"),
    ("new", "accounts_state", {"a": str(10 ** 30)}, "within the SQLite integer range"),
    ("new", "accounts_state", {"a": -(2 ** 63) - 1}, "within the SQLite integer range"),
    ("new", "accounts_state", {"\ud800": 1}, "text without lone surrogates"),
    ("new", "accounts_state", {"\udfff": 1}, "text without lone surrogates"),
    *[("new", field, value, reason)
      for field in ("application_rules", "consensus_rules", MECHANISM + ".eligibility_mode",
                    MECHANISM + ".fee_beneficiary")
      for value, reason in [(10 ** 30, "within the SQLite integer range"),
                            ("\ud800", "text without lone surrogates"),
                            (float("nan"), "a value other than NaN")]],
], ids=["validator_length", "validator_hex", "validator_restore", "previous_hash", "merkle_root",
        "proposer_pubkey", "state_hash", "hash_mismatch", "nan", "infinity", "large", "negative",
        "timestamp_storage", "tx_id_surrogate", "hash_surrogate", "balance_large",
        "balance_large_string", "balance_low", "address_surrogate", "address_last_surrogate",
        *[f"{field}_{fault}" for field in ("application", "consensus", "eligibility", "fee")
          for fault in ("large", "surrogate", "nan")]])
def test_a_genesis_value_fault_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, chain, key_path, value, reason):
    path = Path(_genesis(tmp_path))
    if chain == "restore":
        chain_state.load_genesis(str(path))
        db.set_chain_state_value("active_validators", "[]")
    path.write_text(json.dumps(_set_key(json.loads(path.read_text()), key_path, value)))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: genesis artifact {str(path)!r} ")
    assert reason in records[0].getMessage()
    if chain == "new":
        assert db.get_genesis_hash() == ""


KEY = "ab" * 48
ACCOUNT_KEY_FAULTS = {
    "upper": KEY.upper(),
    "one_letter_upper": "A" + KEY[1:],
    "95_digits": KEY[:95],
    "spaces_inside": "ab " * 32,
    "tabs_inside": "ab\t" * 32,
    "two_spaces_at_start": "  " + KEY[:94],
    "newline_at_end": KEY + "\n",
    "two_newlines_at_end": KEY[:94] + "\n\n",
    "96_spaces": " " * 96,
}
FEE_KEY_FAULTS = {**ACCOUNT_KEY_FAULTS, "proposer_word": "proposer", "number": 7}


def _genesis_on(chain, tmp_path, edit):
    path = Path(_genesis(tmp_path))
    if chain == "existing":
        chain_state.load_genesis(str(path))
    data = json.loads(path.read_text())
    edit(data)
    path.write_text(json.dumps(data))
    return path


def _set_fee_beneficiary(data, value):
    mechanism = data["consensus_meta"]["mechanism_specific_metadata"]
    if value is MISSING:
        mechanism.pop("fee_beneficiary", None)
    else:
        mechanism["fee_beneficiary"] = value


@pytest.mark.parametrize("chain", ["new", "existing"])
@pytest.mark.parametrize("fault", list(ACCOUNT_KEY_FAULTS))
def test_a_genesis_account_key_that_is_not_lowercase_hex_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, chain, fault):
    address = ACCOUNT_KEY_FAULTS[fault]
    path = _genesis_on(chain, tmp_path, lambda data: data["accounts_state"].update({address: 10}))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: genesis artifact {str(path)!r} key "
                                       f"{'accounts_state.' + address!r} must be ")
    if chain == "new":
        assert db.get_genesis_hash() == ""


@pytest.mark.parametrize("chain", ["new", "existing"])
@pytest.mark.parametrize("fault", list(FEE_KEY_FAULTS))
def test_a_genesis_fee_beneficiary_that_is_not_lowercase_hex_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, chain, fault):
    path = _genesis_on(chain, tmp_path,
                       lambda data: _set_fee_beneficiary(data, FEE_KEY_FAULTS[fault]))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: genesis artifact {str(path)!r} key "
                                       f"{MECHANISM + '.fee_beneficiary'!r} must be ")
    if chain == "new":
        assert db.get_genesis_hash() == ""


@pytest.mark.parametrize("chain", ["new", "existing"])
@pytest.mark.parametrize("beneficiary", [KEY, "", None, MISSING],
                         ids=["key", "empty", "null", "missing"])
def test_a_genesis_with_lowercase_keys_loads(fresh_state, tmp_path, chain, beneficiary):
    def edit(data):
        data["accounts_state"][KEY] = 10
        _set_fee_beneficiary(data, beneficiary)

    path = _genesis_on(chain, tmp_path, edit)

    chain_state.load_genesis(str(path))

    assert chain_state._genesis_accounts_state[KEY] == 10
    assert chain_state._genesis_fee_beneficiary == (
        "" if beneficiary is MISSING else beneficiary)


@pytest.mark.parametrize("source", [SOURCE, SOURCE.parent.parent.parent / "data" / "genesis.json"],
                         ids=["network", "data"])
def test_the_shipped_genesis_files_load(fresh_state, source):
    chain_state.load_genesis(str(source))

    assert db.get_genesis_hash() == json.loads(source.read_text())["block_0"]["hash"]


@pytest.mark.parametrize("number", [1, 2 ** 63 - 1, 2 ** 63])
def test_a_genesis_block_number_other_than_0_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, number):
    from block import BlockHeader, compute_merkle_root, sha256_hex

    path = Path(_genesis(tmp_path))
    correct = path.read_text()
    data = json.loads(correct)
    block = data["block_0"]
    block["header"].update(block_number=number, merkle_root=compute_merkle_root([]))
    block["hash"] = sha256_hex(BlockHeader(**block["header"]).canonical_bytes())
    path.write_text(json.dumps(data))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(
        records, f"genesis artifact {str(path)!r} key 'block_0.header.block_number' must be 0")
    assert records[0].getMessage().endswith("must be 0")
    with db._db_lock:
        assert db._db_conn.execute("SELECT count(*) FROM blocks").fetchone() == (0,)

    path.write_text(correct)
    chain_state.load_genesis(str(path))

    assert db.get_genesis_hash() == json.loads(correct)["block_0"]["hash"]


@pytest.mark.parametrize("value, shown", [
    ("\ud800", r"'\ud800'"),
    ("bad\r\nhash", r"'bad\r\nhash'"),
    ("ab" * 32, f"'{'ab' * 32}'"),
], ids=["surrogate", "line_end", "normal"])
def test_a_genesis_hash_mismatch_shows_an_escaped_hash(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, value, shown):
    path = Path(_genesis(tmp_path))
    chain_state.load_genesis(str(path))
    found = db.get_genesis_hash()
    data = _set_key(json.loads(path.read_text()), "block_0.hash", value)
    data["block_0"]["header"]["state_hash"] = "00" * 32
    path.write_text(json.dumps(data))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"mismatched! Expected: {shown}, Found: {found!r}")
    records[0].getMessage().encode("utf-8")


def test_a_genesis_hash_mismatch_shows_an_escaped_stored_hash(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    path = Path(_genesis(tmp_path))
    correct = json.loads(path.read_text())
    path.write_text(json.dumps(_set_key(copy.deepcopy(correct), "block_0.hash", "bad\r\nhash")))
    chain_state.load_genesis(str(path))
    path.write_text(json.dumps(correct))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(
        records, rf"mismatched! Expected: '{correct['block_0']['hash']}', Found: 'bad\r\nhash'")


@pytest.mark.parametrize("stored, key, value, shown", [
    (MISSING, "state_hash", "\ud800",
     rf"'state_hash' mismatched! Expected: '\ud800', Found: '{SOURCE_STATE_HASH}"),
    (MISSING, "state_hash", "a\r\nb",
     rf"'state_hash' mismatched! Expected: 'a\r\nb', Found: '{SOURCE_STATE_HASH}"),
    (MISSING, "state_hash", "00" * 32,
     f"'state_hash' mismatched! Expected: '{'00' * 32}', Found: '{SOURCE_STATE_HASH}"),
    (MISSING, "\ud800", 1, r"'\ud800' mismatched! Expected: 1, Found: None"),
    (MISSING, "a\r\nb", 1, r"'a\r\nb' mismatched! Expected: 1, Found: None"),
    ("\ud800", "state_locator", 1, r"'state_locator' mismatched! Expected: 1, Found: '\ud800'"),
    ("a\r\nb", "state_locator", 1, r"'state_locator' mismatched! Expected: 1, Found: 'a\r\nb'"),
], ids=["value_surrogate", "value_line_end", "value_normal", "key_surrogate", "key_line_end",
        "stored_surrogate", "stored_line_end"])
def test_a_genesis_header_mismatch_shows_escaped_text(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, stored, key, value, shown):
    path = Path(_genesis(tmp_path))
    data = json.loads(path.read_text())
    if stored is not MISSING:
        data["block_0"]["header"][key] = stored
        path.write_text(json.dumps(data))
    chain_state.load_genesis(str(path))
    data["block_0"]["header"][key] = value
    path.write_text(json.dumps(data))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: Genesis Block 0 header field {shown}")
    records[0].getMessage().encode("utf-8")


def test_a_correct_genesis_starts_after_a_refused_validator(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    path = Path(_genesis(tmp_path))
    correct = path.read_text()
    path.write_text(json.dumps(_set_key(json.loads(correct), "consensus_meta.active_validators", ["bad"])))
    _start_with_genesis(path, tau_module, monkeypatch, caplog)

    path.write_text(correct)
    chain_state.load_genesis(str(path))

    assert db.get_genesis_hash() == json.loads(correct)["block_0"]["hash"]


@pytest.mark.parametrize("chain", ["new", "restore"])
def test_a_validator_fault_with_line_ends_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, chain):
    path = Path(_genesis(tmp_path))
    if chain == "restore":
        chain_state.load_genesis(str(path))
        db.set_chain_state_value("active_validators", "[]")
    monkeypatch.setattr(chain_state, "normalize_validator_set",
                        MagicMock(side_effect=OverflowError("bad\r\nvalidator")))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: genesis artifact {str(path)!r} active_validators: bad validator")
    assert "\r" not in records[0].getMessage()


def test_a_block_fault_with_line_ends_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    from block import Block

    original = Path(_genesis(tmp_path))
    path = tmp_path / "genesis\nartifact.json"
    path.write_text(original.read_text())
    monkeypatch.setattr(Block, "from_dict", MagicMock(side_effect=ValueError("bad\r\nblock")))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, f"FATAL: genesis artifact {str(path)!r} block_0: bad block")
    assert "\r" not in records[0].getMessage()


def test_a_type_error_in_block_from_dict_keeps_its_traceback(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    from block import Block

    path = Path(_genesis(tmp_path))
    error = TypeError("boom")
    monkeypatch.setattr(Block, "from_dict", MagicMock(side_effect=error))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    assert [(r.levelno, r.exc_info[1]) for r in records] == [(logging.ERROR, error)]


def test_a_database_refusal_in_the_genesis_load_gives_one_critical_line(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog):
    from errors import DatabaseError

    path = _genesis(tmp_path)
    monkeypatch.setattr(db, "init_db", MagicMock(side_effect=DatabaseError("second init")))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    _assert_one_critical_line(records, "second init")
    assert path in records[0].getMessage()


def test_a_genesis_database_refusal_is_still_a_database_error(
        fresh_state, tmp_path, monkeypatch):
    from errors import ChainStateRefused, DatabaseError

    path = _genesis(tmp_path)
    monkeypatch.setattr(db, "init_db", MagicMock(side_effect=DatabaseError("second\ninit")))
    with pytest.raises(DatabaseError) as info:
        chain_state.load_genesis(path)
    assert isinstance(info.value, ChainStateRefused)
    assert "\n" not in str(info.value)
    data = json.loads(Path(path).read_text())
    assert chain_state._genesis_accounts_state == {
        address: int(balance) for address, balance in data["accounts_state"].items()}
    assert chain_state._genesis_application_rules == data["application_rules"]
    assert chain_state._genesis_consensus_rules == data["consensus_rules"]


def test_a_validator_restore_needs_no_key_of_a_new_chain(fresh_state, tmp_path):
    path = Path(_genesis(tmp_path))
    chain_state.load_genesis(str(path))
    validators = chain_state._lifecycle_manager.active_validators
    db.set_chain_state_value("active_validators", "[]")
    data = json.loads(path.read_text())
    for key in ("accounts_state", "application_rules", "consensus_rules"):
        del data[key]
    path.write_text(json.dumps(data))

    chain_state.load_genesis(str(path))

    assert validators
    assert chain_state._lifecycle_manager.active_validators == validators


@pytest.mark.parametrize("error", [TypeError("boom"), RecursionError("boom")], ids=["type", "recursion"])
def test_a_programming_error_in_the_second_init_db_keeps_its_traceback(
        fresh_state, tmp_path, tau_module, monkeypatch, caplog, error):
    path = Path(_genesis(tmp_path))
    monkeypatch.setattr(db, "init_db", MagicMock(side_effect=error))

    records = _start_with_genesis(path, tau_module, monkeypatch, caplog)

    assert len(records) == 1
    assert records[0].levelno == logging.ERROR
    assert records[0].exc_info[1] is error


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
