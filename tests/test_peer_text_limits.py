"""A text that a peer or a client chooses comes back cut and with escaped control characters."""
import json
import logging
import sys
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

from bls_keys import SK_ALICE, SK_CAROL, pubkey_hex, sign_tx
from commands import sendtx
from consensus.admission import (
    TipAdmissionView,
    _screen_guard_domains,
    precheck_scheduled_update,
    validate_mempool_admission,
)
from consensus.approvals import (
    ApprovalShapeError,
    _normalize_index_map,
    screen_policy_widths,
    screen_slot_widths,
    screen_stream_widths,
)
from consensus.engine import TauConsensusEngine, _stops_apply
from consensus.governance import ConsensusLifecycleManager, validate_shared_rule_limits
from consensus.json_numbers import number_error
from consensus.rule_fragment import RuleFragmentError, parse_rule_unit
from consensus.serialization import (
    encode_bool,
    encode_host_contract_patch,
    encode_string,
    encode_uint32,
    encode_uint64,
)
from consensus.state import TauStateSnapshot
from consensus.tx_checks import apply_tx_error, check_transfer
from errors import TauEngineCrash
from network.protocols import TAU_MAX_TX_BYTES_BY_TYPE
from utils import SHOWN_CHARS, SHOWN_PARTS, shown_parts, shown_text

ALICE = pubkey_hex(SK_ALICE)
CAROL = pubkey_hex(SK_CAROL)

# 1 MiB of text. Each 8 characters hold a line end, a CR, an ESC and a NUL.
BIG = "ab\ncd\r\x1b\x00" * (1 << 17)


def _bounded(text: str, limit: int = SHOWN_CHARS + 100) -> bool:
    return len(text) <= limit and text.isprintable()


def _envelope(**over):
    tx = {
        "sender_pubkey": ALICE,
        "sequence_number": 0,
        "expiration_time": int(time.time()) + 3600,
        "expire_at_height": 10,
        "fee_limit": "0",
        "operations": {},
    }
    tx.update(over)
    return tx


@pytest.mark.parametrize(
    "value, limit, mark, expected",
    [
        ("abc", 3, "...", "abc"),
        ("abcd", 3, "...", "abc..."),
        ("a\nb", 10, "...", "a\\nb"),
        ("ab\n", 3, "...", "ab..."),
        ("ab\n", 3, "", "ab"),
        ("", 3, "...", ""),
        (None, 10, "...", "None"),
        (["x\ty"], 20, "...", "['x\\ty']"),
        ("é\u200b", 10, "...", "é\\u200b"),
    ],
)
def test_shown_text_escapes_and_cuts_without_splitting_an_escape(value, limit, mark, expected):
    assert shown_text(value, limit, mark) == expected


def test_shown_text_of_one_mib_is_short_and_printable():
    shown = shown_text(BIG)
    assert shown.endswith("...")
    assert _bounded(shown, SHOWN_CHARS + 3)


def test_sendtx_answer_for_an_unknown_tx_type_is_bounded():
    verdict = sendtx._check_tx_envelope(_envelope(tx_type=BIG))
    assert verdict["code"] == "TX_REJECTED"
    assert _bounded(verdict["message"])
    assert _bounded(verdict["details"]["tx_type"])


def test_sendtx_answer_for_a_bad_fee_limit_is_bounded():
    verdict = sendtx._check_tx_envelope(_envelope(fee_limit=BIG))
    assert verdict["code"] == "INVALID_PARAMS"
    assert _bounded(verdict["details"]["fee_limit"], 64 + 3)


def test_admission_error_for_an_unknown_tx_type_is_bounded():
    view = MagicMock(spec=TipAdmissionView)
    view.next_block_height = 5
    result = validate_mempool_admission(_envelope(tx_type=BIG), view)
    assert not result.is_valid
    assert "Unknown or unsupported tx_type" in result.error
    assert _bounded(result.error)


@pytest.mark.parametrize(
    "transfer",
    [
        [BIG],
        [ALICE, CAROL, BIG],
        [ALICE, CAROL, [BIG]],
        [ALICE, CAROL, "-" + "9" * 300],
    ],
    ids=["format", "amount_text", "amount_type", "amount_range"],
)
def test_check_transfer_error_and_apply_receipt_are_bounded(transfer):
    error = check_transfer(transfer, ALICE)
    assert error is not None and _bounded(error)
    tx = {"tx_type": "user_tx", "sender_pubkey": ALICE, "operations": {"1": [transfer]}}
    reason, detail = apply_tx_error(tx)
    assert reason == "invalid_transfer"
    assert _bounded(detail)


def _payload_lines(caplog, payload):
    with caplog.at_level(logging.DEBUG, logger="commands.sendtx"), \
         patch("commands.sendtx.queue_transaction", return_value={"ok": False}):
        sendtx.execute("sendtx " + payload, None)
    return [r.getMessage() for r in caplog.records if "Received sendtx payload" in r.getMessage()]


def test_sendtx_debug_log_of_the_raw_payload_is_bounded(caplog):
    lines = _payload_lines(caplog, BIG)
    assert len(lines) == 1 and _bounded(lines[0], max(TAU_MAX_TX_BYTES_BY_TYPE.values()) + 100)


def test_sendtx_debug_log_holds_a_full_signed_payload(caplog):
    tx = _envelope(operations={"1": [[ALICE, CAROL, "10"]]})
    payload = json.dumps(sign_tx(tx, SK_ALICE))
    assert len(payload) > SHOWN_CHARS
    lines = _payload_lines(caplog, payload)
    assert lines == [f"Received sendtx payload: {payload}"]
    governance = json.dumps({"tx_type": "consensus_rule_update", "rule_revisions": ["r" * 200_000]})
    assert _payload_lines(caplog, governance)[-1] == f"Received sendtx payload: {governance}"


def test_reorg_restore_log_of_a_dropped_tx_is_bounded(temp_database, caplog):
    rejected = sendtx._qt_err("TX_REJECTED", BIG)
    with caplog.at_level(logging.WARNING, logger="commands.sendtx"), \
         patch("commands.sendtx._restore_verdict", return_value=rejected):
        result = sendtx.readmit_orphaned_transactions([sign_tx(_envelope(), SK_ALICE)])
    [tx_hash] = result["dropped"]
    lines = [r.getMessage() for r in caplog.records if "Reorg restore dropped" in r.getMessage()]
    assert lines == [f"Reorg restore dropped {tx_hash}: TX_REJECTED {shown_text(BIG)}"]
    assert _bounded(lines[0], SHOWN_CHARS + 200)


@pytest.mark.parametrize(
    "value, expected",
    [
        ({1: "a", 2: ["b", 3]}, "{1: 'a', 2: ['b', ... 1 more]}"),
        (("x\ny",), "('x\\n...',)"),
        (([1, 2, 3, 4],), "([1, 2, ... 2 more],)"),
        ((1, (2, 3)), "(1, (2, ... 1 more))"),
        ([], "[]"),
        ("z" * 5, "'zzz...'"),
        ([1, 2, 3, 4, 5], "[1, 2, 3, ... 2 more]"),
        ({"k": [[1, 2], 3]}, "{'k': [[1, ... 1 more], ... 1 more]}"),
        (["a'bc"], "[\"a'b...\"]"),
        (["\\\\x"], "['\\\\...']"),
        (["'\"x"], "['\\'\"...']"),
    ],
)
def test_shown_parts_cuts_each_part_and_the_part_count(value, expected):
    assert shown_parts(value, limit=3, max_parts=3) == expected


@pytest.mark.parametrize(
    "value", [["a'b", "c\\d"], ["'\"", "\x00\u2028", "\ud800"], ("\\'",), ((("x",),),), (), {"k": ("v",)}]
)
def test_shown_parts_of_quotes_and_one_item_tuples_equals_its_text(value):
    assert shown_parts(value) == str(value)


def test_shown_parts_of_a_normal_message_equals_its_text():
    message = {1: "10", 3: "{ #x" + ALICE + " }:bv[384]", 13: ["7", "8"], 5: "1700000000"}
    assert shown_parts(message) == str(message)


def test_shown_parts_of_a_huge_message_is_short_and_printable():
    shown = shown_parts({str(i): [BIG[:5000]] * 5 for i in range(10_000)})
    assert len(shown) < SHOWN_PARTS * (2 * SHOWN_CHARS + 20) and shown.isprintable()


def test_number_error_path_escapes_a_key_with_line_ends():
    reason = number_error({"a\nb" + BIG: 1.5})
    assert reason.startswith("number at $.a\\nb")
    assert _bounded(reason)


# Under the 256 KiB cap of a consensus_rule_update, also as JSON.
PATCH_TEXT = ("abcdefg\n" * 25_000) + "\x1b"


@pytest.fixture
def update_view():
    view = MagicMock(spec=TipAdmissionView)
    view.active_validators = {"a" * 96}
    view.next_block_height = 50
    view.current_consensus_rules = "o6\no7\n"
    view.host_contract = {}
    view.get_update_lifecycle_state.return_value = None
    view.is_update_pending.return_value = False
    return view


@pytest.mark.parametrize(
    "patch",
    [
        {PATCH_TEXT: 1},
        {"proof_scheme": PATCH_TEXT},
        {"fork_choice_scheme": PATCH_TEXT},
        {"input_contract_version": PATCH_TEXT},
        {"shared_rule_limits": {PATCH_TEXT: 1}},
    ],
    ids=["unknown_key", "proof_scheme", "fork_choice_scheme", "input_contract_version",
         "shared_rule_limits_key"],
)
def test_host_contract_patch_errors_are_bounded(patch, update_view):
    tx = {
        "tx_type": "consensus_rule_update",
        "expire_at_height": 5000,
        "sender_pubkey": "a" * 96,
        "rule_revisions": ["always ( o6[t]:bv[16] = i10[t]:bv[16] )."],
        "activate_at_height": 100,
        "host_contract_patch": patch,
    }
    result = validate_mempool_admission(tx, update_view)
    assert not result.is_valid
    assert "host_contract_patch" in result.error
    # The error also lists the supported keys.
    assert _bounded(result.error, 1000)
    status = precheck_scheduled_update(SimpleNamespace(host_contract_patch=patch), {"a" * 96})
    assert status["status"] == "fail"
    assert _bounded(status["error"], 1000)


@pytest.mark.parametrize("key", ["0" * 4000 + "7", "0" * 4000 + "12"], ids=["abi_stream", "reserved_stream"])
def test_invalid_operation_target_shows_a_short_key(key):
    view = MagicMock(spec=TipAdmissionView)
    view.next_block_height = 5
    view.eligibility_mode = ""
    result = validate_mempool_admission(_envelope(tx_type="user_tx", operations={key: "1"}), view)
    assert not result.is_valid
    assert "Invalid operation target" in result.error
    assert _bounded(result.error, 400)


@pytest.fixture
def network_service():
    import multiaddr
    from network.config import NetworkConfig
    from network.service import NetworkService

    svc = NetworkService(NetworkConfig(
        network_id="test", listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]))
    svc._queue_tx = Mock()
    return svc


@pytest.mark.trio
async def test_gossip_log_of_an_unknown_tx_type_is_bounded(network_service, caplog):
    # The gossip frame holds at most 256 KiB, so the type is smaller than 1 MiB.
    tx_type = ("abcdefg\n" * 25_000) + "\x1b"
    with caplog.at_level(logging.DEBUG, logger="network.service"):
        await network_service._on_transaction_gossip({"payload": {"tx_type": tx_type}})
    network_service._queue_tx.assert_not_called()
    lines = [r.getMessage() for r in caplog.records if "unknown tx_type" in r.getMessage()]
    assert len(lines) == 1
    assert _bounded(lines[0])


# --- block apply: receipts and log lines ---

PROPOSER = pubkey_hex(0x9909)


@pytest.fixture
def engine():
    def _multi(**kw):
        values = kw.get("input_stream_values") or {}
        return {1: str(values.get(1, "0")), 5: "1", 8: "0", 9: "0"}

    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", side_effect=_multi), \
         patch("tau_manager.communicate_with_tau", return_value="ok"):
        ready.is_set.return_value = True
        store = MagicMock()
        store.commit.side_effect = lambda snap: snap
        yield TauConsensusEngine(state_store=store)


def _apply(engine, txs):
    return engine.apply(
        TauStateSnapshot(b"hash", b"rules", {}), txs, 1_700_000_000,
        target_balances={ALICE: 1000},
        target_sequences={},
        target_lifecycle=ConsensusLifecycleManager(active_validators=[PROPOSER]),
        proposer_pubkey=PROPOSER,
        block_height=10,
    )


def _block_tx(**over):
    tx = {
        "tx_id": "t",
        "tx_type": "user_tx",
        "sender_pubkey": ALICE,
        "sequence_number": 0,
        "expire_at_height": 1000,
        "fee_limit": "0",
        "operations": {},
    }
    tx.update(over)
    return tx


def _engine_lines(caplog, needle):
    return [r.getMessage() for r in caplog.records
            if r.name == "consensus.engine" and needle in r.getMessage()]


def test_apply_receipt_and_log_of_a_text_sequence_number_are_bounded(engine, caplog):
    with caplog.at_level(logging.WARNING, logger="consensus.engine"):
        result = _apply(engine, [_block_tx(sequence_number=BIG)])
    logs = result.receipts["t"]["logs"]
    assert len(logs) == 1 and logs[0].startswith("Invalid sequence number: expected 0, got ab\\ncd")
    assert _bounded(logs[0])
    lines = _engine_lines(caplog, "Sequence mismatch")
    assert len(lines) == 1 and _bounded(lines[0])


def test_apply_log_of_a_long_sender_is_bounded(engine, caplog):
    with caplog.at_level(logging.WARNING, logger="consensus.engine"):
        _apply(engine, [_block_tx(sender_pubkey=BIG, sequence_number=1)])
    lines = _engine_lines(caplog, "Sequence mismatch")
    assert len(lines) == 1 and _bounded(lines[0])


def test_apply_log_of_a_sequence_mismatch_holds_the_full_sender(engine, caplog):
    with caplog.at_level(logging.WARNING, logger="consensus.engine"):
        _apply(engine, [_block_tx(sequence_number=1)])
    assert _engine_lines(caplog, "Sequence mismatch") == [
        f"Sequence mismatch for {ALICE}: expected 0, got 1"
    ]


def test_apply_receipt_of_a_bad_value_holds_the_full_stream_index(engine):
    index = "9" * 100
    result = _apply(engine, [sign_tx(_block_tx(operations={index: {"a": 1}}), SK_ALICE)])
    assert result.receipts["t"]["logs"] == [f"Error: Invalid value type for stream {index}."]


def test_apply_receipt_of_a_long_fee_limit_is_bounded(engine):
    result = _apply(engine, [sign_tx(_block_tx(fee_limit=BIG), SK_ALICE)])
    receipt = result.receipts["t"]
    assert receipt["reason"] == "invalid_fee_limit"
    assert receipt["logs"][0].startswith("Invalid fee_limit: 'ab\\ncd")
    assert _bounded(receipt["logs"][0])


def test_apply_log_of_a_long_tx_id_is_bounded_and_the_receipt_key_stays(engine, caplog):
    with caplog.at_level(logging.ERROR, logger="consensus.engine"):
        result = _apply(engine, [_block_tx(tx_id=BIG)])
    assert result.receipts[BIG]["reason"] == "invalid_signature"
    lines = _engine_lines(caplog, "signature rejected at apply")
    assert len(lines) == 1 and _bounded(lines[0])


CALLER_TX_ID = "caller-tx-" + "c" * 90


def test_apply_log_holds_the_full_caller_tx_id(engine, caplog):
    with caplog.at_level(logging.ERROR, logger="consensus.engine"):
        result = _apply(engine, [_block_tx(tx_id=CALLER_TX_ID)])
    assert result.receipts[CALLER_TX_ID]["reason"] == "invalid_signature"
    lines = _engine_lines(caplog, "signature rejected at apply")
    assert len(lines) == 1 and lines[0].startswith(f"Tx {CALLER_TX_ID} signature rejected")


def test_node_local_error_log_holds_the_full_caller_tx_id(caplog):
    with caplog.at_level(logging.ERROR, logger="consensus.engine"):
        assert _stops_apply(TauEngineCrash("gone"), "rule step", CALLER_TX_ID)
    assert _engine_lines(caplog, "Node-local error") == [
        f"Node-local error in the rule step of tx {CALLER_TX_ID}; the apply of the "
        "block stops with no verdict: TauEngineCrash: gone"
    ]


@pytest.mark.parametrize(
    "operations, needle",
    [
        ({"0" * 4000 + "12": "1"}, "matches reserved stream 12"),
        ({"9" * 400: {"a": 1}}, "Invalid value type for stream 9999"),
        ({"9" * 400: [{"a": 1}]}, "Invalid value type for stream 9999"),
    ],
    ids=["reserved_key", "value_type", "list_item_type"],
)
def test_apply_receipt_of_a_bad_operation_shows_a_short_key(engine, caplog, operations, needle):
    with caplog.at_level(logging.ERROR, logger="consensus.engine"):
        result = _apply(engine, [sign_tx(_block_tx(operations=operations), SK_ALICE)])
    logs = result.receipts["t"]["logs"]
    assert any(needle in line for line in logs)
    assert all(_bounded(line, 300) for line in logs)
    lines = _engine_lines(caplog, "Transaction invalid")
    assert len(lines) == 1 and _bounded(lines[0], 300)


# --- error texts of the shared screens ---

DIGITS = "1" * 400


def test_shared_rule_limits_error_shows_a_short_key_list():
    err = validate_shared_rule_limits({"k\n\x1b" * 20000: 1})
    assert "unknown k\\n\\x1bk" in err
    assert _bounded(err, 600)


@pytest.mark.parametrize(
    "screen, body",
    [
        (screen_slot_widths, f"always ( o5[t]:bv[24] = i18[t]:bv[{DIGITS}] )."),
        (screen_policy_widths, f"always ( o5[t]:bv[{DIGITS}] = 1 )."),
        (screen_policy_widths, f"always ( o5[t]:bv[24] = {{ 1 }}:bv[{DIGITS}] )."),
        (screen_stream_widths, f"always ( o5[t]:bv[24] = i{DIGITS} )."),
        (screen_stream_widths, f"always ( i{DIGITS}[t]:bv[8] = i{DIGITS}[t]:bv[16] )."),
        (_screen_guard_domains, f"(i{DIGITS}[t]:bv[8] = {{ 1 }}:bv[8]) -> (o5[t]:bv[24] = {{ 0 }}:bv[24])"),
        (_screen_guard_domains, f"o{DIGITS}[t]:bv[8] = {{ 0 }}:bv[8]"),
    ],
    ids=["slot_width", "policy_width", "policy_literal", "untyped_stream", "two_widths",
         "guard_input", "guard_output"],
)
def test_rule_screen_errors_show_a_short_number(screen, body):
    err = screen(body)
    assert err is not None and "1111" in err
    # The untyped stream message shows the stream name twice.
    assert _bounded(err, 2 * SHOWN_CHARS + 200)


@pytest.mark.parametrize(
    "body, needle",
    [
        (f"always ( o5[t]:bv[24] = i{'1' * 100} ).", f"stream i{'1' * 100} must be written"),
        (f"always ( i{'1' * 100}[t]:bv[8] = i{'1' * 100}[t]:bv[16] ).",
         f"stream i{'1' * 100} is written at several widths"),
    ],
    ids=["untyped_stream", "two_widths"],
)
def test_stream_width_errors_hold_the_full_stream_name(body, needle):
    assert needle in screen_stream_widths(body)


@pytest.mark.parametrize(
    "rule",
    [
        f"always ( o5[t]:bv[8] = i{DIGITS} ).",
        f"always ( o5[t]:bv[8] = i0{'0' * 400}[t]:bv[8] ).",
        f"always ( i{DIGITS}[t]:bv[8] = i{DIGITS}[t]:bv[16] ).",
    ],
    ids=["untyped_stream", "leading_zeros", "two_widths"],
)
def test_rule_fragment_errors_show_a_short_stream_name(rule):
    with pytest.raises(RuleFragmentError) as info:
        parse_rule_unit(rule)
    assert _bounded(str(info.value), 2 * SHOWN_CHARS + 100)


@pytest.mark.parametrize(
    "rule, needle",
    [
        (f"always ( o5[t]:bv[8] = i{'1' * 100} ).", f"stream 'i{'1' * 100}' must be written"),
        (f"always ( i{'1' * 100}[t]:bv[8] = i{'1' * 100}[t]:bv[16] ).",
         f"stream i{'1' * 100} is typed"),
    ],
    ids=["untyped_stream", "two_widths"],
)
def test_rule_fragment_errors_hold_the_full_stream_name(rule, needle):
    with pytest.raises(RuleFragmentError) as info:
        parse_rule_unit(rule)
    assert needle in str(info.value)


def test_index_map_error_shows_a_short_key():
    with pytest.raises(ApprovalShapeError) as info:
        _normalize_index_map({"x\n" * 1000: 1}, "approvers")
    assert str(info.value).startswith("approvers key 'x\\nx")
    assert _bounded(str(info.value), 200)


@pytest.mark.parametrize("encode", [encode_uint64, encode_uint32, encode_bool, encode_string])
def test_serialization_errors_show_a_short_value(encode):
    value = ["a\n" * 1000] if encode is encode_string else "a\n" * 1000
    with pytest.raises(ValueError) as info:
        encode(value)
    assert _bounded(str(info.value), 200)


def test_host_contract_patch_encoding_error_shows_a_short_key():
    with pytest.raises(ValueError) as info:
        encode_host_contract_patch({"k\n" * 1000: 1.5})
    assert str(info.value).startswith("Unsupported property type for key k\\nk")
    assert _bounded(str(info.value), 200)


def test_vote_error_escapes_the_update_id():
    view = MagicMock(spec=TipAdmissionView)
    view.next_block_height = 5
    view.active_validators = {ALICE}
    view.get_update_lifecycle_state.return_value = None
    tx = _envelope(tx_type="consensus_rule_vote", update_id="\x1b[2J\n" + "a" * 100, approve=True)
    result = validate_mempool_admission(tx, view)
    assert "unknown update_id: \\x1b[2J\\naaaa" in result.error
    assert _bounded(result.error)


# --- query commands ---

def test_query_answers_show_a_short_id():
    from commands import getapprovalrequest, getapprovalslots

    long_id = "\x1b" * 3 + "a" * 10_000
    tip = MagicMock()
    tip.approval_slots_active = True
    tip.get_approval_request.return_value = None
    tip.get_rule_change_request.return_value = None
    with patch("consensus.facade.TipAdmissionView", return_value=tip):
        answers = [
            getapprovalrequest.execute(f"getapprovalrequest {long_id}", None),
            getapprovalslots.execute(f"getapprovalslots {ALICE} --request-id {long_id}", None),
        ]
    for answer in answers:
        message = json.loads(answer)["error"]["message"]
        assert message.startswith(("Unknown approval request: \\x1b", "Unknown rule-change request \\x1b"))
        assert _bounded(message)


# --- network log lines ---

# A handshake or gossip request holds at most 64 KiB, also as JSON.
PEER_TEXT = ("abcdefg\n" * 3000) + "\x1b"


@pytest.fixture
def mocked_service():
    from network.config import NetworkConfig
    from network.service import NetworkService

    cfg = MagicMock(spec=NetworkConfig)
    cfg.network_id = "test-net"
    cfg.agent = "test-agent"
    cfg.genesis_hash = "realgenesis"
    cfg.bootstrap_peers = []
    cfg.dht_bootstrap_peers = []
    cfg.peer_advertisement_interval = 0
    cfg.isolated = False
    with patch("network.service.HostManager") as host_manager, \
         patch("network.service.DHTManager"), \
         patch("network.service.DiscoveryManager"), \
         patch("network.service.GossipManager"):
        host = MagicMock()
        host.disconnect = AsyncMock()
        host_manager.return_value.host = host
        svc = NetworkService(cfg)
    svc.get_id = MagicMock(return_value="local_peer_id")
    svc._ensure_peer_route = AsyncMock()
    return svc


def _service_lines(caplog, needle):
    return [r.getMessage() for r in caplog.records
            if r.name == "network.service" and needle in r.getMessage()]


def _stream(data: bytes):
    stream = MagicMock()
    stream.read = AsyncMock(return_value=data)
    stream.write = AsyncMock()
    stream.close = AsyncMock()
    return stream


@pytest.mark.trio
@pytest.mark.parametrize(
    "payload, needle",
    [
        ({"network_id": PEER_TEXT}, "incompatible network_id"),
        ({"network_id": "test-net", "genesis_hash": PEER_TEXT}, "incompatible genesis_hash"),
    ],
    ids=["network_id", "genesis_hash"],
)
async def test_inbound_handshake_log_of_a_peer_value_is_bounded(mocked_service, caplog, payload, needle):
    modules = {"db": MagicMock(), "multiaddr": MagicMock(),
               "libp2p.peer.id": MagicMock(), "libp2p.peer.peerinfo": MagicMock()}
    stream = _stream(json.dumps(payload).encode())
    with caplog.at_level(logging.WARNING, logger="network.service"), patch.dict(sys.modules, modules):
        await mocked_service._handle_handshake(stream)
    stream.write.assert_not_called()
    lines = _service_lines(caplog, needle)
    assert len(lines) == 1 and _bounded(lines[0], 400)


@pytest.mark.trio
@pytest.mark.parametrize(
    "payload, needle",
    [
        ({"network_id": PEER_TEXT}, "incompatible network_id"),
        ({"network_id": "test-net", "genesis_hash": PEER_TEXT}, "incompatible genesis_hash"),
    ],
    ids=["network_id", "genesis_hash"],
)
async def test_outbound_handshake_log_of_a_peer_value_is_bounded(mocked_service, caplog, payload, needle):
    mocked_service.host.new_stream = AsyncMock(return_value=_stream(b""))
    mocked_service._build_handshake_payload = MagicMock(return_value={})
    reply = AsyncMock(return_value=json.dumps(payload).encode())
    with caplog.at_level(logging.WARNING, logger="network.service"), \
         patch("network.libp2p_compat.read_until_eof", reply):
        await mocked_service._handshake_once("peer-1")
    mocked_service.host.disconnect.assert_awaited()
    lines = _service_lines(caplog, needle)
    assert len(lines) == 1 and _bounded(lines[0])


# A network id has no fixed length.
OTHER_NETWORK = "other-network-" + "n" * 150


@pytest.mark.trio
async def test_inbound_handshake_log_holds_a_full_network_id(mocked_service, caplog):
    modules = {"db": MagicMock(), "multiaddr": MagicMock(),
               "libp2p.peer.id": MagicMock(), "libp2p.peer.peerinfo": MagicMock()}
    stream = _stream(json.dumps({"network_id": OTHER_NETWORK}).encode())
    with caplog.at_level(logging.WARNING, logger="network.service"), patch.dict(sys.modules, modules):
        await mocked_service._handle_handshake(stream)
    lines = _service_lines(caplog, "incompatible network_id")
    assert len(lines) == 1 and f"'{OTHER_NETWORK}'" in lines[0]


@pytest.mark.trio
async def test_outbound_handshake_log_holds_a_full_network_id(mocked_service, caplog):
    mocked_service.host.new_stream = AsyncMock(return_value=_stream(b""))
    mocked_service._build_handshake_payload = MagicMock(return_value={})
    reply = AsyncMock(return_value=json.dumps({"network_id": OTHER_NETWORK}).encode())
    with caplog.at_level(logging.WARNING, logger="network.service"), \
         patch("network.libp2p_compat.read_until_eof", reply):
        await mocked_service._handshake_once("peer-1")
    lines = _service_lines(caplog, "incompatible network_id")
    assert len(lines) == 1 and f"'{OTHER_NETWORK}'" in lines[0]


@pytest.mark.trio
async def test_sync_request_log_is_bounded(mocked_service, caplog):
    request = json.dumps({"type": "get_headers", "stop": PEER_TEXT}).encode()
    with caplog.at_level(logging.DEBUG, logger="network.service"), \
         patch("network.libp2p_compat.bounded_stream_read", AsyncMock(return_value=request)), \
         patch.dict(sys.modules, {"db": MagicMock()}):
        await mocked_service._handle_sync(_stream(b""))
    lines = _service_lines(caplog, "SYNC request parsed")
    assert len(lines) == 1 and _bounded(lines[0])


@pytest.mark.trio
async def test_sync_request_log_holds_a_full_locator(mocked_service, caplog):
    # _build_block_locator sends at most 32 hashes and the genesis hash.
    request = {"type": "get_headers", "locator": [f"{i:064x}" for i in range(33)],
               "stop": "e" * 64, "limit": 2000}
    with caplog.at_level(logging.DEBUG, logger="network.service"), \
         patch("network.libp2p_compat.bounded_stream_read",
               AsyncMock(return_value=json.dumps(request).encode())), \
         patch.dict(sys.modules, {"db": MagicMock()}):
        await mocked_service._handle_sync(_stream(b""))
    assert _service_lines(caplog, "SYNC request parsed") == [f"SYNC request parsed: {request}"]


@pytest.mark.trio
async def test_header_sync_logs_of_a_peer_hash_are_bounded(mocked_service, caplog, monkeypatch):
    import db
    from network.service import BlockOverReplyCap

    headers = json.dumps({"headers": [{"block_hash": PEER_TEXT}]}).encode()
    mocked_service.host.new_stream = AsyncMock(return_value=_stream(b""))
    monkeypatch.setattr(db, "get_block_by_hash", lambda h: None)
    mocked_service._fetch_block_chunk = AsyncMock(side_effect=BlockOverReplyCap(PEER_TEXT, []))
    with caplog.at_level(logging.INFO, logger="network.service"), \
         patch("network.libp2p_compat.read_until_eof", AsyncMock(return_value=headers)):
        await mocked_service._sync_header_page("pid", "peer-1", ["h0"], PEER_TEXT, 10)
    for needle in ("Header sync from peer-1", "larger than the reply cap"):
        lines = _service_lines(caplog, needle)
        assert len(lines) == 1 and _bounded(lines[0]), needle


@pytest.mark.trio
async def test_gossip_stream_log_of_peer_id_and_keys_is_bounded(mocked_service, caplog):
    request = json.dumps({"peer_id": PEER_TEXT, "rpc": {PEER_TEXT: 1}}).encode()
    mocked_service._gossip_manager.handle_rpc = AsyncMock()
    mocked_service._opportunistic_seed_peer = AsyncMock()
    with caplog.at_level(logging.DEBUG, logger="network.service"), \
         patch("network.libp2p_compat.read_json_object", AsyncMock(return_value=request)):
        await mocked_service._handle_gossip_stream(_stream(b""))
    mocked_service._gossip_manager.handle_rpc.assert_awaited_once()
    lines = _service_lines(caplog, "Gossip RPC from")
    assert len(lines) == 1 and _bounded(lines[0], 400)


@pytest.mark.trio
async def test_gossip_rpc_logs_of_peer_id_and_topics_are_bounded(caplog):
    from network.gossip import GossipManager

    manager = GossipManager(MagicMock(), MagicMock())
    rpc = {"subscriptions": [{"topic": PEER_TEXT, "subscribe": True},
                             {"topic": PEER_TEXT, "subscribe": False}]}
    with caplog.at_level(logging.DEBUG, logger="network.gossip"):
        await manager.handle_rpc(rpc, PEER_TEXT)
    lines = [r.getMessage() for r in caplog.records if "topic" in r.getMessage()]
    assert len(lines) == 2 and all(_bounded(line, 400) for line in lines)


@pytest.mark.trio
async def test_gossip_rpc_logs_hold_a_full_topic(caplog):
    from network.gossip import GossipManager

    # The node keeps each topic that a peer subscribes to: no fixed length.
    topic = "tau/" + "t" * 150
    manager = GossipManager(MagicMock(), MagicMock())
    rpc = {"subscriptions": [{"topic": topic, "subscribe": True},
                             {"topic": topic, "subscribe": False}]}
    with caplog.at_level(logging.DEBUG, logger="network.gossip"):
        await manager.handle_rpc(rpc, "peer-1")
    assert [r.getMessage() for r in caplog.records if "topic" in r.getMessage()] == [
        f"Peer peer-1 joined topic {topic}",
        f"Peer peer-1 left topic {topic}",
    ]


def test_dht_logs_of_a_peer_key_are_bounded(caplog):
    from network.dht_manager import DHTManager
    from network.libp2p_compat import install_validating_dht

    manager = object.__new__(DHTManager)
    manager._dht_validators = {}
    manager._dht_allowed_namespaces = set()
    long_ns = PEER_TEXT.replace("/", "")
    with caplog.at_level(logging.DEBUG, logger="network.dht_manager"):
        assert manager._validate_dht_record(f"/{long_ns}/x".encode(), b"v")
        manager._dht_allowed_namespaces = {"tx"}
        assert not manager._validate_dht_record(f"/{long_ns}/x".encode(), b"v")
        assert not manager._validate_dht_record(b"\xff" + PEER_TEXT.encode(), b"v")
    lines = [r.getMessage() for r in caplog.records if r.name == "network.dht_manager"]
    assert len(lines) == 3 and all(_bounded(line) for line in lines)

    dht = MagicMock()
    install_validating_dht(dht, {}, lambda key, value: False, lambda key: True)
    with caplog.at_level(logging.DEBUG, logger="network.libp2p_compat"):
        with pytest.raises(ValueError):
            dht.value_store.put(PEER_TEXT.encode(), b"v")
    lines = [r.getMessage() for r in caplog.records
             if r.name == "network.libp2p_compat" and "for key" in r.getMessage()]
    assert len(lines) == 2 and all(_bounded(line) for line in lines)
