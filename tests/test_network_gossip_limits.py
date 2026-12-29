import pytest
import trio
import json
from unittest.mock import Mock

import tau_defs
from bls_keys import SK_ALICE, SK_BOB, pubkey_hex, sign_payload
from commands import sendtx
from consensus.admission import MAX_RULE_REVISIONS, MAX_RULE_REVISIONS_BYTES, MAX_TRANSFERS_PER_TX
from consensus.approvals import (
    MAX_APPROVAL_WINDOW_BLOCKS,
    MAX_APPROVERS_PER_REQUEST,
    MAX_CUSTOM_INPUT_BYTES,
    MAX_CUSTOM_INPUTS_PER_REQUEST,
    MAX_RULE_CHANGE_TEXT_BYTES,
    MAX_VOTE_REASON_BYTES,
)
from consensus.retractable import MAX_RELEASE_WINDOW_BLOCKS
from consensus.rule_offers import MAX_OFFER_RULE_BYTES, MAX_OFFER_WINDOW_BLOCKS
from consensus.serialization import compute_offer_id
from network.service import NetworkService
from network.config import NetworkConfig
from network.protocols import (
    TAU_GOSSIP_MAX_RAW_TX_BYTES,
    TAU_MAX_TX_BYTES_BY_TYPE,
    TAU_MAX_USER_TX_BYTES,
    TAU_MAX_GOVERNANCE_VOTE_BYTES,
    TAU_MAX_GOVERNANCE_UPDATE_BYTES,
    TAU_GOSSIP_TOPIC_APPROVALS,
    TAU_GOSSIP_TOPIC_RETRACTABLE,
    TAU_GOSSIP_TOPIC_RULES,
    TAU_GOSSIP_TOPIC_TRANSACTIONS,
    TAU_GOSSIP_TOPIC_GOVERNANCE
)

@pytest.fixture
def network_service():
    import multiaddr
    config = NetworkConfig(
        network_id="test", 
        
        listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]
    )
    svc = NetworkService(config)
    svc._queue_tx = Mock()
    return svc

@pytest.mark.trio
async def test_raw_payload_size_limit(network_service):
    # Oversized raw payload is dropped before JSON decode
    oversized_payload = "x" * (TAU_GOSSIP_MAX_RAW_TX_BYTES + 1)
    await network_service._process_gossip_payload(
        {"payload": oversized_payload}, 
        {"user_tx"},
        {"user_tx": TAU_MAX_USER_TX_BYTES}
    )
    network_service._queue_tx.assert_not_called()

@pytest.mark.trio
async def test_governance_update_size_limit(network_service):
    # Oversized consensus_rule_update dropped after extraction
    payload_dict = {
        "tx_type": "consensus_rule_update",
        "some_data": "x" * (TAU_MAX_GOVERNANCE_UPDATE_BYTES + 1)
    }
    await network_service._on_governance_gossip({"payload": payload_dict})
    network_service._queue_tx.assert_not_called()

@pytest.mark.trio
async def test_governance_update_within_limits(network_service):
    payload_dict = {
        "tx_type": "consensus_rule_update",
        "rule_revisions": ["123"],
        "activate_at_height": 100,
        "some_data": "x" * 100
    }
    await network_service._on_governance_gossip({"payload": payload_dict})
    network_service._queue_tx.assert_called_once()
    
@pytest.mark.trio
async def test_unknown_tx_type_dropped(network_service):
    payload_dict = {
        "tx_type": "unknown_type",
        "data": "123"
    }
    await network_service._on_transaction_gossip({"payload": payload_dict})
    network_service._queue_tx.assert_not_called()

@pytest.mark.trio
async def test_legacy_consensus_proposal_dropped(network_service):
    payload_dict = {
        "tx_type": "consensus_proposal",
        "bundle": {}
    }
    await network_service._on_transaction_gossip({"payload": payload_dict})
    network_service._queue_tx.assert_not_called()

@pytest.mark.trio
async def test_topic_mismatch_dropped(network_service):
    # user_tx inside tau/governance/2.0.0 is dropped
    payload_dict = {
        "tx_type": "user_tx",
        "data": "123"
    }
    await network_service._on_governance_gossip({"payload": payload_dict})
    network_service._queue_tx.assert_not_called()

@pytest.mark.trio
async def test_mempool_snapshot_bounds(network_service, monkeypatch):
    import db
    
    txs = []
    # Mix payloads
    for i in range(100):
        txs.append(json.dumps({"tx_type": "consensus_rule_update", "id": i}))
    for i in range(100):
        txs.append(json.dumps({"tx_type": "consensus_rule_vote", "id": i}))
    for i in range(300):
        txs.append(json.dumps({"tx_type": "user_tx", "id": i}))
        
    def mock_get_mempool_txs():
        return txs
        
    monkeypatch.setattr(db, "get_mempool_txs", mock_get_mempool_txs)
    
    class AsyncMock:
        def __init__(self):
             self.calls = []
        async def __call__(self, topic, payload, target_peers=None):
             self.calls.append((topic, json.loads(payload)))
             
    amock = AsyncMock()
    network_service.publish_gossip = amock
    
    await network_service._send_mempool_snapshot("peer_1")
    
    # Analyze calls
    calls = amock.calls
    assert len(calls) == 200 # TAU_MEMPOOL_SNAPSHOT_MAX_TOTAL
    
    updates = [c for c in calls if c[0] == TAU_GOSSIP_TOPIC_GOVERNANCE and c[1].get("tx_type") == "consensus_rule_update"]
    assert len(updates) == 32 # TAU_MEMPOOL_SNAPSHOT_MAX_UPDATES
    
    votes = [c for c in calls if c[0] == TAU_GOSSIP_TOPIC_GOVERNANCE and c[1].get("tx_type") == "consensus_rule_vote"]
    assert len(votes) == 64 # TAU_MEMPOOL_SNAPSHOT_MAX_VOTES
    
    user_txs = [c for c in calls if c[0] == TAU_GOSSIP_TOPIC_TRANSACTIONS and c[1].get("tx_type") == "user_tx"]
    assert len(user_txs) == 104 # 200 - 32 - 64

@pytest.mark.trio
async def test_lightweight_structural_rejection(network_service):
    # consensus_rule_update missing rule_revisions
    payload1 = {"tx_type": "consensus_rule_update", "activate_at_height": 100}
    await network_service._on_governance_gossip({"payload": payload1})
    network_service._queue_tx.assert_not_called()

    # consensus_rule_vote missing update_id
    payload2 = {"tx_type": "consensus_rule_vote", "approve": True}
    await network_service._on_governance_gossip({"payload": payload2})
    network_service._queue_tx.assert_not_called()
    
    # consensus_rule_vote approve=false
    payload3 = {"tx_type": "consensus_rule_vote", "update_id": "123", "approve": False}
    await network_service._on_governance_gossip({"payload": payload3})
    network_service._queue_tx.assert_not_called()
    
    # Valid
    payload4 = {"tx_type": "consensus_rule_vote", "update_id": "123", "approve": True}
    await network_service._on_governance_gossip({"payload": payload4})
    assert network_service._queue_tx.call_count == 1

@pytest.mark.trio
async def test_protocol_version_gate(network_service):
    class MockStream:
        def __init__(self):
            self.closed = False
            self.muxed_conn = Mock(peer_id="peer2")
        async def close(self):
            self.closed = True
            
        async def read(self, *args):
            return json.dumps({"network_id": "tau-legacy-1"}).encode()
            
        async def write(self, *args):
            pass
            
    stream = MockStream()
    await network_service._handle_handshake(stream)
    assert stream.closed is True


@pytest.mark.trio
async def test_governance_vote_sent_as_json_array_is_not_queued(network_service):
    payload = json.dumps(["update_id", "approve", {"tx_type": "consensus_rule_vote"}])
    await network_service._on_governance_gossip({"payload": payload})
    network_service._queue_tx.assert_not_called()


@pytest.mark.trio
async def test_retractable_transfer_sent_as_json_array_is_not_queued(network_service):
    payload = json.dumps(["recipient_pubkey", "amount", {"tx_type": "retractable_transfer"}])
    await network_service._on_retractable_gossip({"payload": payload})
    network_service._queue_tx.assert_not_called()


@pytest.mark.trio
@pytest.mark.parametrize("payload", [5, [1]], ids=["int", "list"])
async def test_non_object_transaction_payload_is_not_queued(network_service, payload):
    await network_service._on_transaction_gossip({"payload": payload})
    network_service._queue_tx.assert_not_called()


@pytest.mark.trio
async def test_transaction_payload_with_lone_surrogate_is_not_queued(network_service):
    tx = {"tx_type": "user_tx", "sender_pubkey": "ab" * 48, "memo": "\ud800"}
    await network_service._on_transaction_gossip({"payload": json.dumps(tx, ensure_ascii=False)})
    network_service._queue_tx.assert_not_called()


@pytest.mark.trio
@pytest.mark.parametrize("form", ["dict", "json-string", "prefixed-json-string"])
@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
async def test_transaction_payload_with_non_finite_number_is_not_queued(
    network_service, literal, form
):
    def payload(number):
        text = '{"memo":%s,"sender_pubkey":"%s","tx_type":"user_tx"}' % (number, "ab" * 48)
        return {
            "dict": json.loads(text),
            "json-string": text,
            "prefixed-json-string": "json:" + text,
        }[form]

    await network_service._on_transaction_gossip({"payload": payload(literal)})
    network_service._queue_tx.assert_not_called()
    await network_service._on_transaction_gossip({"payload": payload("1")})
    network_service._queue_tx.assert_called_once()


@pytest.mark.trio
@pytest.mark.parametrize("form", ["dict", "json-string", "prefixed-json-string"])
async def test_user_tx_payload_forms_are_queued_once(network_service, form):
    tx = {"tx_type": "user_tx", "sender_pubkey": "ab" * 48}
    payload = {
        "dict": tx,
        "json-string": json.dumps(tx),
        "prefixed-json-string": "json:" + json.dumps(tx),
    }[form]
    await network_service._on_transaction_gossip({"payload": payload})
    network_service._queue_tx.assert_called_once()
    assert not network_service._queue_tx.call_args.args[0].startswith("json:")


# --- the largest valid transaction of each type against its cap ---------------

U64 = 2**64 - 1
NEXT_H = 10**18
ALICE = pubkey_hex(SK_ALICE)
BOB = pubkey_hex(SK_BOB)
OTHERS = [pubkey_hex(0x1000 + i) for i in range(MAX_TRANSFERS_PER_TX)]
CLAUSE = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] ).\n#"
GUARD = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."
APPROVERS = {str(18 + i): OTHERS[i] for i in range(MAX_APPROVERS_PER_REQUEST)}


def _signed(tx_type, **fields):
    tx = {
        "tx_type": tx_type,
        "sender_pubkey": ALICE,
        "sequence_number": U64,
        "expiration_time": U64,
        "expire_at_height": NEXT_H + tau_defs.TX_EXPIRY_MAX_WINDOW_BLOCKS,
        "fee_limit": str(2**63 - 1),
    }
    tx.update(fields)
    return sign_payload(tx, SK_ALICE)


def _filled(prefix, limit_bytes, fill="a"):
    return prefix + fill * ((limit_bytes - len(prefix.encode())) // len(fill.encode()))


def _size(tx):
    return len(sendtx._canonicalize_transaction(tx).encode("utf-8"))


def _most_digit_amounts():
    # The amounts share one bv[24] balance, so only some can have 7 digits.
    amounts = [10**5] * MAX_TRANSFERS_PER_TX
    spent = sum(amounts)
    for i in range(MAX_TRANSFERS_PER_TX):
        if spent + 9 * 10**5 > tau_defs.MAX_TRANSFER_VALUE:
            break
        amounts[i] = 10**6
        spent += 9 * 10**5
    return amounts


def _user_tx(**extra_operations):
    transfers = [[ALICE, OTHERS[i], str(a)] for i, a in enumerate(_most_digit_amounts())]
    return _signed("user_tx", operations={"1": transfers, **extra_operations})


def _offer_text(fill="a"):
    return _filled(CLAUSE, MAX_OFFER_RULE_BYTES, fill)


def _largest():
    offer_exp = NEXT_H + MAX_OFFER_WINDOW_BLOCKS
    request_exp = NEXT_H + MAX_APPROVAL_WINDOW_BLOCKS
    offer_id = compute_offer_id(offerer_pubkey=BOB, recipient_pubkey=ALICE,
                                rule_text=_offer_text(), expire_at_height=offer_exp)
    return {
        "consensus_rule_update": (197304, lambda: _signed(
            "consensus_rule_update", activate_at_height=NEXT_H + 10,
            rule_revisions=[_filled(GUARD + "\n#", MAX_RULE_REVISIONS_BYTES // MAX_RULE_REVISIONS)]
            * MAX_RULE_REVISIONS)),
        "consensus_rule_vote": (600, lambda: _signed(
            "consensus_rule_vote", update_id="ab" * 32, approve=True)),
        "rule_offer": (8823, lambda: _signed(
            "rule_offer", recipient_pubkey=BOB, rule_text=_offer_text(),
            expire_at_height=offer_exp)),
        "rule_offer_accept": (8790, lambda: _signed(
            "rule_offer_accept", offer_id=offer_id.hex(), rule_text=_offer_text())),
        "rule_offer_reject": (582, lambda: _signed("rule_offer_reject", offer_id=offer_id.hex())),
        "approval_request": (3617, lambda: _signed(
            "approval_request", recipient_pubkey=BOB, amount=str(tau_defs.MAX_TRANSFER_VALUE),
            expire_at_height=request_exp, approvers=APPROVERS,
            custom_inputs={str(tau_defs.REQUEST_CUSTOM_INPUT_MIN + i): "9" * MAX_CUSTOM_INPUT_BYTES
                           for i in range(MAX_CUSTOM_INPUTS_PER_REQUEST)})),
        "transfer_vote": (863, lambda: _signed(
            "transfer_vote", request_id="ab" * 32, approve=True,
            reason="a" * MAX_VOTE_REASON_BYTES)),
        "rule_change_request": (9569, lambda: _signed(
            "rule_change_request", kind=tau_defs.RULE_CHANGE_KIND_SET_POLICY,
            rule_text=_filled(CLAUSE, MAX_RULE_CHANGE_TEXT_BYTES), approvers=APPROVERS,
            expire_at_height=request_exp)),
        "rule_change_cancel": (585, lambda: _signed("rule_change_cancel", request_id="ab" * 32)),
        "retractable_transfer": (683, lambda: _signed(
            "retractable_transfer", recipient_pubkey=BOB, amount=tau_defs.MAX_TRANSFER_VALUE,
            release_at_height=NEXT_H + MAX_RELEASE_WINDOW_BLOCKS)),
        "retract_transfer": (587, lambda: _signed("retract_transfer", retractable_id="ab" * 32)),
    }


async def _gossiped(service, tx):
    handlers = {
        TAU_GOSSIP_TOPIC_TRANSACTIONS: service._on_transaction_gossip,
        TAU_GOSSIP_TOPIC_GOVERNANCE: service._on_governance_gossip,
        TAU_GOSSIP_TOPIC_RULES: service._on_rule_gossip,
        TAU_GOSSIP_TOPIC_APPROVALS: service._on_approval_gossip,
        TAU_GOSSIP_TOPIC_RETRACTABLE: service._on_retractable_gossip,
    }
    service._queue_tx.reset_mock()
    handler = handlers[NetworkService.topic_for_tx_type(tx["tx_type"])]
    await handler({"payload": sendtx._canonicalize_transaction(tx)})
    return service._queue_tx.called


@pytest.mark.trio
async def test_user_tx_with_64_transfers_and_the_largest_envelope_passes(network_service):
    tx = _user_tx()
    assert _size(tx) == 13902
    assert sendtx._check_tx_envelope(tx) is None
    assert await _gossiped(network_service, tx)


def _user_tx_of_size(target):
    probe = _user_tx(**{"26": ""})
    tx = _user_tx(**{"26": "9" * (target - _size(probe))})
    assert _size(tx) == target
    return tx


@pytest.mark.trio
async def test_user_tx_at_its_cap_passes_and_one_byte_over_is_dropped(network_service):
    at_cap = _user_tx_of_size(TAU_MAX_USER_TX_BYTES)
    assert sendtx._check_tx_envelope(at_cap) is None
    assert await _gossiped(network_service, at_cap)
    over = _user_tx_of_size(TAU_MAX_USER_TX_BYTES + 1)
    assert sendtx._check_tx_envelope(over) is None
    assert not await _gossiped(network_service, over)


@pytest.mark.trio
async def test_user_tx_dict_payload_is_measured_in_canonical_form(network_service):
    for size, queued in ((TAU_MAX_USER_TX_BYTES, True), (TAU_MAX_USER_TX_BYTES + 1, False)):
        network_service._queue_tx.reset_mock()
        await network_service._on_transaction_gossip({"payload": _user_tx_of_size(size)})
        assert network_service._queue_tx.called is queued


@pytest.mark.trio
async def test_operation_key_tx_type_does_not_change_the_user_tx_type(network_service):
    tx = _user_tx(tx_type="rule_offer")
    assert sendtx._check_tx_envelope(tx) is None
    blob = sendtx._canonicalize_transaction(tx)
    assert blob.index('"tx_type":"rule_offer"') < blob.index('"tx_type":"user_tx"')

    assert await _gossiped(network_service, tx)
    network_service._queue_tx.reset_mock()
    await network_service._on_rule_gossip({"payload": blob})
    network_service._queue_tx.assert_not_called()

    oversized = _user_tx_of_size(TAU_MAX_USER_TX_BYTES + 1)
    oversized["operations"]["tx_type"] = "consensus_rule_update"
    assert not await _gossiped(network_service, oversized)


@pytest.mark.trio
async def test_nested_tx_type_alone_means_user_tx(network_service):
    payload = {"operations": {"1": [], "26": {"tx_type": "rule_offer"}}}
    await network_service._on_transaction_gossip({"payload": json.dumps(payload)})
    network_service._queue_tx.assert_called_once()


@pytest.mark.trio
async def test_mempool_snapshot_reads_the_top_level_tx_type(network_service, monkeypatch):
    import db

    blob = sendtx._canonicalize_transaction(_user_tx(tx_type="rule_offer"))
    monkeypatch.setattr(db, "get_mempool_txs", lambda: ["json:" + blob])
    published = []

    async def publish(topic, payload, **kwargs):
        published.append((topic, payload))

    network_service.publish_gossip = publish
    await network_service._send_mempool_snapshot("peer")
    assert published == [(TAU_GOSSIP_TOPIC_TRANSACTIONS, blob)]


@pytest.mark.trio
@pytest.mark.parametrize("tx_type", sorted(set(TAU_MAX_TX_BYTES_BY_TYPE) - {"user_tx"}))
async def test_largest_valid_ascii_transaction_of_each_type_fits_its_cap(network_service, tx_type):
    size, build = _largest()[tx_type]
    tx = build()
    assert _size(tx) == size <= TAU_MAX_TX_BYTES_BY_TYPE[tx_type]
    assert sendtx._check_tx_envelope(tx) is None
    assert await _gossiped(network_service, tx)


def test_rule_offer_with_control_characters_in_its_text_is_refused():
    tx = _signed("rule_offer", recipient_pubkey=BOB, rule_text=_offer_text("\x01"),
                 expire_at_height=NEXT_H + MAX_OFFER_WINDOW_BLOCKS)
    assert len(tx["rule_text"].encode()) == MAX_OFFER_RULE_BYTES
    assert sendtx._check_tx_envelope(tx)["code"] == "TX_TOO_LARGE"
