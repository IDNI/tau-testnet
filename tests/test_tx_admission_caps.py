"""Mempool admission refuses a transaction that its peers drop for its size."""
import json
from unittest.mock import MagicMock, patch

import pytest

import block as block_mod
import tau_defs
from bls_keys import FAR_FUTURE, SK_ALICE, SK_BOB, pubkey_hex, sign_tx
from commands import sendtx
from consensus.approvals import MAX_APPROVERS_PER_REQUEST, MAX_RULE_CHANGE_TEXT_BYTES
from network import protocols
from network.config import NetworkConfig
from network.protocols import TAU_GOSSIP_TOPIC_APPROVALS
from network.service import NetworkService

ALICE = pubkey_hex(SK_ALICE)
BOB = pubkey_hex(SK_BOB)
BIG = 2**63 - 1
CLAUSE = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] ).\n#"


@pytest.fixture
def service():
    cfg = MagicMock(spec=NetworkConfig)
    cfg.listen_addrs = []
    with patch("network.service.HostManager"), \
         patch("network.service.DHTManager"), \
         patch("network.service.DiscoveryManager"), \
         patch("network.service.GossipManager"):
        return NetworkService(cfg)


def _request(rule_text=CLAUSE[:-2], **extra):
    tx = {
        "tx_type": "rule_change_request",
        "sender_pubkey": ALICE,
        "sequence_number": BIG,
        "expiration_time": BIG,
        "expire_at_height": BIG,
        "fee_limit": str(BIG),
        "kind": tau_defs.RULE_CHANGE_KIND_SET_POLICY,
        "approvers": {str(18 + i): BOB[:-2] + "%02x" % i for i in range(MAX_APPROVERS_PER_REQUEST)},
        "rule_text": rule_text,
    }
    tx.update(extra)
    return sign_tx(tx)


def _blob_size(tx):
    return len(sendtx._canonicalize_transaction(tx).encode("utf-8"))


def _queued(service):
    seen = []
    service._queue_tx = lambda payload, propagate=True: seen.append(json.loads(payload)["tx_type"])
    return seen


def test_every_known_type_has_a_gossip_cap():
    assert set(protocols.TAU_MAX_TX_BYTES_BY_TYPE) == set(sendtx.KNOWN_TX_TYPES)


# --- snapshot ----------------------------------------------------------------

async def _snapshot_to_receiver(service, txs):
    published = []

    async def publish(topic, payload, **kwargs):
        published.append((topic, payload))

    service.publish_gossip = publish
    blobs = [sendtx._canonicalize_transaction(tx) for tx in txs]
    with patch("db.get_mempool_txs", return_value=blobs):
        await service._send_mempool_snapshot("peer")
    seen = _queued(service)
    for _, payload in published:
        await service._on_approval_gossip({"payload": payload})
    return published, seen


@pytest.mark.trio
async def test_snapshot_sends_the_canonical_blob_so_an_entry_at_its_cap_is_admitted(service):
    tx = _at_cap_request()
    published, seen = await _snapshot_to_receiver(service, [tx])
    assert seen == ["rule_change_request"]
    assert published == [(TAU_GOSSIP_TOPIC_APPROVALS, sendtx._canonicalize_transaction(tx))]


# --- admission ---------------------------------------------------------------

def _control_char_request(n_control: int, n_ascii: int = 0):
    return _request(rule_text=CLAUSE + "\x01" * n_control + "a" * n_ascii)


def test_admission_refuses_a_rule_change_request_over_its_cap():
    room = MAX_RULE_CHANGE_TEXT_BYTES - len(CLAUSE.encode())
    tx = _control_char_request(room)
    assert len(tx["rule_text"].encode()) == MAX_RULE_CHANGE_TEXT_BYTES
    assert _blob_size(tx) == 50287
    verdict = sendtx._check_tx_envelope(tx)
    assert verdict["code"] == "TX_TOO_LARGE"
    assert verdict["details"] == {"size": 50287, "limit": 24576}


def _at_cap_request(extra_bytes: int = 0):
    cap = protocols.TAU_MAX_TX_BYTES_BY_TYPE["rule_change_request"]
    n_control = (cap - _blob_size(_control_char_request(0))) // 6
    n_ascii = cap - _blob_size(_control_char_request(n_control))
    tx = _control_char_request(n_control, n_ascii + extra_bytes)
    assert _blob_size(tx) == cap + extra_bytes
    return tx


def test_admission_accepts_a_rule_change_request_at_its_cap():
    assert sendtx._check_tx_envelope(_at_cap_request()) is None
    assert sendtx._check_tx_envelope(_at_cap_request(1))["code"] == "TX_TOO_LARGE"


def _user_tx(n_transfers):
    return sign_tx({
        "tx_type": "user_tx",
        "sender_pubkey": ALICE,
        "sequence_number": 0,
        "expiration_time": FAR_FUTURE,
        "expire_at_height": 500,
        "fee_limit": "100",
        "operations": {"1": [[ALICE, BOB, 1]] * n_transfers},
    })


def test_admission_does_not_cap_a_user_tx_at_its_gossip_cap():
    tx = _user_tx(120)
    assert _blob_size(tx) > protocols.TAU_MAX_USER_TX_BYTES
    verdict = sendtx._check_tx_envelope(tx)
    assert verdict is None or verdict["code"] != "TX_TOO_LARGE"


def _user_tx_of_block_size(size, unit="x"):
    """A signed user_tx whose JSON in a block is `size` bytes, padded with `unit`."""
    def build(padding):
        return sign_tx(dict(_user_tx(1), padding=padding))

    room = size - len(json.dumps(build("")))
    unit_bytes = len(json.dumps(unit)) - 2
    tx = build(unit * (room // unit_bytes) + "x" * (room % unit_bytes))
    assert len(json.dumps(tx)) == size
    return tx


@pytest.mark.parametrize("unit", ["x", "é", "\U0001f30d"], ids=["ascii", "escape", "surrogate_pair"])
def test_admission_accepts_a_user_tx_that_fills_the_biggest_block(unit):
    tx = _user_tx_of_block_size(block_mod.max_transaction_json_bytes(), unit)
    assert sendtx._check_tx_envelope(tx) is None
    blk = block_mod.Block.create(
        2**64 - 1, "0" * 64, [tx], ALICE, timestamp=2**64 - 1, consensus_proof="c" * 192,
    )
    assert block_mod.block_storage_json_bytes(blk) == block_mod.MAX_BLOCK_BYTES
    assert block_mod.block_validity_reason(blk) is None


@pytest.mark.parametrize("unit", ["x", "é", "\U0001f30d"], ids=["ascii", "escape", "surrogate_pair"])
def test_admission_refuses_a_user_tx_one_byte_over_an_empty_block(unit):
    limit = block_mod.max_transaction_json_bytes()
    verdict = sendtx._check_tx_envelope(_user_tx_of_block_size(limit + 1, unit))
    assert verdict["code"] == "TX_TOO_LARGE"
    assert verdict["details"] == {"size": limit + 1, "limit": limit}


@pytest.mark.parametrize("over", [0, 1], ids=["at_the_room", "one_byte_over"])
def test_the_block_room_of_a_draft_counts_the_signature(over):
    # A draft gets the answer of the same transaction after its sign.
    limit = block_mod.max_transaction_json_bytes()
    signed = _user_tx_of_block_size(limit + over)
    assert len(signed["signature"]) == sendtx._SIGNATURE_HEX_LENGTH
    draft = {k: v for k, v in signed.items() if k != "signature"}
    verdict = sendtx._check_tx_envelope(draft, unsigned=True)
    if over:
        assert verdict["code"] == "TX_TOO_LARGE"
        assert verdict["details"] == {"size": limit + 1, "limit": limit}
    else:
        assert verdict is None


def test_an_admitted_user_tx_at_the_limit_is_kept_by_the_producer():
    from commands.createblock import _fit_transactions_to_byte_cap

    tx = _user_tx_of_block_size(block_mod.max_transaction_json_bytes())
    kept, _, ids, size = _fit_transactions_to_byte_cap(
        [tx], [tx], [1], block_number=2**64 - 1, timestamp=2**64 - 1)
    assert (kept, ids, size) == ([tx], [1], block_mod.MAX_BLOCK_BYTES)


def _cancel_of_size(size):
    def cancel(padding):
        return sign_tx({
            "tx_type": "rule_change_cancel",
            "sender_pubkey": ALICE,
            "sequence_number": 1,
            "expiration_time": FAR_FUTURE,
            "expire_at_height": 5000,
            "fee_limit": "0",
            "request_id": "ab" * 32,
            "padding": padding,
        })

    tx = cancel("x" * (size - _blob_size(cancel(""))))
    assert _blob_size(tx) == size
    return tx


def test_admission_accepts_a_rule_change_cancel_of_5000_bytes():
    assert protocols.TAU_MAX_TX_BYTES_BY_TYPE["rule_change_cancel"] == 8192
    assert sendtx._check_tx_envelope(_cancel_of_size(5000)) is None


def test_admission_refuses_a_rule_offer_over_its_cap():
    tx = sign_tx({
        "tx_type": "rule_offer",
        "sender_pubkey": ALICE,
        "sequence_number": 0,
        "expiration_time": FAR_FUTURE,
        "recipient_pubkey": BOB,
        "rule_text": CLAUSE + "\x01" * 8000,
        "expire_at_height": 500,
        "fee_limit": "100",
    })
    assert _blob_size(tx) > protocols.TAU_MAX_TX_BYTES_BY_TYPE["rule_offer"]
    assert sendtx._check_tx_envelope(tx)["code"] == "TX_TOO_LARGE"
