"""The tx hash covers the canonical form of a transaction, and each reader of a
field with a default gives one answer.

A change of a signed transaction that keeps its signature valid must keep its
tx hash. A transaction whose `tx_type` is null, empty or unknown is refused at
admission and at apply.
"""
from __future__ import annotations

import copy
import hashlib
import json
from unittest.mock import MagicMock, patch

import pytest

import db
from block import compute_tx_hash
from bls_keys import FAR_FUTURE, SK_ALICE, SK_CAROL, pubkey_hex, sign_tx
from consensus.admission import TipAdmissionView, validate_consensus_rule_vote_payload
from consensus.engine import TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager
from consensus.lanes import LANE_FAST, classify_lane
from consensus.state import TauStateSnapshot
from consensus.tx_signing import signing_message_bytes, verify_tx_signature
from tx_labels import by_label

ALICE = pubkey_hex(SK_ALICE)
CAROL = pubkey_hex(SK_CAROL)
H64 = "ab" * 32
BAD_TX_TYPES = [None, "", "foo", []]
BAD_TX_TYPE_IDS = ["null", "empty", "unknown", "list"]


def _signed(**fields):
    return sign_tx({"sender_pubkey": ALICE, "expire_at_height": 500, **fields}, SK_ALICE)


def _set(name, value):
    def change(tx):
        tx[name] = value
    return change


def _drop(name):
    def change(tx):
        tx.pop(name, None)
    return change


# Each change keeps the signature valid. Before the canonical form, each one
# changed the tx hash.
SAME_HASH_CASES = [
    ("user_tx: tx_type added", dict(operations={}), _set("tx_type", "user_tx")),
    ("user_tx: tx_type dropped", dict(tx_type="user_tx", operations={}), _drop("tx_type")),
    ("user_tx: operations added", dict(tx_type="user_tx"), _set("operations", {})),
    ("user_tx: unknown key added", dict(tx_type="user_tx", operations={}), _set("memo", "x")),
    ("expire_at_height: null dropped",
     dict(tx_type="user_tx", operations={}, expire_at_height=None), _drop("expire_at_height")),
    ("consensus_rule_update: rule_revisions added",
     dict(tx_type="consensus_rule_update", activate_at_height=10), _set("rule_revisions", [])),
    ("consensus_rule_update: activate_at_height null added",
     dict(tx_type="consensus_rule_update", rule_revisions=["x"]), _set("activate_at_height", None)),
    ("consensus_rule_vote: approve added",
     dict(tx_type="consensus_rule_vote", update_id=H64), _set("approve", True)),
    ("rule_offer_reject: offer_id null added",
     dict(tx_type="rule_offer_reject"), _set("offer_id", None)),
    ("approval_request: approvers added",
     dict(tx_type="approval_request", recipient_pubkey=CAROL, amount="1"), _set("approvers", {})),
    ("approval_request: custom_inputs added",
     dict(tx_type="approval_request", recipient_pubkey=CAROL, amount="1"), _set("custom_inputs", {})),
    ("rule_change_request: rule_text added",
     dict(tx_type="rule_change_request", kind=1), _set("rule_text", "")),
    ("rule_change_request: offer_id added",
     dict(tx_type="rule_change_request", kind=1), _set("offer_id", "")),
    ("rule_change_request: rule_text added with a part",
     dict(tx_type="rule_change_request", kind=1, part=2), _set("rule_text", "")),
    ("transfer_vote: approve added",
     dict(tx_type="transfer_vote", request_id=H64), _set("approve", True)),
    ("transfer_vote: reason added",
     dict(tx_type="transfer_vote", request_id=H64), _set("reason", "")),
    ("transfer_vote: unsigned operations added",
     dict(tx_type="transfer_vote", request_id=H64), _set("operations", {"1": []})),
    ("retractable_transfer: release_at_height null added",
     dict(tx_type="retractable_transfer", recipient_pubkey=CAROL, amount="1",
          release_at_time=1_900_000_000), _set("release_at_height", None)),
    ("retract_transfer: tx_id added",
     dict(tx_type="retract_transfer", retractable_id=H64), _set("tx_id", "label")),
]


@pytest.mark.parametrize("fields, change", [c[1:] for c in SAME_HASH_CASES],
                         ids=[c[0].replace(": ", "-").replace(" ", "-") for c in SAME_HASH_CASES])
def test_a_change_that_keeps_the_signature_keeps_the_tx_hash(fields, change):
    tx = _signed(**fields)
    changed = copy.deepcopy(tx)
    change(changed)
    assert changed != tx
    assert verify_tx_signature(changed) == (True, "")
    assert compute_tx_hash(changed) == compute_tx_hash(tx)


@pytest.mark.parametrize("change", [
    _set("fee_limit", "1"),
    _set("tx_type", None),
    _set("tx_type", ""),
    _set("operations", {"1": []}),
], ids=["signed-field", "tx_type-null", "tx_type-empty", "operations"])
def test_a_change_of_a_signed_value_changes_the_tx_hash(change):
    tx = _signed(operations={})
    changed = copy.deepcopy(tx)
    change(changed)
    assert compute_tx_hash(changed) != compute_tx_hash(tx)


RULE_CHANGE_REQUEST = dict(tx_type="rule_change_request", kind=1, rule_text="x")


def _rule_change_request_bytes(**extra):
    return json.dumps({
        "approvers": {}, "expiration_time": FAR_FUTURE, "expire_at_height": 500,
        "fee_limit": "0", "kind": 1, "offer_id": "", "rule_text": "x",
        "sender_pubkey": ALICE, "sequence_number": 0, "tx_type": "rule_change_request",
        **extra,
    }, sort_keys=True, separators=(",", ":")).encode()


def test_the_policy_part_is_in_the_tx_hash():
    from consensus.tx_signing import canonical_tx_form

    part_1 = _signed(**RULE_CHANGE_REQUEST, part=1)
    part_2 = _signed(**RULE_CHANGE_REQUEST, part=2)
    assert signing_message_bytes(part_1) == _rule_change_request_bytes(part=1)
    assert signing_message_bytes(part_2) == _rule_change_request_bytes(part=2)
    assert compute_tx_hash(part_2) != compute_tx_hash(part_1)
    form = canonical_tx_form(part_2)
    assert form["part"] == 2
    assert verify_tx_signature(form) == (True, "")
    assert compute_tx_hash(form) == compute_tx_hash(part_2)


def test_a_request_without_a_part_signs_no_part():
    from consensus.tx_signing import canonical_tx_form

    tx = _signed(**RULE_CHANGE_REQUEST)
    assert signing_message_bytes(tx) == _rule_change_request_bytes()
    assert "part" not in canonical_tx_form(tx)


def test_the_chain_and_the_escape_delay_are_signed_only_when_present():
    from consensus.tx_signing import canonical_tx_form

    with_both = _signed(**RULE_CHANGE_REQUEST, chain=3, escape_blocks=10)
    assert signing_message_bytes(with_both) == _rule_change_request_bytes(
        chain=3, escape_blocks=10)
    form = canonical_tx_form(with_both)
    assert (form["chain"], form["escape_blocks"]) == (3, 10)
    assert compute_tx_hash(form) == compute_tx_hash(with_both)

    with_none = _signed(**RULE_CHANGE_REQUEST)
    assert signing_message_bytes(with_none) == _rule_change_request_bytes()
    assert not {"chain", "escape_blocks"} & canonical_tx_form(with_none).keys()


@pytest.mark.parametrize("part, change", [
    (None, _set("part", 1)),
    (1, _drop("part")),
], ids=["part-1-added", "part-1-dropped"])
def test_the_policy_part_cannot_be_added_or_dropped(part, change):
    fields = dict(RULE_CHANGE_REQUEST) if part is None else dict(RULE_CHANGE_REQUEST, part=part)
    tx = _signed(**fields)
    changed = copy.deepcopy(tx)
    change(changed)
    assert verify_tx_signature(changed)[0] is False
    assert compute_tx_hash(changed) != compute_tx_hash(tx)


def test_the_signature_is_in_the_tx_hash():
    tx = _signed(tx_type="user_tx", operations={})
    other = dict(tx, signature="00" + tx["signature"][2:])
    assert compute_tx_hash(other) != compute_tx_hash(tx)


def test_the_tx_hash_is_the_hash_of_the_signed_fields_and_the_signature():
    tx = _signed(tx_type="user_tx", operations={"1": [[ALICE, CAROL, "5"]]}, memo="x")
    form = json.loads(signing_message_bytes(tx))
    form["signature"] = tx["signature"]
    expected = hashlib.sha256(
        json.dumps(form, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert compute_tx_hash(tx) == expected


@pytest.mark.parametrize("tx", [
    {"sequence_number": 0, "signature": "aa"},
    {"sender_pubkey": ALICE},
], ids=["no-sender", "no-sequence"])
def test_a_payload_without_a_signed_form_hashes_as_it_is(tx):
    expected = hashlib.sha256(
        json.dumps(tx, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert compute_tx_hash(tx) == expected


# --- one reading of each field with a default ---------------------------------

@pytest.mark.parametrize("tx_type, name, default", [
    ("user_tx", "operations", {}),
    ("consensus_rule_update", "rule_revisions", []),
    ("consensus_rule_vote", "approve", True),
    ("approval_request", "approvers", {}),
    ("approval_request", "custom_inputs", {}),
    ("rule_change_request", "rule_text", ""),
    ("rule_change_request", "offer_id", ""),
    ("rule_change_request", "approvers", {}),
    ("transfer_vote", "approve", True),
    ("transfer_vote", "reason", ""),
    ("rule_offer", "rule_text", None),
])
def test_a_missing_field_reads_as_its_signed_default(tx_type, name, default):
    from consensus.tx_form import tx_field

    tx = {"tx_type": tx_type}
    assert tx_field(tx, name) == default
    assert json.loads(signing_message_bytes(
        {"sender_pubkey": ALICE, "sequence_number": 0, "expiration_time": 1,
         "fee_limit": "0", **tx}))[name] == default
    assert tx_field({**tx, name: None}, name) is None
    assert tx_field({**tx, name: ""}, name) == ""
    assert tx_field({**tx, name: default}, name) == default


def test_a_default_is_a_fresh_copy():
    from consensus.tx_form import tx_field

    tx = {"tx_type": "user_tx"}
    tx_field(tx, "operations")["1"] = []
    assert tx_field(tx, "operations") == {}


@pytest.mark.parametrize("tx, expected", [
    ({}, "user_tx"),
    ({"tx_type": "user_tx"}, "user_tx"),
    ({"tx_type": "transfer_vote"}, "transfer_vote"),
    ({"tx_type": None}, None),
    ({"tx_type": ""}, None),
    ({"tx_type": "foo"}, None),
    ({"tx_type": []}, None),
    ({"tx_type": {"a": 1}}, None),
])
def test_known_tx_type(tx, expected):
    from consensus.tx_form import known_tx_type

    assert known_tx_type(tx) == expected


def test_the_known_types_are_the_types_of_the_type_modules():
    from consensus.approvals import APPROVAL_TX_TYPES, RULE_CHANGE_TX_TYPES
    from consensus.retractable import RETRACTABLE_TX_TYPES
    from consensus.rule_offers import RULE_OFFER_TX_TYPES
    from consensus.tx_form import KNOWN_TX_TYPES

    assert KNOWN_TX_TYPES == (
        {"user_tx", "consensus_rule_update", "consensus_rule_vote"}
        | RULE_OFFER_TX_TYPES | APPROVAL_TX_TYPES | RULE_CHANGE_TX_TYPES
        | RETRACTABLE_TX_TYPES
    )


@pytest.mark.parametrize("tx_type", BAD_TX_TYPES, ids=BAD_TX_TYPE_IDS)
def test_a_bad_tx_type_takes_the_fast_lane(tx_type):
    tx = {"tx_type": tx_type, "operations": {"0": "always o5[t] = 1."}}
    assert classify_lane(tx) == LANE_FAST


@pytest.mark.parametrize("tx_type", BAD_TX_TYPES, ids=BAD_TX_TYPE_IDS)
def test_a_bad_tx_type_costs_no_rule_budget(tx_type):
    tx = {"tx_type": tx_type, "operations": {"0": "always o5[t] = 1."}}
    assert TauConsensusEngine._counts_against_rule_budget(tx) is False


# --- admission --------------------------------------------------------------

@pytest.mark.parametrize("tx_type", BAD_TX_TYPES, ids=BAD_TX_TYPE_IDS)
def test_admission_refuses_a_bad_tx_type(tx_type):
    from commands import sendtx

    tx = _signed(tx_type=tx_type, operations={})
    verdict = sendtx._check_tx_envelope(tx)
    assert verdict is not None
    assert verdict["code"] == "TX_REJECTED"


@pytest.mark.parametrize("fields", [
    dict(operations={}),
    dict(tx_type="user_tx", operations={}),
], ids=["missing", "user_tx"])
def test_admission_takes_a_missing_tx_type_as_user_tx(fields):
    from commands import sendtx

    assert sendtx._check_tx_envelope(_signed(**fields)) is None


def test_admission_reads_a_missing_vote_approve_as_true():
    view = MagicMock(spec=TipAdmissionView)
    view.active_validators = [ALICE]
    view.get_update_lifecycle_state.return_value = None
    tx = {"tx_type": "consensus_rule_vote", "sender_pubkey": ALICE, "update_id": H64}
    result = validate_consensus_rule_vote_payload(tx, view)
    assert result.is_valid is False
    assert "unknown update_id" in result.error


# --- apply ------------------------------------------------------------------

@pytest.fixture
def engine():
    def _multi(**kw):
        values = kw.get("input_stream_values") or {}
        return {1: str(values.get(1, "0")), 5: "1", 8: "0", 9: "5"}

    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", side_effect=_multi), \
         patch("tau_manager.communicate_with_tau", return_value="ok"):
        ready.is_set.return_value = True
        store = MagicMock()
        store.commit.side_effect = lambda snap: snap
        yield TauConsensusEngine(state_store=store)


def _apply(engine, txs, balances, sequences):
    return by_label(engine.apply(
        TauStateSnapshot(b"hash", b"rules", {}), txs, 1_700_000_000,
        target_balances=balances,
        target_sequences=sequences,
        target_lifecycle=ConsensusLifecycleManager(active_validators=[ALICE]),
        proposer_pubkey=ALICE,
        block_height=10,
    ), txs)


@pytest.mark.parametrize("tx_type", BAD_TX_TYPES, ids=BAD_TX_TYPE_IDS)
def test_apply_refuses_a_bad_tx_type(engine, tx_type):
    tx = _signed(tx_id="bad", tx_type=tx_type, fee_limit="100",
                 operations={"1": [[ALICE, CAROL, "5"]]})
    balances, sequences = {ALICE: 1000}, {}
    result = _apply(engine, [tx], balances, sequences)
    assert result.accepted_transactions == []
    assert result.receipts["bad"]["reason"] == "unknown_tx_type"
    assert balances == {ALICE: 1000}
    assert sequences.get(ALICE, 0) == 0


@pytest.mark.parametrize("fields", [{}, {"tx_type": "user_tx"}], ids=["missing", "user_tx"])
def test_apply_takes_a_missing_tx_type_as_user_tx(engine, fields):
    tx = _signed(tx_id="ok", fee_limit="100", operations={"1": [[ALICE, CAROL, "5"]]}, **fields)
    balances, sequences = {ALICE: 1000}, {}
    result = _apply(engine, [tx], balances, sequences)
    assert [t["tx_id"] for t in result.accepted_transactions] == ["ok"]
    assert balances[CAROL] == 5
    assert sequences[ALICE] == 1


def test_apply_tx_error_refuses_a_bad_tx_type():
    from consensus.tx_checks import APPLY_REASON_TX_TYPE, apply_tx_error

    for tx_type in BAD_TX_TYPES:
        assert apply_tx_error({"tx_type": tx_type})[0] == APPLY_REASON_TX_TYPE
    assert apply_tx_error({"operations": {}}) is None


# --- the pending account view -----------------------------------------------

def test_unsigned_operations_show_no_pending_transfer(temp_database):
    vote = _signed(tx_type="transfer_vote", request_id=H64,
                   operations={"1": [[ALICE, CAROL, "7"]]})
    db.add_mempool_tx(json.dumps(vote), compute_tx_hash(vote), 1)
    assert db.get_mempool_txs_for_address(CAROL) == []
    [entry] = db.get_mempool_txs_for_address(ALICE)
    assert entry["amount_out"] == 0
    assert entry["tx_type"] == "transfer_vote"


def test_a_pending_transfer_without_tx_type_shows_its_amounts(temp_database):
    transfer = _signed(operations={"1": [[ALICE, CAROL, "7"]]})
    db.add_mempool_tx(json.dumps(transfer), compute_tx_hash(transfer), 1)
    [entry] = db.get_mempool_txs_for_address(CAROL)
    assert entry["amount_in"] == 7
    assert entry["tx_type"] == "user_tx"


# --- gossip -----------------------------------------------------------------

@pytest.fixture
def service():
    from network.config import NetworkConfig
    from network.service import NetworkService

    cfg = MagicMock(spec=NetworkConfig)
    cfg.listen_addrs = []
    with patch("network.service.HostManager"), \
         patch("network.service.DHTManager"), \
         patch("network.service.DiscoveryManager"), \
         patch("network.service.GossipManager"):
        return NetworkService(cfg)


def _gossip_text(tx_type_json):
    # The nested key sorts first and once matched the text search of tx_type.
    return ('{"operations": {"0": "", "tx_type": "user_tx"}, "tx_type": %s, '
            '"sender_pubkey": "%s", "sequence_number": 0, "expiration_time": 1, '
            '"fee_limit": "0", "signature": "aa"}' % (tx_type_json, ALICE))


@pytest.mark.trio
@pytest.mark.parametrize("tx_type_json", ["null", '""', '"foo"', "[]", "true", "1", "1.5", "{}"],
                         ids=[*BAD_TX_TYPE_IDS, "true", "integer", "float", "object"])
async def test_gossip_drops_a_bad_tx_type(service, tx_type_json):
    seen = []
    service._queue_tx = lambda payload, propagate=True: seen.append(payload)
    await service._on_transaction_gossip({"payload": _gossip_text(tx_type_json)})
    assert seen == []


@pytest.mark.trio
@pytest.mark.parametrize("payload", ["not json", "[1]"], ids=["not-json", "not-an-object"])
async def test_gossip_drops_a_payload_that_is_no_json_object(service, payload):
    seen = []
    service._queue_tx = lambda payload, propagate=True: seen.append(payload)
    await service._on_transaction_gossip({"payload": payload})
    assert seen == []


@pytest.mark.trio
async def test_gossip_accepts_a_transfer_without_tx_type(service):
    seen = []
    service._queue_tx = lambda payload, propagate=True: seen.append(payload)
    tx = _signed(operations={"1": [[ALICE, CAROL, "5"]]})
    await service._on_transaction_gossip({"payload": json.dumps(tx)})
    assert len(seen) == 1


@pytest.mark.trio
async def test_gossip_takes_a_missing_vote_approve_as_true(service):
    seen = []
    service._queue_tx = lambda payload, propagate=True: seen.append(payload)
    vote = _signed(tx_type="consensus_rule_vote", update_id=H64)
    await service._on_governance_gossip({"payload": json.dumps(vote)})
    assert len(seen) == 1
    vote_no = _signed(tx_type="consensus_rule_vote", update_id=H64, approve=False)
    await service._on_governance_gossip({"payload": json.dumps(vote_no)})
    assert len(seen) == 1


@pytest.mark.trio
async def test_the_snapshot_skips_a_bad_tx_type(service):
    from network.protocols import TAU_GOSSIP_TOPIC_TRANSACTIONS

    published = []

    async def publish(topic, payload, **kwargs):
        published.append((topic, payload))

    service.publish_gossip = publish
    good = _signed(operations={})
    txs = [_gossip_text(t) for t in ("null", '""', '"foo"', "[]")]
    txs += ["not json", "[1]", json.dumps(good)]
    with patch("db.get_mempool_txs", return_value=txs):
        await service._send_mempool_snapshot("peer")
    assert published == [(TAU_GOSSIP_TOPIC_TRANSACTIONS, json.dumps(good))]


# --- a payload tx_id that names another transaction -------------------------

def test_a_borrowed_tx_id_keeps_two_outcomes_on_a_receiving_node():
    import test_apply_block_outcome_key as harness

    def transfer(sender, recipient, sk, **extra):
        return harness._sign({
            "tx_type": "user_tx", "sender_pubkey": sender, "sequence_number": 0,
            "expiration_time": 9_999_999_999, "expire_at_height": 500,
            "fee_limit": "100", "operations": {"1": [[sender, recipient, "5"]]}, **extra,
        }, sk)

    genuine = transfer(harness.ALICE, harness.BOB, harness.SK_ALICE)
    # BOB has no funds, so this one fails at apply.
    borrowed = transfer(harness.BOB, harness.ALICE, harness.SK_BOB,
                        tx_id=compute_tx_hash(genuine))
    result = harness._apply([genuine, borrowed])
    status = {o.tx_id: o.status for o in result.outcomes}
    assert len(status) == 2
    assert status.get(compute_tx_hash(genuine)) == "applied"
    assert status.get(compute_tx_hash(borrowed)) == "invalid"


def test_a_borrowed_tx_id_keeps_two_outcomes_on_the_proposer(node_state):
    import chain_state
    import test_worker_lost as wl
    from test_worker_budgets import _queue_transfer

    sk_a, pk_a = wl._funded_sender("thc_genuine")
    sk_b, pk_b = wl._funded_sender("thc_borrowed")
    genuine = _queue_transfer(sk_a, pk_a, 0)
    borrowed = _queue_transfer(sk_b, pk_b, 0, tx_id=genuine)
    chain_state._balances[pk_b] = 0

    out = wl._mine_with(lambda **kwargs: wl._proposal(wl._LostSession(None)))

    assert "block_hash" in out, out
    assert (db.get_canonical_head_block() or {}).get("tx_ids") == [genuine]
    assert db.get_mempool_entry(genuine) is None
    assert db.get_dropped_tx(genuine) is None
    assert db.get_dropped_tx(borrowed) is not None


# --- the block body holds the canonical form ---------------------------------

UNSIGNED_KEYS = {"tx_id": "label", "memo": "x", "tx_hash": "ff" * 32}


def test_a_mined_block_stores_the_canonical_form(node_state):
    import test_worker_lost as wl
    from block import compute_merkle_root
    from test_worker_budgets import _queue_transfer

    sk, pk = wl._funded_sender("thc_body")
    row_hash = _queue_transfer(sk, pk, 0, **UNSIGNED_KEYS)

    out = wl._mine_with(lambda **kwargs: wl._proposal(wl._LostSession(None)))

    assert "block_hash" in out, out
    head = db.get_canonical_head_block()
    (stored,) = head["transactions"]
    assert not set(UNSIGNED_KEYS) & set(stored)
    assert head["tx_ids"] == [row_hash] == [compute_tx_hash(stored)]
    assert head["header"]["merkle_root"] == compute_merkle_root([row_hash])
    assert verify_tx_signature(stored) == (True, "")


def test_a_received_block_with_unsigned_keys_is_applied():
    import test_apply_block_outcome_key as harness

    tx = harness._sign({
        "tx_type": "user_tx", "sender_pubkey": harness.ALICE, "sequence_number": 0,
        "expiration_time": 9_999_999_999, "expire_at_height": 500, "fee_limit": "100",
        "operations": {"1": [[harness.ALICE, harness.BOB, "5"]]},
    }, harness.SK_ALICE)
    tx.update(UNSIGNED_KEYS)
    result = harness._apply([tx])
    assert [(o.tx_id, o.status) for o in result.outcomes] == [(compute_tx_hash(tx), "applied")]


@pytest.mark.parametrize("fields, change", [c[1:] for c in SAME_HASH_CASES],
                         ids=[c[0].replace(": ", "-").replace(" ", "-") for c in SAME_HASH_CASES])
def test_the_canonical_form_is_stable(fields, change):
    from consensus.tx_signing import canonical_tx_form

    tx = _signed(**fields)
    change(tx)
    form = canonical_tx_form(tx)
    assert canonical_tx_form(form) == form
    assert verify_tx_signature(form) == (True, "")
    assert compute_tx_hash(form) == compute_tx_hash(tx)


def test_the_canonical_form_fills_in_a_missing_default():
    from consensus.tx_signing import canonical_tx_form

    tx = _signed(sequence_number=0)
    assert "tx_type" not in tx and "operations" not in tx
    form = canonical_tx_form(tx)
    assert form["tx_type"] == "user_tx" and form["operations"] == {}
    assert verify_tx_signature(form) == (True, "")
