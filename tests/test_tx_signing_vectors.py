"""The transaction signing vectors that other implementations check their signer against.

Each vector must hold for the node: the preimage, the digest, a real BLS signature
and its verification. The file must be what the generator writes.
"""
import json
from pathlib import Path

import pytest
from py_ecc.bls import G2Basic

from consensus.approvals import APPROVAL_TX_TYPES, RULE_CHANGE_TX_TYPES
from consensus.bls import DST
from consensus.retractable import RETRACTABLE_TX_TYPES
from consensus.rule_offers import RULE_OFFER_TX_TYPES
from consensus.tx_signing import (
    TX_SIGNATURE_VERSION,
    signing_digest,
    signing_message_bytes,
    verify_tx_signature,
)
from scripts import gen_tx_signing_vectors

VECTORS_PATH = Path(__file__).parent / "fixtures" / "tx_signing_vectors.json"
FILE = json.loads(VECTORS_PATH.read_text())
VECTORS = FILE["vectors"]
ALL_TX_TYPES = ({"user_tx", "consensus_rule_update", "consensus_rule_vote"}
                | APPROVAL_TX_TYPES | RULE_CHANGE_TX_TYPES | RETRACTABLE_TX_TYPES
                | RULE_OFFER_TX_TYPES)


def test_the_file_names_the_version_and_the_dst():
    assert FILE["version"] == TX_SIGNATURE_VERSION
    assert FILE["dst"] == DST.decode("ascii")


def test_every_transaction_type_has_a_vector():
    assert {v["payload"]["tx_type"] for v in VECTORS} == ALL_TX_TYPES


def test_the_file_is_the_generator_output():
    assert VECTORS_PATH.read_text() == gen_tx_signing_vectors.render(gen_tx_signing_vectors.build())


@pytest.mark.parametrize("v", VECTORS, ids=[v["label"] for v in VECTORS])
def test_a_vector_holds_for_the_node(v):
    genesis_hash = bytes.fromhex(v["genesis_hash"])
    payload = v["payload"]
    sk = int(v["sk"], 16)

    preimage = signing_message_bytes(payload, genesis_hash)
    assert preimage.hex() == v["preimage"]
    assert preimage.startswith(b"TAU_TX_V1\x00" + genesis_hash)
    assert signing_digest(payload, genesis_hash).hex() == v["digest"]
    assert G2Basic.SkToPk(sk).hex() == v["pk"] == payload["sender_pubkey"]
    assert G2Basic.Sign(sk, bytes.fromhex(v["digest"])).hex() == v["sig"]
    assert verify_tx_signature({**payload, "signature": v["sig"]}, genesis_hash) == (True, "")


@pytest.mark.parametrize("v", VECTORS, ids=[v["label"] for v in VECTORS])
def test_a_vector_signature_fails_on_another_network(v):
    other = bytes(32)
    assert other != bytes.fromhex(v["genesis_hash"])
    ok, _ = verify_tx_signature({**v["payload"], "signature": v["sig"]}, other)
    assert ok is False
