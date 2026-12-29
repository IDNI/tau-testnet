"""Real BLS12-381 keys and signatures for tests.

arkworks signatures and public keys are byte-identical to py_ecc's G2Basic and
about 100x faster to produce, so fixtures can sign every transaction for real.
"""
import hashlib
from typing import Any, Dict, Optional, Tuple

from py_arkworks_bls12381 import G1Point, G2Point, Scalar

from consensus.tx_signing import signing_digest, signing_message_bytes, verify_tx_signature

# Spelled out, not imported: a wrong DST in the verifier must not be masked by a matching signer.
DST = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"
CURVE_ORDER = 52435875175126190479447740508185965837690552500527637822603658699938581184513

SK_ALICE = 0xA11CE
SK_BOB = 0xB0B
SK_CAROL = 0xCA401
SK_MALLORY = 0xBAD

FAR_FUTURE = 9999999999


def check_sk(sk: int) -> int:
    # Scalar() silently reduces mod r, which would alias distinct keys.
    if not (isinstance(sk, int) and 0 < sk < CURVE_ORDER):
        raise ValueError("secret key must satisfy 0 < sk < r")
    return sk


def pubkey_hex(sk: int) -> str:
    return (G1Point() * Scalar(check_sk(sk))).to_compressed_bytes().hex()


def sign_message(sk: int, msg: bytes) -> bytes:
    return (G2Point.hash_to_curve(msg, DST) * Scalar(check_sk(sk))).to_compressed_bytes()


def _test_genesis_block():
    from block import Block

    return Block.from_dict({"header": {"block_number": 0}})


# The hash of the fixed empty block 0 that chain_genesis_hash stores.
TEST_GENESIS_HASH = bytes.fromhex(_test_genesis_block().block_hash)


def chain_genesis_hash() -> bytes:
    """The block 0 hash of the test chain, which the node verifies against.

    A test database without a genesis gets the fixed empty block 0 here.
    """
    import chain_state
    import db

    genesis_hash = chain_state.get_genesis_hash_bytes()
    if genesis_hash is None:
        db.add_block(_test_genesis_block())
        genesis_hash = chain_state.get_genesis_hash_bytes()
    return genesis_hash


def chain_preimage(payload: Dict[str, Any], genesis_hash: Optional[bytes] = None) -> bytes:
    return signing_message_bytes(payload, genesis_hash or chain_genesis_hash())


def chain_digest(payload: Dict[str, Any], genesis_hash: Optional[bytes] = None) -> bytes:
    return signing_digest(payload, genesis_hash or chain_genesis_hash())


def chain_verify(payload: Dict[str, Any], genesis_hash: Optional[bytes] = None) -> Tuple[bool, str]:
    return verify_tx_signature(payload, genesis_hash or chain_genesis_hash())


def getnetwork_response() -> str:
    """The getnetwork answer of a node on the test chain, for a stubbed RPC."""
    import json

    return json.dumps({"status": "ok", "command": "getnetwork", "data": {
        "network_id": "tau-local", "genesis_hash": chain_genesis_hash().hex(),
        "signature_version": "TAU_TX_V1"}})


def sign_payload(payload: Dict[str, Any], sk: int,
                 genesis_hash: Optional[bytes] = None) -> Dict[str, Any]:
    """Set payload["signature"] for the test chain, or for `genesis_hash` when given."""
    payload["signature"] = sign_message(sk, chain_digest(payload, genesis_hash)).hex()
    return payload


def sign_header(header, sk: int) -> str:
    """Hex proof over sha256 of the header's canonical bytes, as a proposer signs a block."""
    digest = hashlib.sha256(header.canonical_bytes()).digest()
    return sign_message(sk, digest).hex()


def signed_block(sk: int, **create_kwargs):
    """Block.create with `sk`'s key as proposer and a real proof over the header."""
    from block import Block

    blk = Block.create(proposer_pubkey=pubkey_hex(sk), **create_kwargs)
    blk.consensus_proof = sign_header(blk.header, sk)
    return blk


def sign_tx(tx: Dict[str, Any], sk: int = SK_ALICE,
            genesis_hash: Optional[bytes] = None) -> Dict[str, Any]:
    """sign_payload for a test transaction that leaves out envelope fields the preimage needs."""
    tx.setdefault("sequence_number", 0)
    tx.setdefault("expiration_time", FAR_FUTURE)
    tx.setdefault("fee_limit", "0")
    return sign_payload(tx, sk, genesis_hash)

# Keys that py_ecc G2Basic.KeyValidate refuses.
ZERO_PUBKEY = "00" * 48
NOT_IN_SUBGROUP_PUBKEY = "8" + "0" * 94 + "5"
OFF_CURVE_PUBKEY = "8" + "0" * 94 + "1"
INFINITY_PUBKEY = "c0" + "00" * 47

INVALID_PUBKEYS = (
    ("zero", ZERO_PUBKEY),
    ("not_in_subgroup", NOT_IN_SUBGROUP_PUBKEY),
    ("off_curve", OFF_CURVE_PUBKEY),
    ("infinity", INFINITY_PUBKEY),
)
