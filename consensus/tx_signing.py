"""Canonical transaction signing preimage and signature verification.

WHY THIS EXISTS
---------------
`sender_pubkey` is only a claim until its signature is checked, and every
account-scoped rule (balance, sequence, policy clause, approvals) trusts it.
Signatures are verified at mempool admission (`commands/sendtx.py`) and again for
every transaction at block apply, at one site at the top of the apply loop in
`TauConsensusEngine.apply`. Without the apply check a proposer could include a
transfer from any account, or a rule offer or a vote in anyone's name.

The preimage and the verify live here, once, and both paths call them. Two
implementations of a signing preimage would be a consensus split waiting to
happen.

INJECTION POINT
---------------
Tests that need to control the verdict patch `consensus.bls.verify`, which also
decides block header proofs. The backend's verdicts must equal py_ecc
G2Basic.Verify's on every input, or nodes running different backends split on
which transactions apply.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Optional, Tuple

from consensus import bls
from consensus.approvals import (
    TX_TYPE_APPROVAL_REQUEST,
    TX_TYPE_RULE_CHANGE_CANCEL,
    TX_TYPE_RULE_CHANGE_REQUEST,
    TX_TYPE_TRANSFER_VOTE,
)
from consensus.retractable import (
    TX_TYPE_RETRACT_TRANSFER,
    TX_TYPE_RETRACTABLE_TRANSFER,
)
from consensus.rule_offers import (
    TX_TYPE_RULE_OFFER,
    TX_TYPE_RULE_OFFER_ACCEPT,
    TX_TYPE_RULE_OFFER_REJECT,
)
from consensus.tx_form import tx_field, tx_type_of

TX_SIGNATURE_VERSION = "TAU_TX_V1"
_TX_DOMAIN_TAG = TX_SIGNATURE_VERSION.encode("ascii") + b"\x00"
GENESIS_HASH_LEN = 32

_GENESIS_HASH_HEX = re.compile(r"[0-9a-f]{64}")


def genesis_hash_from_hex(genesis_hash_hex: Any) -> bytes:
    """The 32 raw bytes of a genesis hash in 64 lowercase hex. Raises ValueError on anything else.

    The form is the one that the node writes and that every wallet accepts.
    """
    if not isinstance(genesis_hash_hex, str) or not _GENESIS_HASH_HEX.fullmatch(genesis_hash_hex):
        raise ValueError(f"genesis hash must be 64 lowercase hex characters, got {genesis_hash_hex!r}")
    return bytes.fromhex(genesis_hash_hex)


def genesis_hash_from_network(data: Any) -> bytes:
    """The genesis hash to sign against, from the `data` of a getnetwork answer.

    Raises ValueError when the node signs with another version: a signer of this
    version would make signatures that the node does not verify.
    """
    if not isinstance(data, dict):
        raise ValueError("getnetwork gave no data")
    version = data.get("signature_version")
    if version != TX_SIGNATURE_VERSION:
        raise ValueError(
            f"the node signs with version {version!r}, this signer only with {TX_SIGNATURE_VERSION!r}")
    return genesis_hash_from_hex(data.get("genesis_hash"))


def signing_message_bytes(payload: Dict[str, Any], genesis_hash: bytes) -> bytes:
    """CONSENSUS-FROZEN. The signed preimage of a transaction.

    `TAU_TX_V1` 0x00 | genesis hash (32 raw bytes) | the JSON of the signed fields.
    The genesis hash binds the signature to one network. The verifier takes it
    from its own chain, never from the payload.
    """
    if not isinstance(genesis_hash, (bytes, bytearray)) or len(genesis_hash) != GENESIS_HASH_LEN:
        raise ValueError("genesis_hash must be 32 bytes")
    return _TX_DOMAIN_TAG + bytes(genesis_hash) + signed_fields_json(payload)


def signing_digest(payload: Dict[str, Any], genesis_hash: bytes) -> bytes:
    """The 32-byte message that a signer signs: sha256 of the preimage."""
    return hashlib.sha256(signing_message_bytes(payload, genesis_hash)).digest()


def signed_fields_json(payload: Dict[str, Any]) -> bytes:
    """CONSENSUS-FROZEN. Canonical bytes over the signed fields of a transaction."""
    return json.dumps(signed_fields(payload), sort_keys=True, separators=(",", ":")).encode()


def canonical_tx_form(payload: Dict[str, Any]) -> Dict[str, Any]:
    """CONSENSUS-FROZEN. The form that `block.compute_tx_hash` hashes.

    The signed fields plus the signature. A change of the payload that keeps
    the signature valid keeps this form, so it keeps the tx hash.
    """
    form = signed_fields(payload)
    form["signature"] = payload.get("signature")
    return form


def signed_fields(payload: Dict[str, Any]) -> Dict[str, Any]:
    """CONSENSUS-FROZEN. The signed fields of a transaction, with the defaults filled in.

    Per-type field allowlist: a field absent from this dict is NOT signed and
    therefore NOT authenticated, so adding one to a transaction type without
    adding it here lets a proposer rewrite it freely.
    """
    tx_type = tx_type_of(payload)
    signing_dict = {
        "sender_pubkey": payload["sender_pubkey"],
        "sequence_number": payload["sequence_number"],
        "expiration_time": payload["expiration_time"],
        "fee_limit": payload["fee_limit"],
        "tx_type": tx_type,
    }
    # The height deadline is signed for EVERY type, or a proposer could strip it
    # and revive a transaction its owner had let expire. Included only when
    # present, so the bytes of a transaction written before heights existed are
    # unchanged and its signature still verifies -- admission is what requires
    # the field on anything new. approval_request and rule_offer set it again
    # below with the same value, which is a no-op on a dict.
    if payload.get("expire_at_height") is not None:
        signing_dict["expire_at_height"] = payload["expire_at_height"]
    if tx_type == "user_tx":
        signing_dict["operations"] = tx_field(payload, "operations")
    elif tx_type == "consensus_rule_update":
        signing_dict["rule_revisions"] = tx_field(payload, "rule_revisions")
        signing_dict["activate_at_height"] = payload.get("activate_at_height")
        if "host_contract_patch" in payload:
            signing_dict["host_contract_patch"] = payload["host_contract_patch"]
    elif tx_type == "consensus_rule_vote":
        signing_dict["update_id"] = payload.get("update_id")
        signing_dict["approve"] = tx_field(payload, "approve")
    elif tx_type == TX_TYPE_RULE_OFFER:
        signing_dict["recipient_pubkey"] = payload.get("recipient_pubkey")
        signing_dict["rule_text"] = payload.get("rule_text")
        signing_dict["expire_at_height"] = payload.get("expire_at_height")
    elif tx_type == TX_TYPE_RULE_OFFER_ACCEPT:
        signing_dict["offer_id"] = payload.get("offer_id")
        # The accepted text is signed: it is what actually enters the acceptor's
        # specification, and the apply path re-derives offer_id from it.
        signing_dict["rule_text"] = payload.get("rule_text")
    elif tx_type == TX_TYPE_RULE_OFFER_REJECT:
        signing_dict["offer_id"] = payload.get("offer_id")
    elif tx_type == TX_TYPE_APPROVAL_REQUEST:
        # EVERY field that decides what the parked transfer will do must be in
        # here. Anything omitted is unauthenticated, and this transaction is
        # applied LATER, from hash-bound state, by a different transaction --
        # so a proposer who could rewrite the recipient or the amount would be
        # redirecting funds the sender never agreed to send.
        signing_dict["recipient_pubkey"] = payload.get("recipient_pubkey")
        signing_dict["amount"] = payload.get("amount")
        signing_dict["expire_at_height"] = payload.get("expire_at_height")
        signing_dict["approvers"] = tx_field(payload, "approvers")
        signing_dict["custom_inputs"] = tx_field(payload, "custom_inputs")
    elif tx_type == TX_TYPE_RULE_CHANGE_REQUEST:
        # Everything the request id commits to, so the approvers' votes bind
        # the exact change and a proposer cannot swap the body or the slots.
        signing_dict["kind"] = payload.get("kind")
        signing_dict["rule_text"] = tx_field(payload, "rule_text")
        signing_dict["offer_id"] = tx_field(payload, "offer_id")
        signing_dict["approvers"] = tx_field(payload, "approvers")
        # Signed only when present, so a request naming neither keeps its bytes.
        for name in ("part", "chain", "escape_blocks"):
            if name in payload:
                signing_dict[name] = payload[name]
    elif tx_type == TX_TYPE_RULE_CHANGE_CANCEL:
        signing_dict["request_id"] = payload.get("request_id")
    elif tx_type == TX_TYPE_TRANSFER_VOTE:
        signing_dict["request_id"] = payload.get("request_id")
        signing_dict["approve"] = tx_field(payload, "approve")
        # Signed even though it carries no consensus meaning: unsigned, a
        # proposer could put words in an approver's mouth.
        signing_dict["reason"] = tx_field(payload, "reason")
    elif tx_type == TX_TYPE_RETRACTABLE_TRANSFER:
        # Every field that fixes where the escrowed funds go and when is signed;
        # the release is applied later by a sweep no signature covers.
        signing_dict["recipient_pubkey"] = payload.get("recipient_pubkey")
        signing_dict["amount"] = payload.get("amount")
        signing_dict["release_at_height"] = payload.get("release_at_height")
        signing_dict["release_at_time"] = payload.get("release_at_time")
    elif tx_type == TX_TYPE_RETRACT_TRANSFER:
        signing_dict["retractable_id"] = payload.get("retractable_id")

    return signing_dict


def verify_tx_signature(
    payload: Dict[str, Any], genesis_hash: Optional[bytes]
) -> Tuple[bool, str]:
    """Verify a transaction's BLS signature for the chain of `genesis_hash`. Returns (ok, reason).

    `reason` is non-empty only when ok is False, so a caller can put it straight
    into a receipt log. Never raises: a malformed signature or pubkey is a
    verification failure, not an exception, because this runs inside block apply
    where an exception would take down the whole block.
    """
    sender_pubkey = payload.get("sender_pubkey")
    signature = payload.get("signature")
    if not isinstance(sender_pubkey, str) or not isinstance(signature, str):
        return False, "missing sender_pubkey or signature"

    if not isinstance(genesis_hash, (bytes, bytearray)) or len(genesis_hash) != GENESIS_HASH_LEN:
        return False, "node has no genesis hash to verify against"
    try:
        msg_hash = signing_digest(payload, genesis_hash)
    except (KeyError, TypeError) as exc:
        return False, f"unsignable payload: {exc}"

    try:
        sig_bytes = bytes.fromhex(signature)
        pubkey_bytes = bytes.fromhex(sender_pubkey)
    except ValueError:
        return False, "signature or sender_pubkey is not valid hex"

    try:
        if not bls.verify(pubkey_bytes, msg_hash, sig_bytes):
            return False, "signature does not verify against sender_pubkey"
    except Exception as exc:
        return False, f"cryptographic error during verification: {exc}"

    return True, ""
