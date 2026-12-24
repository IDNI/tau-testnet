"""Transaction checks that mempool admission and block apply share.

A proposer can put any transaction into a block, so a check that runs only at
admission does not bind it. Admission and apply call the same functions here.
"""
from __future__ import annotations

from typing import Any, Optional, Tuple

import tau_defs
from consensus.approvals import TX_TYPE_APPROVAL_REQUEST, TX_TYPE_RULE_CHANGE_REQUEST
from consensus.retractable import TX_TYPE_RETRACTABLE_TRANSFER
from consensus.rule_offers import TX_TYPE_RULE_OFFER
from consensus import bls
from utils import shown_text

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
PUBKEY_HEX_CHARS = 96

APPLY_REASON_TRANSFER = "invalid_transfer"
APPLY_REASON_RECIPIENT_KEY = "invalid_recipient_key"


def validate_bls_pubkey(key_hex: Any, key_name: str) -> Optional[str]:
    """Error text when `key_hex` is not a valid BLS12-381 public key, else None."""
    if not isinstance(key_hex, str) or len(key_hex) != PUBKEY_HEX_CHARS or not set(key_hex) <= _HEX_DIGITS:
        return f"Invalid {key_name}: must be a 96-character hex BLS12-381 public key."
    if not bls.pubkey_valid(bytes.fromhex(key_hex)):
        return f"Invalid {key_name}: not a valid BLS12-381 public key."
    return None


def check_transfer(transfer: Any, sender_pubkey: Any) -> Optional[str]:
    """Error text for one user_tx transfer, or None when it is valid."""
    if not (isinstance(transfer, (list, tuple)) and len(transfer) == 3):
        return f"invalid transfer format: {shown_text(repr(transfer))}"
    from_addr, to_addr, amount = transfer
    if not isinstance(sender_pubkey, str) or from_addr != sender_pubkey:
        return "'from' address does not match sender_pubkey"
    for value, name in ((from_addr, "'from' address"), (to_addr, "'to' address")):
        err = validate_bls_pubkey(value, name)
        if err:
            return err
    if to_addr.lower() == from_addr.lower():
        return "'to' address is the sender"
    if isinstance(amount, bool) or not isinstance(amount, (str, int)):
        return f"invalid amount: {shown_text(repr(amount))}"
    try:
        amount_int = int(amount)
    except ValueError:
        return f"invalid amount: {shown_text(repr(amount))}"
    if not 0 < amount_int <= tau_defs.MAX_TRANSFER_VALUE:
        return (f"amount must be positive and at most {tau_defs.MAX_TRANSFER_VALUE}: "
                f"{shown_text(repr(amount))}")
    return None


def _recipient_keys(tx: dict) -> list:
    tx_type = tx.get("tx_type", "user_tx")
    if tx_type in (TX_TYPE_RULE_OFFER, TX_TYPE_RETRACTABLE_TRANSFER):
        return [("recipient_pubkey", tx.get("recipient_pubkey"))]
    if tx_type in (TX_TYPE_APPROVAL_REQUEST, TX_TYPE_RULE_CHANGE_REQUEST):
        keys = (
            [("recipient_pubkey", tx.get("recipient_pubkey"))]
            if tx_type == TX_TYPE_APPROVAL_REQUEST else []
        )
        approvers = tx.get("approvers")
        if isinstance(approvers, dict):
            keys.extend(("approver", key) for key in approvers.values())
        return keys
    return []


def tx_key_error(tx: Any) -> Optional[str]:
    """Reason why apply cannot use the `tx_type` or `tx_id` of `tx` as a lookup key,
    else None."""
    if not isinstance(tx, dict):
        return None
    for name in ("tx_type", "tx_id"):
        value = tx.get(name)
        # Apply uses the position of the transaction for an empty tx_id.
        if isinstance(value, (list, dict)) and (value or name == "tx_type"):
            return f"{name} is an array or an object"
    return None


def block_key_error(transactions: Any) -> Optional[str]:
    """Reason to refuse a block whose transaction fails `tx_key_error`, else None."""
    for index, tx in enumerate(transactions or []):
        reason = tx_key_error(tx)
        if reason:
            return f"transaction #{index + 1}: {reason}"
    return None


def apply_tx_error(tx: dict) -> Optional[Tuple[str, str]]:
    """(receipt reason, detail) when block apply must refuse `tx`, else None.

    Checks each transfer of a user_tx and the recipient keys of the other types.
    The signature check runs before this one, in the apply loop.
    """
    if tx.get("tx_type", "user_tx") == "user_tx":
        operations = tx.get("operations")
        transfers = operations.get("1") if isinstance(operations, dict) else None
        if transfers is not None:
            if not isinstance(transfers, list):
                return APPLY_REASON_TRANSFER, "transfers (key '1') must be a list"
            sender = tx.get("sender_pubkey")
            for index, transfer in enumerate(transfers):
                error = check_transfer(transfer, sender)
                if error:
                    return APPLY_REASON_TRANSFER, f"transfer #{index + 1}: {error}"
    for name, key in _recipient_keys(tx):
        err = validate_bls_pubkey(key, name)
        if err:
            return APPLY_REASON_RECIPIENT_KEY, err
    return None
