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
from consensus.tx_form import known_tx_type, tx_field, tx_type_of

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

APPLY_REASON_TRANSFER = "invalid_transfer"
APPLY_REASON_RECIPIENT_KEY = "invalid_recipient_key"
APPLY_REASON_TX_TYPE = "unknown_tx_type"

MAX_TRANSFERS_PER_TX = 64


def transfer_count_error(transfers: list) -> Optional[str]:
    """Error text when a user_tx holds too many transfers, else None."""
    if len(transfers) > MAX_TRANSFERS_PER_TX:
        return (f"user_tx exceeds MAX_TRANSFERS_PER_TX "
                f"({len(transfers)} > {MAX_TRANSFERS_PER_TX}).")
    return None


def transfer_item_error(index: int, error: str) -> str:
    """Error text for the bad transfer at position `index` (0-based)."""
    return f"Transfer #{index + 1}: {error}"


def validate_bls_pubkey(key_hex: Any, key_name: str) -> Optional[str]:
    """Error text when `key_hex` is not a valid BLS12-381 public key, else None."""
    if not isinstance(key_hex, str) or len(key_hex) != 96 or not set(key_hex) <= _HEX_DIGITS:
        return f"Invalid {key_name}: must be a 96-character hex BLS12-381 public key."
    if not bls.pubkey_valid(bytes.fromhex(key_hex)):
        return f"Invalid {key_name}: not a valid BLS12-381 public key."
    return None


def check_transfer(transfer: Any, sender_pubkey: Any) -> Optional[str]:
    """Error text for one user_tx transfer, or None when it is valid."""
    if not (isinstance(transfer, (list, tuple)) and len(transfer) == 3):
        return f"invalid transfer format: {transfer!r}"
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
        return f"invalid amount: {amount!r}"
    try:
        amount_int = int(amount)
    except ValueError:
        return f"invalid amount: {amount!r}"
    if not 0 < amount_int <= tau_defs.MAX_TRANSFER_VALUE:
        return f"amount must be positive and at most {tau_defs.MAX_TRANSFER_VALUE}: {amount!r}"
    return None


def lone_surrogate_error(tx: Any) -> Optional[str]:
    """Error text when a string of `tx`, a key or a value at any depth, is not
    valid UTF-8, else None. JSON decoding gives a lone surrogate for "\\ud800"."""
    stack = [tx]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError as exc:
                return f"a string holds the lone surrogate {item[exc.start]!r}"
    return None


def _recipient_keys(tx: dict) -> list:
    tx_type = known_tx_type(tx)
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


def transfers_type_error(transfers) -> Optional[str]:
    """Error text when key "1" of a user_tx holds a value that is no list.

    None and a missing key carry no transfer.
    """
    if transfers is not None and not isinstance(transfers, list):
        return "transfers (key '1') must be a list"
    return None


def apply_tx_error(tx: dict) -> Optional[Tuple[str, str]]:
    """(receipt reason, detail) when block apply must refuse `tx`, else None.

    Checks the type, the transfer count and each transfer of a user_tx, and
    the recipient keys of the other types. The signature check runs before
    this one, in the apply loop.
    """
    tx_type = known_tx_type(tx)
    if tx_type is None:
        return APPLY_REASON_TX_TYPE, f"unknown tx_type: {tx_type_of(tx)!r}"
    if tx_type == "user_tx":
        operations = tx_field(tx, "operations")
        transfers = operations.get("1") if isinstance(operations, dict) else None
        type_error = transfers_type_error(transfers)
        if type_error:
            return APPLY_REASON_TRANSFER, type_error
        if transfers is not None:
            count_error = transfer_count_error(transfers)
            if count_error:
                return APPLY_REASON_TRANSFER, count_error
            sender = tx.get("sender_pubkey")
            for index, transfer in enumerate(transfers):
                error = check_transfer(transfer, sender)
                if error:
                    return APPLY_REASON_TRANSFER, transfer_item_error(index, error)
    for name, key in _recipient_keys(tx):
        err = validate_bls_pubkey(key, name)
        if err:
            return APPLY_REASON_RECIPIENT_KEY, err
    return None
