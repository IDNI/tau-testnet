"""The Tau inputs of a transfer step and of a fee-query step.

The shrink layer reads the keys in insertion order, so each builder fixes the
order. Admission, the miner and the preview use these builders, so the same
arguments give the same map on each of these paths.
"""
from __future__ import annotations

import tau_defs

AMOUNT = tau_defs.stream("transfer.amount").index
BALANCE = tau_defs.stream("transfer.balance").index
SENDER = tau_defs.stream("transfer.sender").index
RECIPIENT = tau_defs.stream("transfer.recipient").index
TIME = tau_defs.stream("transfer.time").index
SIGNER = tau_defs.stream("transfer.signer").index
COOLDOWN = tau_defs.stream("transfer.cooldown").index

_PUBKEY_WIDTH = tau_defs.stream("transfer.sender").width
_SLOT_WIDTH = tau_defs.stream("approvals.slot1").width


def pubkey_literal(pubkey_hex, width=_PUBKEY_WIDTH) -> str:
    """A pubkey as the wrapped `{ #x.. }:bv[N]` literal that the shrink layer interns."""
    return "{ #x" + str(pubkey_hex) + " }:bv[%d]" % width


def slot_literal(pubkey_hex) -> str:
    """An approver pubkey as the literal of an approval slot stream."""
    return pubkey_literal(pubkey_hex, _SLOT_WIDTH)


def transfer_inputs(amount, balance, sender, recipient, *, signer=None,
                    cooldown=None, customs=None, slots=None,
                    timestamp=None) -> dict:
    """The inputs of one transfer step.

    The order is amount, balance, cooldown, sender, recipient, signer, the
    custom streams, the approval slots and the time. A part that is None is
    not fed. The caller gives the balance as the path feeds it.

    Admission refuses custom keys 2 to 12, so a custom key cannot replace a
    reserved stream there. A slot value of 0 equals no approver pubkey, so a
    co-signature clause keeps blocking until real votes arrive.
    """
    values = {AMOUNT: str(amount), BALANCE: str(balance)}
    if cooldown is not None:
        values[COOLDOWN] = str(cooldown)
    values[SENDER] = pubkey_literal(sender)
    values[RECIPIENT] = pubkey_literal(recipient)
    if signer is not None:
        values[SIGNER] = pubkey_literal(signer)
    for key, value in (customs or {}).items():
        values[key] = value
    for key, value in (slots or {}).items():
        values[key] = value
    if timestamp is not None:
        values[TIME] = str(timestamp)
    return values


def fee_query_inputs(balance, sender, timestamp, *, cooldown=None,
                     customs=None) -> dict:
    """The inputs of the fee-query step of a transaction with no transfer.

    The transfer fields are 0, the signer is the sender, and the custom
    streams come last.
    """
    values = {AMOUNT: "0", BALANCE: str(balance), SENDER: "0", RECIPIENT: "0"}
    if cooldown is not None:
        values[COOLDOWN] = str(cooldown)
    values[TIME] = str(timestamp)
    values[SIGNER] = pubkey_literal(sender)
    for key, value in (customs or {}).items():
        values[key] = value
    return values
