"""The one reading of each transaction field that has a default.

The signature preimage, the tx hash, admission and apply read a missing field
through these functions, so a missing field and its default give one answer.
This module imports nothing from the consensus package: every type module and
the signing code can import it.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, Optional

DEFAULT_TX_TYPE = "user_tx"

# Each transaction type that admission and apply accept. The type modules
# import this module, so the names are literals here.
KNOWN_TX_TYPES = frozenset({
    "user_tx",
    "consensus_rule_update",
    "consensus_rule_vote",
    "rule_offer",
    "rule_offer_accept",
    "rule_offer_reject",
    "approval_request",
    "transfer_vote",
    "rule_change_request",
    "rule_change_cancel",
    "retractable_transfer",
    "retract_transfer",
})

# The value of a missing field, for each type. A field that is not listed here
# reads as None when it is missing.
_FIELD_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "user_tx": {"operations": {}},
    "consensus_rule_update": {"rule_revisions": []},
    "consensus_rule_vote": {"approve": True},
    "approval_request": {"approvers": {}, "custom_inputs": {}},
    "rule_change_request": {"rule_text": "", "offer_id": "", "approvers": {}},
    "transfer_vote": {"approve": True, "reason": ""},
}


def tx_type_of(tx: Dict[str, Any]) -> Any:
    """The signed `tx_type` of `tx`. A null or an empty value stays as it is."""
    return tx.get("tx_type", DEFAULT_TX_TYPE)


def known_tx_type(tx: Dict[str, Any]) -> Optional[str]:
    """The `tx_type` of `tx` when it is a known type, else None.

    Null, an empty string, an unknown name and a value that is not a string
    all give None, and admission and apply refuse such a transaction.
    """
    tx_type = tx_type_of(tx)
    if isinstance(tx_type, str) and tx_type in KNOWN_TX_TYPES:
        return tx_type
    return None


def tx_field(tx: Dict[str, Any], name: str) -> Any:
    """The signed value of the field `name` of `tx`, with the default of its type."""
    if name in tx:
        return tx[name]
    return copy.deepcopy(_FIELD_DEFAULTS.get(known_tx_type(tx), {}).get(name))
