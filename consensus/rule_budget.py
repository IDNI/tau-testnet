"""The count of the per-block rule budget.

The block maker and the block check both call these functions, so the
selection never puts more counted rows in a block than the check accepts.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from consensus.approvals import TX_TYPE_RULE_CHANGE_REQUEST
from consensus.governance import DEFAULT_MAX_RULE_TXS_PER_BLOCK
from consensus.lanes import user_tx_carries_rule
from consensus.rule_offers import RULE_OFFER_TX_TYPES
from consensus.tx_form import known_tx_type


def view_rule_tx_budget(active_view) -> Optional[int]:
    """Per-block rule-transaction ceiling carried by the active view.

    Sourced from consensus_meta.mechanism_specific_metadata, which is the
    same place the governance-patchable value is bound into the state hash,
    so proposer and verifier read one authority. Absent means the default
    is in force; a non-integer means the view predates the field and the
    check is skipped rather than failing every block closed.
    """
    meta = getattr(active_view, "mechanism_specific_metadata", None) or {}
    if "max_rule_txs_per_block" not in meta:
        return DEFAULT_MAX_RULE_TXS_PER_BLOCK
    value = meta.get("max_rule_txs_per_block")
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def counts_against_rule_budget(tx: Dict[str, Any]) -> bool:
    """Whether this transaction costs an interpreter or clause build.

    Rule-sharing types and every user_tx with an op-0 rule do: an o5 rule
    registers a clause, any other rule rebuilds the shared spec.
    """
    tx_type = known_tx_type(tx)
    if tx_type in RULE_OFFER_TX_TYPES or tx_type == TX_TYPE_RULE_CHANGE_REQUEST:
        return True
    return user_tx_carries_rule(tx)


def count_rule_budget_txs(transactions: Iterable[Any]) -> int:
    return sum(
        1 for tx in (transactions or [])
        if isinstance(tx, dict) and counts_against_rule_budget(tx)
    )


def split_at_rule_budget(
    transactions: List[Any], budget: Optional[int]
) -> Tuple[List[int], List[int]]:
    """Indexes to keep and indexes to defer, in order.

    Keeps each row until the counted rows reach `budget`. Later counted rows
    are deferred. `None` means no budget, as in the block check.
    """
    if budget is None:
        return list(range(len(transactions))), []
    kept: List[int] = []
    deferred: List[int] = []
    counted = 0
    for i, tx in enumerate(transactions):
        if isinstance(tx, dict) and counts_against_rule_budget(tx):
            if counted >= budget:
                deferred.append(i)
                continue
            counted += 1
        kept.append(i)
    return kept, deferred
