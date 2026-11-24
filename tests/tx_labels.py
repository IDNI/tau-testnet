"""Read the results of block apply by the payload `tx_id` label of each transaction.

The engine keys receipts, outcomes and id lists by `block.tx_keys`. A test names
its transactions with a `tx_id` label. These helpers map each key to that label,
so a test checks the same verdicts by the names it gave.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Dict, List

from block import tx_keys


def labels(transactions: List[Dict[str, Any]]) -> Dict[str, str]:
    """The label of each key: the payload `tx_id`, or the key itself without one."""
    return {key: (tx.get("tx_id") or key) if isinstance(tx, dict) else key
            for key, tx in zip(tx_keys(list(transactions)), transactions)}


def by_label(result, transactions: List[Dict[str, Any]]):
    """The result of `apply_block` or `apply` with each key replaced by its label."""
    names = labels(transactions)
    name = lambda key: names.get(key, key)  # noqa: E731
    if dataclasses.is_dataclass(result):
        return dataclasses.replace(
            result,
            outcomes=[dataclasses.replace(o, tx_id=name(o.tx_id)) for o in result.outcomes],
            accepted_tx_ids=[name(k) for k in result.accepted_tx_ids],
            skipped_tx_ids=[name(k) for k in result.skipped_tx_ids],
            invalid_tx_ids=[name(k) for k in result.invalid_tx_ids],
        )
    return result._replace(receipts={name(k): v for k, v in result.receipts.items()})
