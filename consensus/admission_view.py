"""One fixed copy of the committed state of one head, for admission and RPC reads.

A reader that takes one view reads one head, also while the next block commits.
Each read returns the rows that the canonical tables hold at that head.
"""
from __future__ import annotations

import re
import threading
import types
from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from consensus import faucet
from consensus.approvals import approvers_json
from consensus.state import restoreable_spec


_RETRACTABLE_SIDES = {"out": ("sender_pubkey",), "in": ("recipient_pubkey",)}
_PUBKEY_RE = re.compile(r"[0-9a-f]{96}")


def _is_pubkey(value: Any) -> bool:
    return isinstance(value, str) and _PUBKEY_RE.fullmatch(value) is not None


class ChainPath:
    """{height: block hash} of the chain of one head, walked down only as far as
    a caller asks. Each height is read at most once."""

    def __init__(self, head_hash: str, head_number: int) -> None:
        self.head_hash = head_hash or ""
        self.head_number = int(head_number)
        self._lock = threading.Lock()
        self._heights: Dict[int, str] = {}
        self._seen: Set[str] = set()
        self._ended = not self.head_hash
        if self.head_hash:
            self._heights[self.head_number] = self.head_hash
            self._seen.add(self.head_hash)
        self._lowest = self.head_number

    def down_to(self, lowest: int,
                previous_hash: Callable[[str], Optional[str]]) -> Mapping[int, str]:
        """The path from the head down to `lowest`, or to the first height whose
        parent is unknown. `previous_hash(block_hash)` gives the parent hash, or
        None for a block that the store does not hold."""
        with self._lock:
            while not self._ended and self._lowest > lowest:
                parent = previous_hash(self._heights[self._lowest])
                if parent is None:
                    self._ended = True
                    break
                self._lowest -= 1
                self._heights[self._lowest] = parent
                if not parent or parent in self._seen:
                    self._ended = True
                    break
                self._seen.add(parent)
        # Heights are only added, so a reader of a lower walk sees no change.
        return types.MappingProxyType(self._heights)


def _by_id(rows: List[Dict[str, Any]], key: str) -> List[Dict[str, Any]]:
    """The rows that an INSERT OR REPLACE of `rows`, in order, leaves in a table."""
    out: Dict[Any, Dict[str, Any]] = {}
    for row in rows:
        out.pop(row[key], None)
        out[row[key]] = row
    return list(out.values())


@dataclass(frozen=True)
class JournalAnchor:
    """The committed journal head, the shrink mapping and the plan that
    describe the durable state of one head."""
    journal_head: Optional[str]
    journal_sequence: int
    # MAX(id) of the shrink ids; `epoch` is the digest of the ids up to it.
    high_water: int
    epoch: str
    plan_id: Optional[str]
    plan_json: Optional[str]


# eq=False: the mappings are not hashable, and each view is its own copy.
@dataclass(frozen=True, eq=False)
class AdmissionView:
    head_hash: str
    head_number: int
    head_timestamp: int
    balances: Mapping[str, int]
    sequences: Mapping[str, int]
    # Taken by reference: a block changes a copy, and no read here uses what a
    # commit confirms.
    lifecycle_manager: Any
    application_rules: str
    consensus_rules: str
    active_consensus_id: str
    # None with no Tau worker, or when the head has no commit record.
    anchor: Optional[JournalAnchor] = None
    # The stored blocks of the chain of the head do not change, so the walk is
    # kept for each later read at this view.
    chain_path: ChainPath = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "chain_path", ChainPath(self.head_hash, self.head_number))

    @classmethod
    def build(cls, head_hash: str, head_number: int, head_timestamp: int,
              balances: Mapping[str, int], sequences: Mapping[str, int],
              lifecycle_manager: Any, application_rules: str, consensus_rules: str,
              active_consensus_id: str,
              anchor: Optional[JournalAnchor] = None) -> "AdmissionView":
        # The module dicts are cleared and filled again in place, so copy them.
        return cls(
            head_hash=head_hash or "",
            head_number=int(head_number),
            head_timestamp=int(head_timestamp),
            balances=types.MappingProxyType(dict(balances)),
            sequences=types.MappingProxyType(dict(sequences)),
            lifecycle_manager=lifecycle_manager,
            application_rules=application_rules or "",
            consensus_rules=consensus_rules or "",
            active_consensus_id=active_consensus_id or "",
            anchor=anchor,
        )

    def balance_view(self, address: str) -> Tuple[int, bool]:
        """(spendable balance, faucet_pending), a pending faucet grant included."""
        lm = self.lifecycle_manager
        grant = faucet.amount(lm) if lm is not None else 0
        return (
            faucet.spendable(self.balances, self.sequences, address, grant),
            faucet.faucet_pending(self.balances, self.sequences, address, grant),
        )

    def sequence(self, address: str) -> int:
        return self.sequences.get(address, 0)

    def rules_state(self) -> str:
        return restoreable_spec(self.application_rules, self.consensus_rules)

    def offers(self) -> List[Dict[str, Any]]:
        """The rows of `db.load_rule_offers`."""
        if self.lifecycle_manager is None:
            return []
        return _by_id(self.lifecycle_manager.rule_offers.snapshot_offers(), "offer_id")

    def clauses(self) -> List[Dict[str, Any]]:
        """The rows of `db.load_rule_clauses`, in key order."""
        if self.lifecycle_manager is None:
            return []
        return self.lifecycle_manager.rule_offers.snapshot_clauses()

    def approval_requests(self) -> List[Dict[str, Any]]:
        """The rows of `db.load_approval_requests`, ordered by id."""
        if self.lifecycle_manager is None:
            return []
        rows = _by_id(self.lifecycle_manager.approval_requests.snapshot_requests(), "request_id")
        return sorted(rows, key=lambda r: r["request_id"])

    def rule_change_requests(self) -> List[Dict[str, Any]]:
        """The rows of `db.load_rule_change_requests`, ordered by id."""
        if self.lifecycle_manager is None:
            return []
        return self.lifecycle_manager.approval_requests.snapshot_rule_change_requests()

    def open_retractables(self, address: str, role: str = "all") -> List[Dict[str, Any]]:
        """The rows of `db.get_open_retractables(address, role)`."""
        if self.lifecycle_manager is None:
            return []
        sides = _RETRACTABLE_SIDES.get(role, ("sender_pubkey", "recipient_pubkey"))
        book = self.lifecycle_manager.retractable_transfers
        rows = [
            book.row(rid) for rid, entry in book.open.items()
            if any(getattr(entry, side) == address for side in sides)
        ]
        return sorted(rows, key=lambda r: (r["release_kind"], r["release_at"], r["retractable_id"]))

    # -- counts ----------------------------------------------------------------

    # Two threads can build an index at the same time: both build the same
    # value, so the last write wins and no lock is needed.

    def _open_request_entries(self) -> List[Any]:
        """The open entries of the transfer book, then of the rule-change book."""
        if self.lifecycle_manager is None:
            return []
        book = self.lifecycle_manager.approval_requests
        return [*book.open_transfer_requests().values(), *book.open_rule_changes().values()]

    @cached_property
    def _open_request_index(self) -> Tuple[Counter, Counter, bool]:
        """Open requests by sender and by approver, and if each approver is a full key."""
        entries = self._open_request_entries()
        by_sender = Counter(e.sender_pubkey for e in entries)
        by_approver = Counter(a for e in entries for a in set(e.approvers.values()))
        return by_sender, by_approver, all(map(_is_pubkey, by_approver))

    @cached_property
    def _open_approver_texts(self) -> List[str]:
        return [approvers_json(e.approvers).lower() for e in self._open_request_entries()]

    @cached_property
    def _pending_offer_index(self) -> Tuple[Counter, Counter]:
        """Pending offers by recipient and by offerer."""
        lm = self.lifecycle_manager
        offers = [] if lm is None else lm.rule_offers.pending_offers()
        return (Counter(e.recipient_pubkey for e in offers),
                Counter(e.offerer_pubkey for e in offers))

    def open_request_count_for_sender(self, sender: str) -> int:
        return self._open_request_index[0][sender]

    def open_request_count_for_approver(self, target: str) -> int:
        """The open requests whose stored approver text contains `target`."""
        _, by_approver, full_keys = self._open_request_index
        # A full key fits in the text only as one whole approver value.
        if full_keys and _is_pubkey(target):
            return by_approver[target]
        return sum(target in text for text in self._open_approver_texts)

    def pending_offer_count_for_recipient(self, recipient: str) -> int:
        return self._pending_offer_index[0][recipient]

    def pending_offer_count_for_offerer(self, offerer: str) -> int:
        return self._pending_offer_index[1][offerer]
