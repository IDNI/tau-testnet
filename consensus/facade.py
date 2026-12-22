import json
import logging
import time
from typing import Optional, Set

import config
import db
import chain_state

logger = logging.getLogger(__name__)

def _id_text(value) -> str:
    """An id or a key as the governance tables store it."""
    return value.hex() if isinstance(value, bytes) else value


def _row_bytes_id(text) -> Optional[bytes]:
    """The id bytes of a table key, or None when no table row can have it."""
    try:
        raw = bytes.fromhex(text)
    except (TypeError, ValueError):
        return None
    # The tables store lowercase hex, so another form names no row.
    return raw if raw.hex() == text else None


def _int_map(raw) -> dict:
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    out = {}
    for k, v in (parsed.items() if isinstance(parsed, dict) else ()):
        try:
            out[int(k)] = v
        except (TypeError, ValueError):
            continue
    return out


def _names_approver(approvers_json, target: str) -> bool:
    """Whether a value of the approver map is `target`, in any letter case."""
    try:
        approvers = json.loads(approvers_json or "{}")
    except (TypeError, ValueError):
        return False
    return isinstance(approvers, dict) and _has_approver(approvers, target)


def _has_approver(approvers: dict, target: str) -> bool:
    return any(str(v).lower() == target for v in approvers.values())


def _ids_naming(entries: dict, target: str) -> list:
    """The ids of the request entries that name `target`, in id order."""
    return sorted(rid for rid, e in entries.items() if _has_approver(e.approvers, target))


def _approval_request_answer(row: dict) -> dict:
    """The answer of `get_approval_request` for one table row."""
    try:
        declined = json.loads(row["declined_json"] or "[]")
        declined = [int(d) for d in declined] if isinstance(declined, list) else []
    except (TypeError, ValueError):
        declined = []
    return {
        "request_id": row["request_id"],
        "sender_pubkey": row["sender_pubkey"],
        "recipient_pubkey": row["recipient_pubkey"],
        "amount": int(row["amount"] or 0),
        "expire_at_height": int(row["expire_at_height"] or 0),
        "approvers": _int_map(row["approvers_json"]),
        "custom_inputs": _int_map(row["custom_inputs_json"]),
        "voted": _int_map(row["voted_json"]),
        "declined": declined,
        "status": int(row["status"] or 0),
    }


def _rule_change_answer(row: dict) -> dict:
    """The answer of `get_rule_change_request` for one table row."""
    try:
        parsed = json.loads(row["declined_json"] or "[]")
    except (TypeError, ValueError):
        parsed = []
    declined = (
        sorted(s for s in parsed if isinstance(s, int)) if isinstance(parsed, list) else []
    )
    return {
        "request_id": row["request_id"],
        "sender_pubkey": row["sender_pubkey"],
        "kind": int(row["kind"]),
        "body": row["body"],
        "offer_id": row["offer_id"],
        "approvers": _int_map(row["approvers_json"]),
        "voted": _int_map(row["voted_json"]),
        "declined": declined,
        "ready": bool(row["ready"]),
        "created_height": int(row["created_height"] or 0),
        "expire_at_height": int(row["expire_at_height"] or 0),
        "status": int(row["status"] or 0),
        "failure_reason": row["failure_reason"] or "",
        "part": int(row["part"]),
        "escape": row["escape"] or "",
    }


_APPROVAL_REQUEST_COLUMNS = (
    "request_id", "sender_pubkey", "recipient_pubkey", "amount", "expire_at_height",
    "approvers_json", "custom_inputs_json", "voted_json", "declined_json", "status",
)
_RULE_CHANGE_COLUMNS = (
    "request_id", "sender_pubkey", "kind", "body", "offer_id", "approvers_json",
    "voted_json", "declined_json", "ready", "created_height", "expire_at_height",
    "status", "failure_reason", "part", "escape",
)


class TipAdmissionView:
    """
    Shared read facade for mempool admission representing the canonical-tip context.
    Encapsulates all governance lookups so sendtx.py is thin and purely dispatch-driven.

    Each read comes from one head: the given `AdmissionView`, else the view
    published at construction. Before the first publish, the reads go to the
    committed state and the canonical tables.
    """

    def __init__(self, view=None):
        self._view = view if view is not None else chain_state.admission_view()

    def _lifecycle(self):
        if self._view is not None:
            return self._view.lifecycle_manager
        return chain_state.get_committed_lifecycle_manager()

    @property
    def active_validators(self) -> Set[str]:
        """Provides the active validator set at canonical tip."""
        validators = getattr(config, "MINER_PUBKEYS", [])
        if not validators and config.MINER_PUBKEY:
            validators = [config.MINER_PUBKEY]

        # If there's a dynamic validator set managed by the host contract, fetch it from chain_state
        # For v1, falling back to config for boot:
        lm = self._lifecycle()
        if lm:
            state_vals = lm.active_validators
            if state_vals:
                if len(state_vals) == 1 and "00000000000000000000000000000000" in list(state_vals)[0]:
                    return set(validators)
                return set(state_vals)
        return set(validators)

    @property
    def eligibility_mode(self) -> str:
        """Proposer-eligibility regime in force at canonical tip.

        Admission needs it because i13 is a reserved consensus stream only under
        tau_validator_set (the sole mode that feeds it) and an ordinary custom
        stream otherwise."""
        lm = self._lifecycle()
        if lm is None:
            return ""
        return getattr(lm, "effective_eligibility_mode", lambda: "")()

    @property
    def next_block_height(self) -> int:
        """Returns the height that the next block would receive (tip + 1)."""
        if self._view is not None:
            return self._view.head_number + 1
        latest_block = db.get_canonical_head_block()
        if latest_block:
            return latest_block['header']['block_number'] + 1
        return 1

    @property
    def current_consensus_rules(self) -> str:
        """Returns the exact UTF-8 bytes of current live consensus_rules at canonical tip."""
        if self._view is not None:
            return self._view.rules_state() or ""
        return chain_state.get_committed_rules_state() or ""

    @property
    def host_contract(self) -> dict:
        """Returns the active host contract configuration at canonical tip."""
        # For this version, defaults from config where undefined
        return {
            "proof_scheme": "bls_header_sig",
            "fork_choice_scheme": "height_then_hash",
            "input_contract_version": 1
        }

    def get_update_lifecycle_state(self, update_id: str) -> Optional[str]:
        """
        Lookup update_id across all lifecycle states.
        Returns one of: 'pending', 'approved-and-scheduled', 'archived' (covers activated/expired),
        or None if completely unknown.
        """
        if self._view is not None:
            lm = self._view.lifecycle_manager
            if lm is None:
                return None
            if update_id in {_id_text(uid) for uid in lm.archival_updates}:
                return "archived"
            if update_id in {_id_text(uid) for _, uid in lm.scheduled_updates}:
                return "approved-and-scheduled"
            if update_id in {
                row["update_id"] for row in chain_state._persistable_update_payloads(lm)
            }:
                return "pending"
            return None
        # 1. Check archival
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute("SELECT 1 FROM consensus_archival WHERE update_id = ?", (update_id,))
            if cur.fetchone():
                return "archived"
            
            # 2. Check scheduled
            cur.execute("SELECT 1 FROM consensus_scheduled WHERE update_id = ?", (update_id,))
            if cur.fetchone():
                return "approved-and-scheduled"
            
            # 3. Check pending (exists in updates but not scheduled or archived)
            cur.execute("SELECT 1 FROM consensus_updates_v2 WHERE update_id = ?", (update_id,))
            if cur.fetchone():
                return "pending"
                
        return None

    def is_update_pending(self, update_id: str) -> bool:
        """Fast-path lookup exclusively for pending status."""
        return self.get_update_lifecycle_state(update_id) == "pending"

    def has_duplicate_vote(self, update_id: str, voter_pubkey: str) -> bool:
        """Checks if the same-validator vote is already recorded."""
        if self._view is not None:
            lm = self._view.lifecycle_manager
            return lm is not None and any(
                _id_text(uid) == update_id and _id_text(voter) == voter_pubkey
                for uid, voters in lm.votes.items() for voter in voters
            )
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT 1 FROM consensus_votes_v2 WHERE update_id = ? AND voter_pubkey = ?",
                (update_id, voter_pubkey)
            )
            return cur.fetchone() is not None

    # --- Rule sharing -----------------------------------------------------
    #
    # With a view, each read gives the answer of the table at the view head,
    # from the row builders that write that table.

    def _view_offer_row(self, offer_id: str) -> Optional[dict]:
        lm = self._view.lifecycle_manager
        raw = _row_bytes_id(offer_id)
        if lm is None or raw is None:
            return None
        return lm.rule_offers.offer_row(raw)

    def get_offer_lifecycle_state(self, offer_id: str) -> Optional[str]:
        """'offered', a terminal status, or None when the offer is unknown."""
        if self._view is not None:
            row = self._view_offer_row(offer_id)
            return row["status"] if row else None
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT status FROM rule_offers_v1 WHERE offer_id = ?", (offer_id,)
            )
            row = cur.fetchone()
        return row[0] if row else None

    def get_offer(self, offer_id: str) -> Optional[dict]:
        """The full offer row, or None. Includes the node-local rule text."""
        if self._view is not None:
            row = self._view_offer_row(offer_id)
            if not row:
                return None
            return dict(row, expire_at_height=int(row["expire_at_height"] or 0))
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT offer_id, offerer_pubkey, recipient_pubkey, rule_text, "
                "expire_at_height, status FROM rule_offers_v1 WHERE offer_id = ?",
                (offer_id,),
            )
            row = cur.fetchone()
        if not row:
            return None
        return {
            "offer_id": row[0],
            "offerer_pubkey": row[1],
            "recipient_pubkey": row[2],
            "rule_text": row[3],
            "expire_at_height": int(row[4] or 0),
            "status": row[5],
        }

    def pending_offers_for_recipient(self, recipient_pubkey: str) -> int:
        if self._view is not None:
            return self._view.pending_offer_count_for_recipient(recipient_pubkey.lower())
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT COUNT(*) FROM rule_offers_v1 "
                "WHERE recipient_pubkey = ? AND status = 'offered'",
                (recipient_pubkey.lower(),),
            )
            row = cur.fetchone()
        return int(row[0]) if row else 0

    def pending_offers_for_offerer(self, offerer_pubkey: str) -> int:
        if self._view is not None:
            return self._view.pending_offer_count_for_offerer(offerer_pubkey.lower())
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT COUNT(*) FROM rule_offers_v1 "
                "WHERE offerer_pubkey = ? AND status = 'offered'",
                (offerer_pubkey.lower(),),
            )
            row = cur.fetchone()
        return int(row[0]) if row else 0

    def clause_for(self, acceptor_pubkey: str, target_stream: int) -> Optional[str]:
        """The acceptor's currently registered clause body for a stream."""
        if self._view is not None:
            lm = self._view.lifecycle_manager
            if lm is None:
                return None
            return lm.rule_offers.accepted_clauses.get(
                (acceptor_pubkey.lower(), int(target_stream)))
        if db._db_conn is None:
            db.init_db()
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT clause_body FROM rule_clauses_v1 "
                "WHERE acceptor_pubkey = ? AND target_stream = ?",
                (acceptor_pubkey.lower(), int(target_stream)),
            )
            row = cur.fetchone()
        return row[0] if row else None

    # --- Co-signature approvals -------------------------------------------
    #
    # Request and vote rows come from the persisted tables, as rule sharing
    # does: the tip tables are the same view every node has. With a view,
    # from the row builders that write those tables.

    @property
    def approval_slots_active(self) -> bool:
        """Whether i18..i25 are reserved and fed at the canonical tip.

        Read from the committed lifecycle manager, so admission refuses what
        apply refuses at the committed head. Apply mutates only a copy and
        publishes it by swapping the reference, so this read sees one tip.
        """
        lm = self._lifecycle()
        return getattr(lm, "approval_slots_active", False) is True

    @property
    def shared_rule_budget(self) -> Optional[tuple]:
        """(limits, accepted rule count, node total) at the canonical tip, or None before boot."""
        lm = self._lifecycle()
        if lm is None:
            return None
        return (lm.shared_rule_limits, lm.shared_rule_count, lm.shared_rule_nodes)

    def get_approval_request(self, request_id: str) -> Optional[dict]:
        """The full request row, or None. Includes the recorded votes."""
        if self._view is not None:
            lm = self._view.lifecycle_manager
            raw = _row_bytes_id(request_id)
            row = None if lm is None or raw is None else lm.approval_requests.request_row(raw)
            return _approval_request_answer(row) if row else None

        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT request_id, sender_pubkey, recipient_pubkey, amount, "
                "expire_at_height, approvers_json, custom_inputs_json, "
                "voted_json, declined_json, status FROM approval_requests_v1 "
                "WHERE request_id = ?",
                (request_id,),
            )
            row = cur.fetchone()
        if not row:
            return None
        return _approval_request_answer(dict(zip(_APPROVAL_REQUEST_COLUMNS, row, strict=True)))

    def open_requests_for_sender(self, sender_pubkey: str) -> int:
        from consensus.approvals import STATUS_OPEN

        if self._view is not None:
            return self._view.open_request_count_for_sender(sender_pubkey.lower())
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT COUNT(*) FROM approval_requests_v1 "
                "WHERE sender_pubkey = ? AND status = ?",
                (sender_pubkey.lower(), STATUS_OPEN),
            )
            row = cur.fetchone()
            cur.execute(
                "SELECT COUNT(*) FROM rule_change_requests_v1 "
                "WHERE sender_pubkey = ? AND status = ?",
                (sender_pubkey.lower(), STATUS_OPEN),
            )
            rule_row = cur.fetchone()
        return (int(row[0]) if row else 0) + (int(rule_row[0]) if rule_row else 0)

    def get_rule_change_request(self, request_id: str) -> Optional[dict]:
        """The rule-change request row, or None. Any status."""
        if self._view is not None:
            lm = self._view.lifecycle_manager
            raw = _row_bytes_id(request_id)
            row = None if lm is None or raw is None else lm.approval_requests.rule_change_row(raw)
            return _rule_change_answer(row) if row else None

        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT request_id, sender_pubkey, kind, body, offer_id, "
                "approvers_json, voted_json, declined_json, ready, created_height, "
                'expire_at_height, status, failure_reason, part, "escape" '
                "FROM rule_change_requests_v1 WHERE request_id = ?",
                (request_id,),
            )
            row = cur.fetchone()
        if not row:
            return None
        return _rule_change_answer(dict(zip(_RULE_CHANGE_COLUMNS, row, strict=True)))

    def open_requests_for_approver(self, approver_pubkey: str) -> int:
        """Open requests naming this account as an approver.

        No indexed column for it -- the approver set is a JSON map -- so this
        scans the open rows. Bounded by MAX_PENDING_REQUESTS_PER_SENDER times the
        number of senders, and the open book is small by construction.
        """
        from consensus.approvals import STATUS_OPEN

        target = approver_pubkey.lower()
        if self._view is not None:
            # The text match of the table read, not the exact match.
            return self._view.open_request_count_for_approver(target)
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT approvers_json FROM approval_requests_v1 WHERE status = ?",
                (STATUS_OPEN,),
            )
            rows = cur.fetchall()
            cur.execute(
                "SELECT approvers_json FROM rule_change_requests_v1 WHERE status = ?",
                (STATUS_OPEN,),
            )
            rows += cur.fetchall()
        count = 0
        for (blob,) in rows:
            if target in (blob or "").lower():
                count += 1
        return count

    def open_requests_naming(self, approver_pubkey: str) -> list:
        """Open request rows naming this account as an approver.

        This is the inbox, and it IS the tier scoping: a request declares only
        the approvers its amount needs, so an approver whose vote is not needed
        never sees it.
        """
        from consensus.approvals import STATUS_OPEN

        target = approver_pubkey.lower()
        if self._view is not None:
            lm = self._view.lifecycle_manager
            if lm is None:
                return []
            book = lm.approval_requests
            return [
                _approval_request_answer(book.request_row(rid))
                for rid in _ids_naming(book.open_transfer_requests(), target)
            ]
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT request_id, approvers_json FROM approval_requests_v1 "
                "WHERE status = ? ORDER BY request_id",
                (STATUS_OPEN,),
            )
            rows = cur.fetchall()
        out = []
        for request_id, blob in rows:
            if _names_approver(blob, target):
                row = self.get_approval_request(request_id)
                if row:
                    out.append(row)
        return out

    def open_rule_changes_naming(self, approver_pubkey: str) -> list:
        """Open rule-change request rows naming this account as an approver."""
        from consensus.approvals import STATUS_OPEN

        target = approver_pubkey.lower()
        if self._view is not None:
            lm = self._view.lifecycle_manager
            if lm is None:
                return []
            book = lm.approval_requests
            return [
                _rule_change_answer(book.rule_change_row(rid))
                for rid in _ids_naming(book.open_rule_changes(), target)
            ]
        with db._db_lock:
            cur = db._db_conn.cursor()
            cur.execute(
                "SELECT request_id, approvers_json FROM rule_change_requests_v1 "
                "WHERE status = ? ORDER BY request_id",
                (STATUS_OPEN,),
            )
            rows = cur.fetchall()
        out = []
        for request_id, blob in rows:
            if _names_approver(blob, target):
                row = self.get_rule_change_request(request_id)
                if row:
                    out.append(row)
        return out

    # --- Retractable transfers ---------------------------------------------
    #
    # Persisted rows, not the in-memory manager, for the same reason as the
    # approval accessors. Absent tables read as an empty book. With a view,
    # the rows of the open book of the view.

    @property
    def tip_timestamp(self) -> int:
        """Header timestamp of the canonical tip; 0 when there is none."""
        if self._view is not None:
            return self._view.head_timestamp
        try:
            head = db.get_canonical_head_block()
            return int(head["header"]["timestamp"]) if head else 0
        except Exception:
            return 0

    @property
    def next_block_timestamp(self) -> int:
        """Best guess of the next block's timestamp, for admission checks only."""
        # The tip lags the next block, and the genesis tip has timestamp 0.
        # Apply judges on the real block timestamp, so the clock cannot split nodes.
        return max(self.tip_timestamp, int(time.time()))

    def _retractable_scalar(self, sql: str, params: tuple = ()) -> int:
        try:
            with db._db_lock:
                row = db._db_conn.execute(sql, params).fetchone()
        except Exception:
            return 0
        return int(row[0] or 0) if row else 0

    def get_retractable(self, retractable_id: bytes) -> Optional[dict]:
        """The open entry with this id, or None (unknown or already resolved)."""
        if self._view is not None:
            lm = self._view.lifecycle_manager
            try:
                rid = bytes(retractable_id)
            except Exception:
                return None
            return None if lm is None else lm.retractable_transfers.row(rid)
        try:
            with db._db_lock:
                row = db._db_conn.execute(
                    "SELECT sender_pubkey, recipient_pubkey, amount, sequence_number, "
                    "release_kind, release_at FROM retractable_transfers_v1 "
                    "WHERE retractable_id = ?",
                    (bytes(retractable_id).hex(),),
                ).fetchone()
        except Exception:
            return None
        if not row:
            return None
        return {
            "retractable_id": bytes(retractable_id).hex(),
            "sender_pubkey": row[0],
            "recipient_pubkey": row[1],
            "amount": int(row[2]),
            "sequence_number": int(row[3]),
            "release_kind": int(row[4]),
            "release_at": int(row[5]),
        }

    def open_retractable_count_for_sender(self, sender_pubkey: str) -> int:
        # The exact key of the table read: no lowercase.
        if self._view is not None:
            lm = self._view.lifecycle_manager
            return 0 if lm is None else lm.retractable_transfers.open_count_for_sender(sender_pubkey)
        return self._retractable_scalar(
            "SELECT COUNT(*) FROM retractable_transfers_v1 WHERE sender_pubkey = ?",
            (sender_pubkey,),
        )

    def open_retractable_count(self) -> int:
        if self._view is not None:
            lm = self._view.lifecycle_manager
            return 0 if lm is None else lm.retractable_transfers.open_count()
        return self._retractable_scalar("SELECT COUNT(*) FROM retractable_transfers_v1")

    def escrowed_out(self, pubkey: str) -> int:
        if self._view is not None:
            lm = self._view.lifecycle_manager
            return 0 if lm is None else lm.retractable_transfers.escrow_for(pubkey)
        return self._retractable_scalar(
            "SELECT COALESCE(SUM(amount), 0) FROM retractable_transfers_v1 "
            "WHERE sender_pubkey = ?",
            (pubkey,),
        )

    def escrowed_in(self, pubkey: str) -> int:
        if self._view is not None:
            lm = self._view.lifecycle_manager
            return 0 if lm is None else lm.retractable_transfers.escrow_to(pubkey)
        return self._retractable_scalar(
            "SELECT COALESCE(SUM(amount), 0) FROM retractable_transfers_v1 "
            "WHERE recipient_pubkey = ?",
            (pubkey,),
        )
