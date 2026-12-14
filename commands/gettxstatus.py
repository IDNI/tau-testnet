"""Transaction status lookup by hash (issue #11).

Resolution order:
  1. mempool  -> "queued"  (both 'pending' and 'reserved'), or "expired" if the
                 row is past its expiration_time but not yet pruned. A row that
                 the canonical chain holds is skipped.
  2. tx_index -> "confirmed" for the first location on the canonical chain
                 (with block_hash/number and confirmation depth). Fork-only
                 locations fall through (a reorged-out tx is re-queued into the
                 mempool, so step 1 usually catches it).
  3. mempool_dropped -> "expired" / "evicted" / "rejected". A "rejected" row
                 may carry the apply receipt's `reason` code and a `detail`
                 log trail. Only the node that built the block records these;
                 other nodes see the tx stay queued until it expires.
  4. "unknown".

"unknown" is a valid answer, not an error; the envelope stays ok. Only a
malformed hash / usage yields INVALID_PARAMS.

A "confirmed" answer for a rule transaction additionally carries
`rule_outcome` when this node recorded the apply outcome at block apply
(issue #42): the path the rule took (registry vs shared spec), its outcome,
and the path's evidence (clause-registry root pair, or spec-revision pair).
The field is absent when no outcome was recorded -- for non-rule
transactions, and for rule transactions applied before this record existed.

Where the reason class comes from, per node: a rejected transaction
inside a canonical block carries its REJECTED_* outcome in that
block's apply snapshot, which EVERY node applying the block records
(chain_state._record_rule_outcomes) -- builder or not -- and a state
rebuild re-records it per replayed block, so a fresh node that
syncs/rebuilds through the block answers it too; a node that joined
at the tip without applying the block (or whose outcome row was
pruned) answers "confirmed" with no rule_outcome, never a guessed
reason. A rejected transaction the proposer DROPPED is different:
only the builder records the dropped row with reason/detail (main's
mempool_dropped machinery), so on a non-builder node the reason
class is unknown -- the transaction reads queued until it expires,
then expired, with no reason/detail. The view never invents a
reason it did not record.

Rule-outcome taxonomy (review point 4): ACCEPTED_CHANGED (the unit
changed the shared spec; the revision pair advances), ACCEPTED_NOOP
(the unit changed nothing -- already in force; the revision pair does
not advance, and the unit reads `no_change` in getaccountrules'
unit_status while its fragments survive), CLAUSE_REGISTERED /
CLAUSE_REPLACED / CLAUSE_REVOKED (registry path; root-pair evidence,
never a revision), and REJECTED_* for a rule transaction rejected at
apply. A rejected transaction inside a canonical block reads
"confirmed" with its REJECTED_* rule_outcome and an unadvanced
revision pair, and it never appears in unit_status (it recorded no
journal revision). A rejected transaction the proposer dropped reads
through branch 3 above ("rejected" + reason/detail) instead.
"""
import json
import logging
import time
from datetime import datetime, timezone

import api_response

logger = logging.getLogger(__name__)


def _iso_from_ms(ms) -> str:
    try:
        return datetime.fromtimestamp(int(ms) / 1000.0, tz=timezone.utc).isoformat()
    except Exception:
        return ""


def _iso_from_seconds(secs) -> str:
    try:
        return datetime.fromtimestamp(int(secs), tz=timezone.utc).isoformat()
    except Exception:
        return ""


def _retractable_fields(db, tx_hash: str, block_hash: str) -> dict:
    """`retractable` for a confirmed park, `retracts` for a confirmed retract."""
    try:
        block = db.get_block_by_hash(block_hash) or {}
        txs = block.get("transactions") or []
        ids = block.get("tx_ids") or []
        if tx_hash not in ids or len(ids) != len(txs):
            return {}
        tx = txs[ids.index(tx_hash)]
        tx_type = tx.get("tx_type") if isinstance(tx, dict) else None
        if tx_type == "retract_transfer":
            return {"retracts": tx.get("retractable_id")}
        if tx_type != "retractable_transfer":
            return {}
        from commands.getretractable import resolution
        from consensus.facade import TipAdmissionView
        from consensus.retractable import parse_retractable_transfer

        rid = parse_retractable_transfer(tx).retractable_id
        if TipAdmissionView().get_retractable(rid) is not None:
            status = "open"
        else:
            resolved = resolution(rid.hex())
            status = resolved[0] if resolved else "not_recorded"
        return {"retractable": {"id": rid.hex(), "status": status}}
    except Exception:
        logger.exception("Failed to resolve retractable detail for %s", tx_hash)
        return {}


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) != 2:
        return api_response.error_response(
            "gettxstatus", "Usage: gettxstatus <tx_hash>", "INVALID_PARAMS"
        )
    tx_hash = parts[1].lower()
    if len(tx_hash) != 64 or any(c not in "0123456789abcdef" for c in tx_hash):
        return api_response.error_response(
            "gettxstatus", "tx_hash must be 64 hex characters.", "INVALID_PARAMS"
        )

    db = container.db
    try:
        # 1. In the mempool?
        entry = db.get_mempool_entry(tx_hash)
        loc = db.get_canonical_tx_location(tx_hash)
        if entry is not None and loc is None:
            payload = {}
            try:
                payload = json.loads(entry.get("payload") or "{}")
            except Exception:
                payload = {}
            exp = payload.get("expiration_time")
            now_s = int(time.time())
            data = {
                "tx_hash": tx_hash,
                "sender": payload.get("sender_pubkey"),
                "sequence_number": payload.get("sequence_number"),
                "received_at": _iso_from_ms(entry.get("received_at", 0)),
                "fee_limit": entry.get("fee_limit", 0),
                "estimated_fee": entry.get("estimated_fee", 0),
            }
            if isinstance(exp, int) and exp < now_s:
                data["status"] = "expired"
                data["expires_at"] = _iso_from_seconds(exp)
            else:
                data["status"] = "queued"
                data["expires_at"] = _iso_from_seconds(exp)
            return api_response.success_response("gettxstatus", data)

        # 2. Confirmed on the canonical chain?
        if loc is not None:
            confirmations = loc["head_number"] - loc["block_number"] + 1
            data = {
                "tx_hash": tx_hash,
                "status": "confirmed",
                "block_hash": loc["block_hash"],
                "block_number": loc["block_number"],
                "confirmations": max(1, confirmations),
            }
            rule_outcome = db.get_rule_outcome(tx_hash, loc["block_hash"])
            if rule_outcome is not None:
                data["rule_outcome"] = rule_outcome
            data.update(_retractable_fields(db, tx_hash, loc["block_hash"]))
            return api_response.success_response("gettxstatus", data)

        # 3. Dropped without being mined?
        dropped = db.get_dropped_tx(tx_hash)
        if dropped is not None:
            data = {
                "tx_hash": tx_hash,
                "status": dropped["reason"],  # expired | evicted | rejected
                "dropped_at": _iso_from_ms(dropped.get("dropped_at", 0)),
            }
            # Apply-time rejection cause, when the node that mined the block
            # recorded one (e.g. rule_not_applied, width_mismatch).
            if dropped.get("reject_code"):
                data["reason"] = dropped["reject_code"]
            if dropped.get("reject_detail"):
                data["detail"] = dropped["reject_detail"]
            return api_response.success_response("gettxstatus", data)

        # 4. Never seen.
        return api_response.success_response("gettxstatus", {
            "tx_hash": tx_hash,
            "status": "unknown",
        })
    except Exception as exc:
        logger.exception("Failed to resolve status for %s", tx_hash)
        return api_response.error_response(
            "gettxstatus", f"Failed to resolve tx status: {exc}", "INTERNAL_ERROR"
        )
