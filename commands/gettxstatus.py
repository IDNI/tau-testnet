"""Transaction status lookup by hash (issue #11).

Resolution order:
  1. mempool  -> "queued"  (both 'pending' and 'reserved'), or "expired" if the
                 row is past its expiration_time but not yet pruned. A row that
                 the canonical chain holds is skipped.
  2. tx_index -> "confirmed" for the first location on the canonical chain
                 (with block_hash/number and confirmation depth). Fork-only
                 locations fall through (a reorged-out tx is re-queued into the
                 mempool, so step 1 usually catches it).
  3. reorg restore -> "restoring" while the node holds the transaction of a
                 lost branch to check it again, from the commit of the reorg
                 until it is queued, dropped with its record, or on the chain.
                 It comes before an older drop record of the hash. The hold is
                 only in memory: after a node stop the answer is an older
                 drop record or "unknown".
                 The hold is read before step 1 and again after step 2. An
                 open hold at one of the two reads gives "restoring".
  4. mempool_dropped -> "expired" / "evicted" / "rejected". A "rejected" row
                 may carry the apply receipt's `reason` code and a `detail`
                 log trail. Only the node that built the block records these;
                 other nodes see the tx stay queued until it expires.
  5. "unknown".

The steps read with no common lock. When a hold that can hold the hash
closed between the two reads of the hold, and the answer is a drop record
or "unknown", the read starts again, at most STATUS_PASSES times. At that
bound, the answer of the last pass stays.

"unknown" is a valid answer, not an error; the envelope stays ok. Only a
malformed hash / usage yields INVALID_PARAMS.
"""
import json
import logging
import time
from datetime import datetime, timezone

import api_response
import chain_state

logger = logging.getLogger(__name__)

#: The most passes of one status read.
STATUS_PASSES = 3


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
        for _ in range(STATUS_PASSES):
            data, settled = _read_status(db, tx_hash)
            if settled:
                break
        return api_response.success_response("gettxstatus", data)
    except Exception as exc:
        logger.exception("Failed to resolve status for %s", tx_hash)
        return api_response.error_response(
            "gettxstatus", f"Failed to resolve tx status: {exc}", "INTERNAL_ERROR"
        )


def _read_status(db, tx_hash: str):
    """One pass over the steps of the module docstring. Returns the answer
    and False when a hold that can hold `tx_hash` closed during the pass and
    the answer is a drop record or "unknown"."""
    held_before, closes_before = chain_state.mempool_restore_hold_state(tx_hash)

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
        return data, True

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
        data.update(_retractable_fields(db, tx_hash, loc["block_hash"]))
        return data, True

    # 3. Held by the reorg restore?
    held_after, closes_after = chain_state.mempool_restore_hold_state(tx_hash)
    if held_before or held_after:
        return {"tx_hash": tx_hash, "status": "restoring"}, True
    settled = closes_after == closes_before

    # 4. Dropped without being mined?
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
        return data, settled

    # 5. Never seen.
    return {"tx_hash": tx_hash, "status": "unknown"}, settled
