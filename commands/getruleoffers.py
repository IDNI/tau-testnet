"""List rule offers involving an address, plus that address's accepted clauses.

Answers "what rules has someone sent me, and what have I accepted?" -- the read
side of rule sharing. Reads the persisted tables (the same view every node has
at this tip) and additionally surfaces offers still sitting in the local
mempool, so a wallet can show a just-submitted offer before it is mined.
"""
import json

import api_response
import db
import tau_defs
from consensus.rule_offers import (
    ALLOWED_TARGET_STREAMS,
    STATUS_OFFERED,
    RuleOfferShapeError,
    normalize_acceptor_pubkey,
)

_CMD = "getruleoffers"

# Full rule text can be 8 KiB; a listing returns a preview plus its digest so a
# client can spot-check without paying for the whole body. `getruleoffer`
# returns the complete text.
_PREVIEW_CHARS = 200


def _preview(text: str) -> dict:
    import hashlib

    body = text or ""
    return {
        "rule_text_preview": body[:_PREVIEW_CHARS],
        "rule_text_truncated": len(body) > _PREVIEW_CHARS,
        "rule_text_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "rule_text_bytes": len(body.encode("utf-8")),
    }


def _mempool_offers(address: str) -> list:
    """Offers and decisions from this address that are queued but not yet mined."""
    pending = []
    try:
        payloads = db.get_mempool_txs()
    except Exception:
        return pending

    for raw in payloads or []:
        text = raw if isinstance(raw, str) else ""
        if text.startswith("json:"):
            text = text[5:]
        try:
            tx = json.loads(text)
        except Exception:
            continue
        if not isinstance(tx, dict):
            continue
        tx_type = tx.get("tx_type")
        if tx_type not in ("rule_offer", "rule_offer_accept", "rule_offer_reject"):
            continue
        sender = str(tx.get("sender_pubkey") or "").lower()
        recipient = str(tx.get("recipient_pubkey") or "").lower()
        if address not in (sender, recipient):
            continue

        entry = {
            "lifecycle": "mempool",
            "tx_type": tx_type,
            "offerer_pubkey": sender if tx_type == "rule_offer" else None,
            "recipient_pubkey": recipient or None,
            "offer_id": tx.get("offer_id"),
            "expire_at_height": tx.get("expire_at_height"),
        }
        if isinstance(tx.get("rule_text"), str):
            entry.update(_preview(tx["rule_text"]))
        pending.append(entry)
    return pending


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) < 2:
        return api_response.error_response(
            _CMD, f"Usage: {_CMD} <address> [in|out|all]", "INVALID_PARAMS"
        )

    try:
        address = normalize_acceptor_pubkey(parts[1])
    except RuleOfferShapeError as exc:
        return api_response.error_response(
            _CMD, f"Invalid address: {exc}", "INVALID_PARAMS"
        )

    role = parts[2].lower() if len(parts) > 2 else "all"
    if role not in ("in", "out", "all"):
        return api_response.error_response(
            _CMD, "Role filter must be one of: in, out, all.", "INVALID_PARAMS"
        )

    database = getattr(container, "db", db) or db
    try:
        rows = database.load_rule_offers()
        clauses = database.load_rule_clauses()
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read rule offers: {exc}", "INTERNAL_ERROR"
        )

    incoming, outgoing = [], []
    for row in rows:
        entry = {
            "lifecycle": "chain",
            "offer_id": row["offer_id"],
            "offerer_pubkey": row["offerer_pubkey"],
            "recipient_pubkey": row["recipient_pubkey"],
            "expire_at_height": row["expire_at_height"],
            "status": row["status"],
        }
        entry.update(_preview(row.get("rule_text", "")))
        # Resolved rows keep only the consensus-bound id, so offerer/recipient
        # can be blank; those are reported under neither direction.
        if (row.get("recipient_pubkey") or "").lower() == address:
            incoming.append(entry)
        elif (row.get("offerer_pubkey") or "").lower() == address:
            outgoing.append(entry)

    own = [
        clause for clause in clauses
        if (clause.get("acceptor_pubkey") or "").lower() == address
    ]
    accepted = [
        {
            "target_stream": clause["target_stream"],
            "clause_body": clause["clause_body"],
        }
        for clause in own
        if not tau_defs.is_authority_index(int(clause["target_stream"]))
        and not tau_defs.is_setting_index(int(clause["target_stream"]))
        and tau_defs.policy_part(int(clause["target_stream"]))
        in (None, tau_defs.DEFAULT_POLICY_PART)
    ]
    registered = {int(c["target_stream"]): c["clause_body"] for c in own}

    def delay_of(chain, level):
        text = registered.get(tau_defs.escape_delay_index(chain, level))
        if text is None:
            default = tau_defs.default_escape_delay(level)
            return tau_defs.ESCAPE_NEVER if default is None else default
        return text if text == tau_defs.ESCAPE_NEVER else int(text)

    policy_parts = sorted(
        (
            {"part": tau_defs.policy_part(int(c["target_stream"])),
             "body": c["clause_body"],
             "escape_blocks": delay_of(
                 tau_defs.policy_part(int(c["target_stream"])), 0)}
            for c in own
            if tau_defs.policy_part(int(c["target_stream"])) is not None
        ),
        key=lambda entry: entry["part"],
    )
    authority_rules = sorted(
        (
            {"chain": slot[0], "level": slot[1], "body": c["clause_body"],
             "escape_blocks": delay_of(*slot)}
            for c in own
            if (slot := tau_defs.authority_slot(int(c["target_stream"]))) is not None
        ),
        key=lambda rule: (rule["chain"], rule["level"]),
    )

    data = {
        "address": address,
        "pending_incoming": sum(1 for e in incoming if e["status"] == STATUS_OFFERED),
        "accepted_clauses": accepted,
        "policy_parts": policy_parts,
        "authority_rules": authority_rules,
        "supported_target_streams": sorted(ALLOWED_TARGET_STREAMS),
        "mempool": _mempool_offers(address),
    }
    if role in ("in", "all"):
        data["incoming"] = incoming
    if role in ("out", "all"):
        data["outgoing"] = outgoing

    return api_response.success_response(_CMD, data)
