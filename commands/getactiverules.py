"""Return the rules currently registered for an account at the canonical tip.

This is deliberately separate from ``getruleoffers``.  Offers are a lifecycle
view (and may still be pending); this command is the wallet-facing answer to
"which rules are in force right now?" and reads the same persisted clause
registry used by admission.
"""
from __future__ import annotations

import api_response
import db
import tau_defs
from consensus.rule_offers import RuleOfferShapeError, normalize_acceptor_pubkey


_CMD = "getactiverules"


def _scope(target_stream: int) -> tuple[str, int | None]:
    if target_stream == tau_defs.USER_POLICY_STREAM_INDEX:
        return "outgoing_payments", None
    if tau_defs.is_authority_index(target_stream):
        return "rule_changes", tau_defs.authority_level(target_stream)
    return "other", None


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) != 2:
        return api_response.error_response(
            _CMD, f"Usage: {_CMD} <address>", "INVALID_PARAMS"
        )

    try:
        address = normalize_acceptor_pubkey(parts[1])
    except RuleOfferShapeError as exc:
        return api_response.error_response(_CMD, f"Invalid address: {exc}", "INVALID_PARAMS")

    database = getattr(container, "db", db) or db
    try:
        rows = database.load_rule_clauses()
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read active rules: {exc}", "INTERNAL_ERROR"
        )

    rules = []
    for row in rows:
        if (row.get("acceptor_pubkey") or "").lower() != address:
            continue
        target_stream = int(row["target_stream"])
        scope, authority_level = _scope(target_stream)
        body = row.get("clause_body") or ""
        rule = {
            "target_stream": target_stream,
            "clause_body": body,
            "rule_text": f"always ( {body} ).",
            "scope": scope,
        }
        if authority_level is not None:
            rule["authority_level"] = authority_level
        rules.append(rule)

    rules.sort(key=lambda item: item["target_stream"])
    head = {}
    try:
        canonical_head = database.get_canonical_head()
        if canonical_head:
            head = {
                "number": int(canonical_head.get("block_number", -1)),
                "hash": canonical_head.get("block_hash", ""),
            }
    except Exception:
        # The clause registry remains the authoritative answer; old/test DB
        # adapters may not expose canonical-head metadata.
        head = {}

    return api_response.success_response(_CMD, {
        "address": address,
        "rules": rules,
        "head": head,
    })
