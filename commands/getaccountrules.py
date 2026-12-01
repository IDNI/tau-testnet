"""What rules are in force for an account (issue #42).

Answers the wallet's question -- "what is actually protecting me right
now?" -- from engine-produced state only, per apply path:

* Registry half: the account's accepted clauses from the persisted
  rule-clause tables (the same source `getruleoffers` reads), plus the
  clause-registry root at the tip.
* Shared-spec half: the normalized spec from the node's shadow replay
  (consensus/shadow_spec.py), served from the persisted per-block
  snapshots (db.spec_snapshots) -- NEVER from the append-only accumulation
  that `gettaustate` returns (submitted text: a later unit can displace
  part of an earlier one while both stay in the text) and never from the
  live interpreter's composed spec (eval-only, possibly shrunk, and never
  hashed or persisted by design).

Every answer carries the snapshot it was derived from -- height, block
hash, shadow revision and sha256 of the normalized text -- so two nodes'
answers can be compared byte-for-byte. An optional height serves the
newest snapshot at or before it; a height the node has no snapshot for is
answered `not_recorded`, never reconstructed from submitted text.

The shared-spec half also carries `unit_status`: this account's
per-submitted-unit survival ledger (db.get_survival_ledger, recomputed
from the canonical shadow feeds at the served snapshot's height) -- each
unit the account submitted, whether it is still `in_force`, was
`partially_displaced` (with the surviving normalized fragment) or was
`displaced`, and the transaction that displaced it. Displaced units
appear here even though they are gone from the in-force text: that
absence, made explicit, is the answer to "is my rule still protecting
me?". Registry-routed units are never in the ledger -- they never enter
the shadow -- and stay reported in the registry half only.
"""
import hashlib

import api_response
import db
import tau_defs
from consensus.rule_offers import RuleOfferShapeError, normalize_acceptor_pubkey

_CMD = "getaccountrules"


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) not in (2, 3):
        return api_response.error_response(
            _CMD, f"Usage: {_CMD} <address> [height]", "INVALID_PARAMS"
        )

    try:
        address = normalize_acceptor_pubkey(parts[1])
    except RuleOfferShapeError as exc:
        return api_response.error_response(
            _CMD, f"Invalid address: {exc}", "INVALID_PARAMS"
        )

    height = None
    if len(parts) == 3:
        try:
            height = int(parts[2])
        except ValueError:
            return api_response.error_response(
                _CMD, "Height must be a non-negative integer.", "INVALID_PARAMS"
            )
        if height < 0:
            return api_response.error_response(
                _CMD, "Height must be a non-negative integer.", "INVALID_PARAMS"
            )

    database = getattr(container, "db", db) or db
    chain_state = getattr(container, "chain_state", None)

    # --- registry half: persisted clause tables, as in getruleoffers ---
    try:
        clauses = database.load_rule_clauses()
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read rule clauses: {exc}", "INTERNAL_ERROR"
        )
    own = [
        clause for clause in clauses
        if (clause.get("acceptor_pubkey") or "").lower() == address
    ]
    guard_index = tau_defs.RULE_CHANGE_GUARD_INDEX
    # Authority chains (main c8ce172): level L sits at guard_index - (L-1),
    # up to MAX_AUTHORITY_LEVELS levels. Authority entries are reported in
    # their own list, lowest level first, never as ordinary clauses.
    max_levels = getattr(tau_defs, "MAX_AUTHORITY_LEVELS", 4)

    def authority_level(index):
        level = guard_index - index + 1
        return level if 1 <= level <= max_levels else None

    accepted = [
        {
            "target_stream": clause["target_stream"],
            "clause_body": clause["clause_body"],
        }
        for clause in own
        if authority_level(int(clause["target_stream"])) is None
    ]
    authority_rules = sorted(
        (
            {
                "level": authority_level(int(c["target_stream"])),
                "clause_body": c["clause_body"],
                "sha256": hashlib.sha256(
                    c["clause_body"].encode("utf-8")).hexdigest(),
            }
            for c in own
            if authority_level(int(c["target_stream"])) is not None
        ),
        key=lambda entry: entry["level"],
    )
    guard = next(
        (e["clause_body"] for e in authority_rules if e["level"] == 1),
        None,
    )
    clauses_root = None
    if chain_state is not None and hasattr(chain_state, "get_clauses_root"):
        try:
            clauses_root = chain_state.get_clauses_root()
        except Exception:
            clauses_root = None

    # --- shared-spec half: the shadow snapshot --------------------------
    try:
        snap = database.get_spec_snapshot_at(height)
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read spec snapshot: {exc}", "INTERNAL_ERROR"
        )

    data = {
        "address": address,
        "registry": {
            "accepted_clauses": accepted,
            "authority_rules": authority_rules,
            "rule_change_guard": guard,
            "rule_clauses_root": clauses_root,
        },
    }
    if snap is None:
        # No snapshot can serve this height (or any height yet): say so,
        # in the vocabulary gettxstatus already uses for pre-feature
        # transactions, instead of falling back to the submitted text.
        data["status"] = "not_recorded"
        data["height"] = height
        data["snapshot"] = None
        data["shared_spec"] = None
        return api_response.success_response(_CMD, data)

    # --- survival ledger: this account's submitted units, at the same
    # height the snapshot serves, so the two halves of the answer always
    # describe the same chain state ---
    try:
        ledger = database.get_survival_ledger(
            height=snap["height"], account=address)
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read survival ledger: {exc}", "INTERNAL_ERROR"
        )
    unit_status = []
    for entry in ledger:
        item = {
            "unit": entry["unit"],
            "tx_hash": entry["tx_hash"],
            "block_height": entry["block_height"],
            "status": entry["status"],
        }
        if entry["surviving_fragment"] is not None:
            item["surviving_fragment"] = entry["surviving_fragment"]
        if entry["status"] != "in_force":
            item["displacer"] = {
                "tx_hash": entry["displacer_tx_hash"],
                "block_height": entry["displacer_block_height"],
            }
        unit_status.append(item)

    text = snap["normalized_text"] or ""
    data["status"] = "recorded"
    data["height"] = snap["height"]
    data["snapshot"] = {
        "height": snap["height"],
        "block_hash": snap["block_hash"],
        "shadow_revision": snap["shadow_revision"],
        "sha256": snap["sha256"],
    }
    data["shared_spec"] = {
        # The normalized spec the engine runs, from the shadow -- this is
        # the in-force text; the units are its top-level lines.
        "normalized_text": text,
        "units": [line for line in text.split("\n") if line.strip()],
        # The survival ledger for the units THIS account submitted,
        # including ones no longer in the text above.
        "unit_status": unit_status,
    }
    return api_response.success_response(_CMD, data)
