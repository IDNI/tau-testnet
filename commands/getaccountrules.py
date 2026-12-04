"""What rules are in force for an account (issue #42).

Answers the wallet's question -- "what is actually protecting me right
now?" -- from engine-produced state only, per apply path:

* Registry half: the account's accepted clauses from the persisted
  rule-clause tables (the same source `getruleoffers` reads), its open
  rule-change requests from the persisted request table, plus the
  clause-registry root at the tip. The persisted registry tables are
  tip-only state, so this half is labeled with `registry_height` (the
  canonical head it describes) and `registry_at_requested_height`;
  the latter is false when a requested historical height is below that
  tip, rather than silently mixing today's registry with a historical
  shared spec.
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
newest shared-spec snapshot at or before it; a height the node has no
snapshot for is answered `not_recorded`, never reconstructed from
submitted text. That height does not rewind the registry half: its
`registry_height` label says which tip the registry rows describe.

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


def _registry_height(database):
    """Canonical head number the persisted registry tables describe."""
    getter = getattr(database, "get_chain_state_value", None)
    if getter is None:
        return None
    try:
        return int(getter("canonical_head_number", ""))
    except (TypeError, ValueError):
        return None


def _open_rule_changes(database, clauses, address):
    """The account's open rule-change requests at the registry tip.

    Rows come from the same persisted request table `getapprovalrequests`
    reads. The judge is selected with upstream's `rule_change_judge`, fed
    by the clause rows already loaded for this answer so the judge and
    the registry half describe the same tip.
    """
    loader = getattr(database, "load_rule_change_requests", None)
    if loader is None:
        return []

    from commands.getapprovalrequests import KIND_NAMES
    from consensus import sender_policy
    from consensus.approvals import STATUS_NAMES, STATUS_OPEN

    clause_map = {
        ((clause.get("acceptor_pubkey") or "").lower(),
         int(clause["target_stream"])): clause["clause_body"]
        for clause in clauses
    }

    def clause_for(sender, target_stream):
        return clause_map.get((sender.lower(), int(target_stream)))

    entries = []
    for row in loader() or []:
        if str(row.get("sender_pubkey", "")).lower() != address:
            continue
        status = int(row.get("status", 0))
        if status != STATUS_OPEN:
            continue
        kind = int(row["kind"])
        created = int(row.get("created_height", 0))
        choice = sender_policy.rule_change_judge(clause_for, address, kind)
        try:
            target_level = tau_defs.kind_target(kind)[0]
            escape_eligible = tau_defs.escape_eligible(kind)
        except ValueError:
            target_level = None
            escape_eligible = False
        entries.append({
            "request_id": row["request_id"],
            "kind": kind,
            "kind_name": KIND_NAMES.get(kind, "unknown"),
            "target_level": target_level,
            "judge_status": choice.status,
            "judge_level": (
                choice.level
                if choice.status == sender_policy.JUDGE_PRESENT else None
            ),
            "escape_eligible": escape_eligible,
            "escape_height": (
                created + tau_defs.RULE_CHANGE_DELAY_BLOCKS
                if escape_eligible else None
            ),
            "created_height": created,
            "expire_at_height": int(row.get("expire_at_height", 0)),
            "ready": bool(row.get("ready")),
            "status": STATUS_NAMES.get(status, "unknown"),
        })
    return entries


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
    # Authority chains (main c8ce172): authority entries are reported in
    # their own list, lowest level first, never as ordinary clauses. The
    # entry body field matches upstream `getruleoffers`.
    accepted = [
        {
            "target_stream": clause["target_stream"],
            "clause_body": clause["clause_body"],
        }
        for clause in own
        if not tau_defs.is_authority_index(int(clause["target_stream"]))
    ]
    authority_rules = sorted(
        (
            {
                "level": tau_defs.authority_level(int(c["target_stream"])),
                "body": c["clause_body"],
                "sha256": hashlib.sha256(
                    c["clause_body"].encode("utf-8")).hexdigest(),
            }
            for c in own
            if tau_defs.is_authority_index(int(c["target_stream"]))
        ),
        key=lambda entry: entry["level"],
    )
    guard = next(
        (e["body"] for e in authority_rules if e["level"] == 1),
        None,
    )
    try:
        open_rule_changes = _open_rule_changes(database, clauses, address)
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read rule changes: {exc}", "INTERNAL_ERROR"
        )
    registry_height = _registry_height(database)
    registry_at_requested_height = height is None or (
        registry_height is not None and height >= registry_height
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
            "open_rule_changes": open_rule_changes,
            "registry_height": registry_height,
            "registry_at_requested_height": registry_at_requested_height,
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
    # height the snapshot serves. The registry half remains tip state and
    # is labeled as such above when that differs from the snapshot. ---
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
            "effect": entry.get("effect", entry["status"]),
            "holds": bool(entry.get("holds", entry["status"] != "displaced")),
            "replaced_by": entry.get("replaced_by"),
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
