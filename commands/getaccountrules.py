"""What rules are in force for an account (issue #42).

Answers the wallet's question -- "what is actually protecting me right
now?" -- from engine-produced state only, per apply path:

* Registry half: the account's accepted clauses, its open
  rule-change requests, and the clause-registry root -- at the height
  asked, served from the per-block registry snapshots the commit path
  records (db.registry_snapshots, chain_state.
  _record_registry_snapshot). Recording is per block, so
  `registry_height` is the asked height itself when recording is
  intact; a newest snapshot older than the asked height is a
  recording gap, answered not_recorded below, never the older state
  relabelled. `registry_at_requested_height` says whether the half
  describes the asked height. A historical height no
  snapshot can serve (recorded before this feature) answers
  `registry_status: not_recorded` with empty lists rather than
  substituting today's tip registry. Only a tip read (no height, or
  the tip height) may fall back to the persisted tip tables -- the
  same source `getruleoffers` reads -- when no snapshot exists yet,
  and it is labelled with the tip height it describes.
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
newest shared-spec snapshot at or before it (snapshots are recorded
only on change, so that IS the state at the height) and the registry
snapshot recorded at that height; a height whose registry snapshot
is missing is answered `not_recorded`, never reconstructed from
submitted text or relabelled from an older snapshot.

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

During a rebuild, the view answers the last committed head, the
same head main serves while a state rebuild replays: canonicality
is resolved by walking back from the persisted canonical head, so
snapshot/feed/registry rows a replay is re-recording for blocks
that are not canonical yet (a fork being rebuilt towards) are
skipped, rows for the canonical chain are re-recorded with the
same content under the same block hash, and the registry tip
fallback reads the persisted tip tables plus the committed
lifecycle manager's root -- never the half-replayed live state. A
shadow rebuild (chain_state.rebuild_shadow_from_journal) writes no
rows and installs its shadow only after the replay completes, so
the answer during it is the persisted snapshot answer from before
it started, labelled with its height as usual.

Fault and bound behaviour, stated plainly. The recorders are
best-effort (a failed write is logged, never blocks commit), so
reads must not present a missing record as a complete answer:

* Registry: a snapshot is recorded for every committed block, so a
  historical height whose newest snapshot is older than the height
  asked is a recording gap (that block's write failed): the half
  answers `registry_status: not_recorded` with empty lists, never
  the older state relabelled as the asked height's. A tip read
  whose snapshot is stale falls back to the persisted tip tables,
  labelled with the tip height.
* Ledger: if any canonical snapshot block at or before the served
  height has no recorded feed rows (db.ledger_feed_gaps -- the
  feed write failed, or a restarted shadow snapshotted a block
  whose feeds this node never recorded), `unit_status` is withheld
  (`null`) with `unit_status_status: incomplete` and the gap
  heights named; the snapshot text itself is still served. A
  complete ledger reads `unit_status_status: recorded`.

* Deadline: ONE wall-clock budget (db.LEDGER_READ_DEADLINE_SECONDS,
  from the start of the request) is shared by every history-scaling
  phase: the registry/spec getters' canonicality walks, the
  feed-gap scan (one combined query), the ledger row load and the
  recompute. On expiry the affected half is withheld and labelled
  `deadline_exceeded` -- registry half empty, or the whole answer
  when the spec snapshot itself could not be resolved in budget,
  or `unit_status` null with the snapshot text still served when
  expiry lands in the gap scan / recompute. What the deadline
  cannot interrupt, stated precisely: the individual SQLite
  queries (candidate-metadata fetchalls over small hash/height
  rows, the gap scan's combined query, the ledger row load,
  single-row payload loads, the tip-table fallback loads) and
  the answer shaping after the reads; the deadline is checked immediately after each query
  phase and periodically inside every walk/recompute loop, so an
  overrun is bounded by one such query or loop interval, not by
  the history length.
* Request rate: the command is in server.py's expensive RPC tier
  (`_EXPENSIVE_COMMANDS`), so per connection it draws on the
  expensive bucket (burst 2, refill 0.5/s) as well as the general
  bucket (burst 10, refill 5/s), and at most 2 expensive calls
  run inside handler.execute() at once across all connections
  (`_EXPENSIVE_RPC_CONCURRENCY`); excess is refused
  RATE_LIMITED / BUSY before the handler runs.
"""
import hashlib
import time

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


def _open_rule_changes(database, clauses, address, request_rows=None):
    """The account's open rule-change requests in one registry state.

    Rows come from the registry snapshot serving this answer (or, on a
    tip fallback, the same persisted request table `getapprovalrequests`
    reads). The judge is selected with upstream's `rule_change_judge`,
    fed by the clause rows of the same registry state, so the judge
    and the registry half describe the same height.
    """
    if request_rows is None:
        loader = getattr(database, "load_rule_change_requests", None)
        if loader is None:
            return []
        request_rows = loader() or []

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
    for row in request_rows:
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
    # One shared read budget for the whole request (see the module
    # docstring's deadline paragraph): every history-scaling phase
    # below receives this same absolute deadline.
    deadline = time.monotonic() + getattr(
        database, "LEDGER_READ_DEADLINE_SECONDS", 5.0)
    deadline_exc = getattr(database, "LedgerDeadlineExceeded", None)

    # --- registry half: the registry state at the height asked -------
    # Served from the per-block registry snapshots (review point 2).
    # A historical height with no snapshot is not_recorded -- never
    # today's tip registry relabelled. Only a tip read may fall back
    # to the persisted tip tables when no snapshot exists yet.
    tip_height = _registry_height(database)
    historical = height is not None and (
        tip_height is None or height < tip_height)
    registry_status = "recorded"
    registry_height = None
    registry_at_requested_height = False
    clauses_root = None
    request_rows = None
    clauses = []
    snap_registry = None
    getter = getattr(database, "get_registry_snapshot_at", None)
    if getter is not None:
        try:
            snap_registry = getter(height, deadline=deadline)
        except Exception as exc:
            if deadline_exc is not None and isinstance(exc, deadline_exc):
                # Withhold the registry half, labelled; the shared-
                # spec half is still attempted under the same budget.
                registry_status = "deadline_exceeded"
                request_rows = []
            else:
                return api_response.error_response(
                    _CMD, f"Failed to read registry snapshot: {exc}",
                    "INTERNAL_ERROR")
    # A snapshot older than the height asked is a recording gap,
    # not proof the registry was unchanged: recording is per block,
    # so intact recording always has a row at the asked height.
    # Historical gap -> not_recorded below; stale tip snapshot ->
    # the tip-table fallback (the tables are the current state).
    registry_gap = (
        snap_registry is not None
        and tip_height is not None
        and snap_registry["height"] < tip_height
        and (height is None or height <= tip_height)
        and snap_registry["height"] < (height if height is not None
                                       else tip_height))
    if registry_gap and historical:
        registry_status = "not_recorded"
        registry_height = snap_registry["height"]
        request_rows = []
        snap_registry = None
    elif registry_gap:
        snap_registry = None  # tip read: tip-table fallback below
    if snap_registry is not None:
        clauses = snap_registry["clauses"]
        request_rows = snap_registry["rule_change_requests"]
        clauses_root = snap_registry["rule_clauses_root"]
        registry_height = snap_registry["height"]
        # Recording is per block and no gap was detected, so this
        # snapshot IS the state at the asked height (for a tip read,
        # at the tip). A height above
        # the tip asks about a block that does not exist yet, so the
        # tip state is labelled as not-at-requested-height.
        registry_at_requested_height = height is None or (
            tip_height is not None and height <= tip_height)
    elif registry_status == "deadline_exceeded":
        pass  # withheld above; no tip-table fallback past the budget
    elif historical:
        if registry_status != "not_recorded":
            registry_status = "not_recorded"
            request_rows = []
    else:
        try:
            clauses = database.load_rule_clauses()
        except Exception as exc:
            return api_response.error_response(
                _CMD, f"Failed to read rule clauses: {exc}", "INTERNAL_ERROR"
            )
        registry_height = tip_height
        registry_at_requested_height = height is None or (
            tip_height is not None and height == tip_height)
        if chain_state is not None and hasattr(chain_state, "get_clauses_root"):
            try:
                clauses_root = chain_state.get_clauses_root()
            except Exception:
                clauses_root = None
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
        open_rule_changes = _open_rule_changes(
            database, clauses, address, request_rows)
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read rule changes: {exc}", "INTERNAL_ERROR"
        )

    # --- shared-spec half: the shadow snapshot --------------------------
    snap = None
    spec_deadline_exceeded = False
    try:
        snap = database.get_spec_snapshot_at(height, deadline=deadline)
    except Exception as exc:
        if deadline_exc is not None and isinstance(exc, deadline_exc):
            spec_deadline_exceeded = True
        else:
            return api_response.error_response(
                _CMD, f"Failed to read spec snapshot: {exc}",
                "INTERNAL_ERROR"
            )

    data = {
        "address": address,
        "registry": {
            "accepted_clauses": accepted,
            "authority_rules": authority_rules,
            "rule_change_guard": guard,
            "open_rule_changes": open_rule_changes,
            "registry_status": registry_status,
            "registry_height": registry_height,
            "registry_at_requested_height": registry_at_requested_height,
            "rule_clauses_root": clauses_root,
        },
    }
    if snap is None:
        # No snapshot can serve this height (or any height yet), or
        # resolving it exceeded the read budget: say so, in the
        # vocabulary gettxstatus already uses for pre-feature
        # transactions, instead of falling back to the submitted text.
        data["status"] = ("deadline_exceeded" if spec_deadline_exceeded
                          else "not_recorded")
        data["height"] = height
        data["snapshot"] = None
        data["shared_spec"] = None
        return api_response.success_response(_CMD, data)

    # --- survival ledger: this account's submitted units, at the same
    # height the snapshot serves. The registry half above is likewise
    # served at the asked height from db.registry_snapshots (review
    # point 2), labelled registry_at_requested_height. ---
    unit_status_status = "recorded"
    ledger_gaps = []
    gaps_getter = getattr(database, "ledger_feed_gaps", None)
    if gaps_getter is not None:
        try:
            ledger_gaps = gaps_getter(
                height=snap["height"], deadline=deadline) or []
        except Exception as exc:
            if deadline_exc is not None and isinstance(exc, deadline_exc):
                unit_status_status = "deadline_exceeded"
            else:
                return api_response.error_response(
                    _CMD, f"Failed to check survival ledger completeness: "
                    f"{exc}", "INTERNAL_ERROR")
    ledger = []
    if unit_status_status == "deadline_exceeded":
        pass  # gap scan ate the budget; withhold, text still served
    elif ledger_gaps:
        # A canonical snapshot block's feeds were never recorded:
        # the ledger would silently omit that block's units while
        # the snapshot text already reflects them. Withhold and
        # label instead of answering an incomplete ledger as
        # complete.
        unit_status_status = "incomplete"
    else:
        try:
            ledger = database.get_survival_ledger(
                height=snap["height"], account=address,
                deadline=deadline)
        except Exception as exc:
            if deadline_exc is not None and isinstance(exc, deadline_exc):
                unit_status_status = "deadline_exceeded"
                ledger = []
            else:
                return api_response.error_response(
                    _CMD, f"Failed to read survival ledger: {exc}",
                    "INTERNAL_ERROR"
                )
    unit_status = []
    for entry in ledger:
        item = {
            "unit": entry["unit"],
            "tx_hash": entry["tx_hash"],
            "block_height": entry["block_height"],
            "status": entry["status"],
            "effect": entry.get("effect", entry["status"]),
            "holds": bool(entry.get(
                "holds", entry["status"] in ("in_force", "no_change"))),
            "replaced_by": entry.get("replaced_by"),
        }
        if entry["surviving_fragment"] is not None:
            item["surviving_fragment"] = entry["surviving_fragment"]
        if entry["status"] not in ("in_force", "no_change"):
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
        # including ones no longer in the text above. Withheld
        # (null) and labelled when incomplete or over deadline --
        # never a partial ledger presented as complete.
        "unit_status": unit_status if unit_status_status == "recorded"
        else None,
        "unit_status_status": unit_status_status,
    }
    if ledger_gaps:
        data["shared_spec"]["unit_status_gap_heights"] = \
            ledger_gaps[:32]
        data["shared_spec"]["unit_status_gap_count"] = len(ledger_gaps)
    return api_response.success_response(_CMD, data)
