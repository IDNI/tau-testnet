"""Conflict status for a rule offer, so a recipient can decide before accepting.

ADVISORY AND NODE-LOCAL BY DESIGN. This never gates a transaction, for reasons
that are not stylistic:

  - it depends on process-local state (per-stream bitvector typing is
    process-global and sticky, and the shrink width derives from this node's own
    intern table), so two honest nodes can legitimately differ;
  - the engine build is explicitly unstable, so a verdict is not portable;
  - the cost is unbounded, and binding it to block validity would turn a heavy
    rule into a chain halt rather than a rejection.

The layers are ordered cheapest-first, and each states what it actually proves:

  L0 shape       one `always ( ... ).` unit writing one permitted stream
  L1 domains     does not write consensus-owned streams, read apply-mocked
                 inputs, or reference reserved inputs
  L2 collision   whether the acceptor ALREADY holds a clause on this stream
                 (accepting replaces it) and who else holds one
  L3 widths      the same stream declared at two bitvector widths, compared
                 statically so the live interpreter's typing is never touched
  L4 compile     the clause builds as `always ( body ).` in the policy worker
                 of the "conflict" pool, which no transaction uses: `conflict`
                 for a failure from the clause text, `unknown` for an engine
                 limit, by the same rule as the `retry` of L5
  L5 unsat       tau-lang's `unsat_core` on the same spec in the same pool:
                 `clean` for an empty core, `conflict` with the clashing
                 conjuncts, `unknown` for no verdict, a lost or timed-out
                 worker or a busy gate

Each clause is evaluated on its own for its owner, so clauses of different
accounts never conflict -- which is what makes L2 a decidable question rather
than a guess.
"""
import logging
import re
import threading
import time
from typing import NamedTuple

import api_response
import chain_state
import config
import db
import tau_defs
from consensus import sender_policy
from tau_speculation import WorkerLost, WorkerTimeout
from consensus.rule_offers import (
    ALLOWED_TARGET_STREAMS,
    RuleOfferShapeError,
    normalize_offer_rule_text,
    strip_clause_comments,
)

logger = logging.getLogger(__name__)

_CMD = "getruleconflict"

# One compile and unsat core at a time. This is an unauthenticated read RPC that
# spawns worker work, so without a gate it is an amplifier.
_COMPILE_GATE = threading.Semaphore(1)

# The check retires its worker at its end and can leave stream widths in it
# before that, so it runs in its own pool and never in the admission worker.
_POOL = "conflict"

# Cache keyed on everything the report actually depends on -- the offer, its
# status, the application rules, and the clause registry -- so repeated polling
# of an unchanged chain is free while any relevant change invalidates it.
# Keying on the application rules alone is not enough: a rejection changes an
# offer's status without touching them, and a clause can be registered on a
# stream the caller has not yet looked at.
_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 64
# The key does not hold the cause of a retry, so a report with a retry layer is
# not cached. A worker timeout is kept for a short time, so that repeated calls
# for one slow offer do not hold the compile gate again and again.
_TIMEOUT_REPORT_SECONDS = 300
_now = time.monotonic

_RETRY_TIMEOUT = "timeout"
_RETRY_OTHER = "other"


class _Entry(NamedTuple):
    data: dict
    expires: float | None


_WIDTH_RE = re.compile(r"\b([io])([0-9]{1,10})\s*\[[^\]]*\]\s*:\s*bv\[\s*([0-9]{1,3})\s*\]")

VERDICT_CLEAN = "clean"
VERDICT_WARN = "warn"
VERDICT_CONFLICT = "conflict"


def _stream_widths(text: str) -> dict:
    """Declared bitvector width per stream, from comment-stripped text."""
    widths: dict = {}
    for kind, index, width in _WIDTH_RE.findall(strip_clause_comments(text or "")):
        widths.setdefault(f"{kind}{index}", set()).add(int(width))
    return widths


def _layer(name, status, detail=None, *, retry=False, **extra):
    """`retry` marks a layer with no verdict that a later call can change."""
    entry = {"layer": name, "status": status}
    if detail:
        entry["detail"] = detail
    if retry:
        entry["retry"] = True
    entry.update(extra)
    return entry


def _cache_get(key):
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if entry is None:
            return None
        if entry.expires is not None and _now() >= entry.expires:
            del _CACHE[key]
            return None
        return entry.data


def _cache_put(key, value, *, seconds=None):
    """`seconds` is None for a report that holds until the key changes."""
    expires = None if seconds is None else _now() + seconds
    with _CACHE_LOCK:
        if len(_CACHE) >= _CACHE_MAX:
            _CACHE.clear()
        _CACHE[key] = _Entry(value, expires)


def _retry_cause(exc) -> str:
    return _RETRY_TIMEOUT if isinstance(exc, WorkerTimeout) else _RETRY_OTHER


def _compile_layer(body, timeout, layers, escalate, retry_causes) -> bool | None:
    """Append the compile layer; return whether the clause builds, or None
    when the worker gave no answer."""
    try:
        from tau_native import strip_ansi

        result = sender_policy.clause_build(body, pool=_POOL, timeout=timeout)
    except (Exception, WorkerLost) as exc:  # noqa: BLE001
        logger.warning("Conflict-check compile failed", exc_info=True)
        layers.append(_layer("compile", "unknown", str(exc), retry=True))
        retry_causes.add(_retry_cause(exc))
        escalate(VERDICT_WARN)
        return None
    if result.ok:
        layers.append(_layer("compile", "ok"))
    elif result.retry:
        layers.append(_layer(
            "compile", "unknown",
            strip_ansi(result.error) or "The engine gave no verdict.", retry=True,
        ))
        retry_causes.add(_RETRY_OTHER)
        escalate(VERDICT_WARN)
    else:
        layers.append(_layer("compile", "conflict", strip_ansi(result.error)))
        escalate(VERDICT_CONFLICT)
    return bool(result.ok)


def _unrealizable_layer(body, builds, timeout, layers, escalate, retry_causes) -> None:
    """Append the unrealizable layer: `clean` only on an empty core.

    A clause that does not build still gets a core: the core names the
    conjuncts that make it fail. With no compile answer, the cause of the
    compile layer holds for this layer too."""
    if builds is None:
        layers.append(_layer(
            "unrealizable", "unknown",
            "The policy worker gave no compile answer, so no core was computed.",
            retry=True,
        ))
        escalate(VERDICT_WARN)
        return
    try:
        result = sender_policy.clause_unsat_core(
            body, pool=_POOL, timeout=timeout
        )
    except (Exception, WorkerLost) as exc:  # noqa: BLE001
        logger.warning("Conflict-check unsat core failed", exc_info=True)
        layers.append(_layer("unrealizable", "unknown", str(exc), retry=True))
        retry_causes.add(_retry_cause(exc))
        escalate(VERDICT_WARN)
        return
    warnings = list(result.warnings)
    warned = "; ".join(warnings)
    if result.core is None:
        from tau_native import strip_ansi

        layers.append(_layer(
            "unrealizable", "unknown",
            strip_ansi(result.error) or "The engine gave no verdict.",
            retry=result.retry,
        ))
        if result.retry:
            retry_causes.add(_RETRY_OTHER)
        escalate(VERDICT_WARN)
    elif result.core:
        detail = ("These conjuncts of the clause cannot hold together: "
                  + "; ".join(result.core))
        # A sub-check with no verdict can keep a conjunct in the core.
        note = ("The engine gave a warning, so the core may not be minimal: "
                + warned) if warnings else None
        layers.append(_layer(
            "unrealizable", "conflict",
            f"{detail}. {note}" if note else detail,
            core=list(result.core), warnings=warnings,
        ))
        escalate(VERDICT_CONFLICT)
    else:
        detail = None if builds else (
            "The engine found no clashing conjuncts, so the compile error "
            "has another cause.")
        note = ("The engine gave a warning on the check of the whole clause: "
                + warned) if warnings else None
        detail = " ".join(t for t in (detail, note) if t) or None
        layers.append(_layer("unrealizable", "clean", detail, warnings=warnings))


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) < 2:
        return api_response.error_response(
            _CMD, f"Usage: {_CMD} <offer_id>", "INVALID_PARAMS"
        )

    offer_id = parts[1].strip().lower()
    try:
        if len(bytes.fromhex(offer_id)) != 32:
            raise ValueError
    except ValueError:
        return api_response.error_response(
            _CMD, "offer_id must be 32 bytes (64 hex chars).", "INVALID_PARAMS"
        )

    database = getattr(container, "db", db) or db
    try:
        rows = database.load_rule_offers()
        registry = [
            c for c in database.load_rule_clauses()
            if not tau_defs.is_authority_index(int(c.get("target_stream", -1)))
            and not tau_defs.is_setting_index(int(c.get("target_stream", -1)))
        ]
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Failed to read rule offers: {exc}", "INTERNAL_ERROR"
        )

    offer = next((r for r in rows if (r.get("offer_id") or "").lower() == offer_id), None)
    if offer is None:
        return api_response.error_response(
            _CMD, f"Unknown offer {offer_id[:16]}.", "OFFER_UNKNOWN"
        )

    acceptor = (offer.get("recipient_pubkey") or "").lower()
    rule_text = offer.get("rule_text") or ""
    app_rules = chain_state.get_committed_rules_state() or ""

    import hashlib

    registry_fingerprint = repr(sorted(
        (
            (c.get("acceptor_pubkey") or "").lower(),
            int(c.get("target_stream", -1)),
            c.get("clause_body") or "",
        )
        for c in registry
    ))
    cache_key = (
        offer_id,
        offer.get("status"),
        hashlib.sha256(app_rules.encode("utf-8")).hexdigest(),
        hashlib.sha256(registry_fingerprint.encode("utf-8")).hexdigest(),
    )
    cached = _cache_get(cache_key)
    if cached is not None:
        return api_response.success_response(_CMD, cached)

    layers = []
    retry_causes = set()
    verdict = VERDICT_CLEAN

    def escalate(level):
        nonlocal verdict
        order = {VERDICT_CLEAN: 0, VERDICT_WARN: 1, VERDICT_CONFLICT: 2}
        if order[level] > order[verdict]:
            verdict = level

    # --- L0 shape ---------------------------------------------------------
    body = None
    target_stream = None
    try:
        body, target_stream = normalize_offer_rule_text(rule_text)
        layers.append(_layer("shape", "ok", target_stream=target_stream))
    except RuleOfferShapeError as exc:
        layers.append(_layer("shape", "conflict", str(exc)))
        escalate(VERDICT_CONFLICT)

    # --- L1 reserved domains ---------------------------------------------
    if body is not None:
        from consensus.admission import _screen_clause_domains

        domain_error = _screen_clause_domains(body)
        if domain_error:
            layers.append(_layer("reserved_domains", "conflict", domain_error))
            escalate(VERDICT_CONFLICT)
        else:
            layers.append(_layer("reserved_domains", "ok"))

    # --- L2 registry collision -------------------------------------------
    if target_stream is not None:
        existing_own = next(
            (c["clause_body"] for c in registry
             if (c.get("acceptor_pubkey") or "").lower() == acceptor
             and int(c.get("target_stream", -1)) == target_stream),
            None,
        )
        others = sorted(
            (c.get("acceptor_pubkey") or "").lower() for c in registry
            if int(c.get("target_stream", -1)) == target_stream
            and (c.get("acceptor_pubkey") or "").lower() != acceptor
        )
        if existing_own is not None and existing_own != body:
            layers.append(_layer(
                "registry_collision", "warn",
                f"You already have a clause on o{target_stream}; accepting "
                "REPLACES it. There is no separate retraction.",
                existing_clause=existing_own,
                other_acceptors=others,
            ))
            escalate(VERDICT_WARN)
        elif existing_own is not None:
            layers.append(_layer(
                "registry_collision", "ok",
                "This is already your active clause on this stream.",
                other_acceptors=others,
            ))
        else:
            layers.append(_layer(
                "registry_collision", "ok",
                other_acceptors=others,
            ))
        other_parts = sorted(
            part for part in (
                tau_defs.policy_part(int(c.get("target_stream", -1)))
                for c in registry
                if (c.get("acceptor_pubkey") or "").lower() == acceptor
            )
            if part is not None and part != tau_defs.DEFAULT_POLICY_PART
        )
        if other_parts:
            layer = layers[-1]
            sentence = (
                "Accepting replaces policy part 1 only; the other parts stay "
                "in force and a transfer must pass every part."
            )
            layer["detail"] = (
                f"{layer['detail']} {sentence}" if layer.get("detail") else sentence)
            layer["other_parts"] = other_parts

    # --- L3 bitvector widths ---------------------------------------------
    # Static comparison only: probing the engine would permanently type streams
    # in the live interpreter, which serves consensus.
    if body is not None:
        offered_widths = _stream_widths(body)
        live_widths = _stream_widths(app_rules)
        clashes = []
        for stream, widths in offered_widths.items():
            if len(widths) > 1:
                clashes.append({"stream": stream, "offered": sorted(widths)})
                continue
            live = live_widths.get(stream)
            if live and widths and not (widths & live):
                clashes.append({
                    "stream": stream,
                    "offered": sorted(widths),
                    "existing": sorted(live),
                })
        if clashes:
            layers.append(_layer(
                "bv_widths", "conflict",
                "The same stream is declared at incompatible bitvector widths; "
                "the engine drops such a rule.",
                findings=clashes,
            ))
            escalate(VERDICT_CONFLICT)
        else:
            layers.append(_layer("bv_widths", "ok"))

    # --- L4 does the clause build, L5 unrealizable core ------------------
    if body is None or target_stream is None:
        layers.append(_layer(
            "unrealizable", "unknown", "The offer has no clause to check.",
        ))
        escalate(VERDICT_WARN)
    elif not _COMPILE_GATE.acquire(blocking=False):
        busy = "Another conflict check is compiling; retry shortly."
        layers.append(_layer("compile", "unknown", busy, retry=True))
        layers.append(_layer("unrealizable", "unknown", busy, retry=True))
        retry_causes.add(_RETRY_OTHER)
        escalate(VERDICT_WARN)
    else:
        try:
            timeout = min(getattr(config, "COMM_TIMEOUT", 60) or 60, 30)
            builds = _compile_layer(body, timeout, layers, escalate, retry_causes)
            _unrealizable_layer(body, builds, timeout, layers, escalate, retry_causes)
        finally:
            # A check with no core call keeps its worker and the stream widths
            # of its build, so each path ends the check with no worker.
            try:
                sender_policy.retire_evaluator(_POOL)
            except (Exception, WorkerLost):  # noqa: BLE001
                logger.warning("Conflict-check worker retire failed", exc_info=True)
            finally:
                _COMPILE_GATE.release()

    data = {
        "offer_id": offer_id,
        "acceptor_pubkey": acceptor,
        "target_stream": target_stream,
        "status": offer.get("status"),
        "verdict": verdict,
        "advisory": True,
        "layers": layers,
        "supported_target_streams": sorted(ALLOWED_TARGET_STREAMS),
    }
    if not any(layer.get("retry") for layer in layers):
        _cache_put(cache_key, data)
    elif retry_causes == {_RETRY_TIMEOUT}:
        _cache_put(cache_key, data, seconds=_TIMEOUT_REPORT_SECONDS)
    return api_response.success_response(_CMD, data)
