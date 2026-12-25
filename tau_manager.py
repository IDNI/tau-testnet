import contextlib
import logging
import os
import threading
import time

import config
import tau_defs
import utils
from errors import (
    TauCommunicationError,
    TauEngineCrash,
    TauSpecIntegrationError,
    TauSpecRejected,
)
import tau_native
import tau_shrink
import tau_evaluator_state
import tau_io_logger

logger = logging.getLogger(__name__)

COLOR_CYAN = "\033[96m"
COLOR_GREEN = "\033[92m"
COLOR_RESET = "\033[0m"

_RULE_INPUT = tau_defs.stream("rule_update")
_RULE_ACK = tau_defs.stream("rule_ack")
_AMOUNT = tau_defs.stream("transfer.amount").index
_BALANCE = tau_defs.stream("transfer.balance").index
_SENDER = tau_defs.stream("transfer.sender").index
_RECIPIENT = tau_defs.stream("transfer.recipient").index
_SETTLED = tau_defs.stream("settled").index
_FUNDS_OK = tau_defs.stream("funds_ok").index
_DISTINCT_OK = tau_defs.stream("distinct_ok").index
_NONZERO_OK = tau_defs.stream("nonzero_ok").index


def _print_tau_send(label: str, payload: str) -> None:
    if label and label.startswith("source=unknown"):
        return
    print(f"{COLOR_CYAN}[TAU SEND] {label}{COLOR_RESET}", flush=True)
    if payload:
        for line in str(payload).splitlines():
            print(f"{COLOR_GREEN}{line}{COLOR_RESET}", flush=True)
    else:
        print(f"{COLOR_GREEN}<empty>{COLOR_RESET}", flush=True)

    # Optional disk logging (best-effort)
    try:
        prefix = f"SEND {label} >>>"
        if "source=unknown" not in prefix:
            tau_io_logger.append_to_debug_file(config.COMM_DEBUG_PATH, prefix, str(payload or ""))
    except Exception:
        pass


def _print_tau_dispatch(
    *,
    source: str,
    rule_text: str | None = None,
    input_stream_values: dict[int | str, str | list[str]] | None = None,
    target_output_stream_index: int | None = None,
) -> None:
    target_suffix = "" if target_output_stream_index is None else (
        f" -> {tau_defs.numbered_name(target_output_stream_index, 'out')}")
    if rule_text is not None:
        _print_tau_send(f"source={source}{target_suffix} {_RULE_INPUT.engine_name}", rule_text)
    if input_stream_values:
        for stream_name, raw_value in input_stream_values.items():
            name = (tau_defs.numbered_name(stream_name, "in")
                    if str(stream_name).isdigit() else stream_name)
            label = f"source={source}{target_suffix} {name}"
            if isinstance(raw_value, (list, tuple)):
                for idx, value in enumerate(raw_value):
                    _print_tau_send(f"{label}[{idx}]", str(value))
            else:
                _print_tau_send(label, str(raw_value))

# --- Rule sanitation -----------------------------------------------------------
DEFAULT_RULE_BV_WIDTH = 64
import re
_BV_TYPE_RE = re.compile(r":\s*bv(?!\s*\[)")
_ADDRESS_LITERAL_BV384_RE = re.compile(
    r"(\{\s*#x[0-9a-fA-F]{96}\s*\})\s*:\s*bv\s*\[\s*384\s*\]"
)

def normalize_rule_bitvector_sizes(rule_text: str, default_width: int = DEFAULT_RULE_BV_WIDTH) -> str:
    """
    Normalize Tau rule text so that any bitvector type annotation `:bv` or
    `:bv[<n>]` becomes `:bv[<default_width>]`.
    """
    if not rule_text:
        return rule_text

    sentinel = ":__TAU_KEEP_BV384_ADDR__"
    protected = _ADDRESS_LITERAL_BV384_RE.sub(r"\1" + sentinel, rule_text)

    normalized, replacements = _BV_TYPE_RE.subn(f":bv[{int(default_width)}]", protected)
    if replacements:
        logger.debug(
            "normalize_rule_bitvector_sizes: rewrote %s ':bv' annotations to ':bv[%s]'",
            replacements,
            default_width,
        )
    return normalized.replace(sentinel, ":bv[384]")

# --- Global State ---
# Guards the `tau_direct_interface` global itself (rebinding it during
# restart/shutdown). NOT a comm lock: `kill_tau_process` holds it across a full
# TauInterface construction, so serializing evaluations on it would let a hung
# evaluation block engine recovery.
tau_process_lock = threading.Lock()
# Serializes every evaluation against the live interpreter. REENTRANT: callers
# (consensus/engine.py) already wrap multi-output evaluations in this lock to get
# a wider atomic region, and the rule-exec path can re-enter the comm helpers
# underneath it -- a plain Lock would self-deadlock there.
tau_comm_lock = threading.RLock()
tau_ready = threading.Event()
tau_process_ready = threading.Event()
restart_in_progress = threading.Event()
server_should_stop = threading.Event()
# Set when the in-process interpreter holds rules that memory does not describe.
# Only a restart of the node clears it.
inprocess_out_of_service = threading.Event()
_OUT_OF_SERVICE = "the in-process interpreter is out of service; restart the node"


def inprocess_ready() -> bool:
    """True when the in-process interpreter may answer."""
    return tau_ready.is_set() and not inprocess_out_of_service.is_set()

tau_test_mode = False
_rules_handler = None
_state_restore_callback = None
last_known_tau_spec: str | None = None
tau_direct_interface: tau_native.TauInterface | None = None

# Eval-only shrink state. `last_known_tau_spec` is always the CANONICAL
# full-width spec (the only thing persisted). `_current_prepared_spec` holds the
# canonical/runtime split for the spec currently loaded in the interpreter, and
# `_runtime_shrunk_streams` is the set of input stream indices whose runtime
# values must be shrunk to match the loaded (shrunk) rule. These are updated
# only AFTER a successful interpreter update, under `tau_comm_lock`.
_current_prepared_spec: "tau_shrink.PreparedTauSpec | None" = None
_runtime_shrunk_streams: frozenset = frozenset()
# W2: the full state model. `_runtime_shrunk_streams` stays as a derived view for
# existing callers; this carries what that set cannot -- per-stream canonical vs
# runtime width, encoding kind, mapping identity, PROCESS type commitments (which
# outlive the rules that created them and survive an interface replacement), the
# interface generation and an execution revision.
_evaluator_state = tau_evaluator_state.EvaluatorState()


_last_revision_receipt = None


def get_last_revision_receipt():
    """What the engine did with the most recent revision, or None.

    W6: the apply path used to infer acceptance from a formatted output string,
    which cannot tell a genuine no-op from a rule the engine never routed.
    """
    return _last_revision_receipt


def get_evaluator_state() -> "tau_evaluator_state.EvaluatorState":
    return _evaluator_state


def reset_evaluator_state() -> None:
    """Drop ALL evaluator state, including process type commitments.

    Only honest when the native process really is gone (a fresh process, or a
    test). Never call it to imitate a rollback inside a live process: the engine
    does not forget a width just because our bookkeeping did.
    """
    global _evaluator_state, _runtime_shrunk_streams, _current_prepared_spec
    _evaluator_state = tau_evaluator_state.EvaluatorState()
    _runtime_shrunk_streams = frozenset()
    _current_prepared_spec = None


# Watchdog monitors in-flight Tau communication; limit is config.COMM_TIMEOUT (TAU_COMM_TIMEOUT).
WATCHDOG_COMM_TIMEOUT_NAME = "comm_timeout"
WATCHDOG_COMM_CONFIG_KEY = "COMM_TIMEOUT"
WATCHDOG_COMM_ENV_VAR = "TAU_COMM_TIMEOUT"


def _write_status(start=True, source: str | None = None):
    try:
        import json
        status_file = os.path.join(config.DATA_DIR, "tau_status.json")
        data = {
            "pid": os.getpid(),
            "db_path": config.STRING_DB_PATH,
            "last_start_time": time.time() if start else None,
        }
        if start:
            data["watchdog_timeout_name"] = WATCHDOG_COMM_TIMEOUT_NAME
            data["watchdog_timeout_seconds"] = config.COMM_TIMEOUT
            data["watchdog_config_key"] = WATCHDOG_COMM_CONFIG_KEY
            data["watchdog_env_var"] = WATCHDOG_COMM_ENV_VAR
            if source:
                data["comm_source"] = source
        with open(status_file, "w") as f:
            json.dump(data, f)
    except Exception as e:
        logger.error("Failed to write watchdog status file: %s", e)


def set_rules_handler(handler):
    global _rules_handler
    _rules_handler = handler


def set_state_restore_callback(handler):
    global _state_restore_callback
    _state_restore_callback = handler


def is_force_test_enabled() -> bool:
    requested = os.environ.get("TAU_FORCE_TEST", "0") == "1"
    if not requested:
        return False

    runtime_env = getattr(getattr(config, "settings", None), "env", None) or os.environ.get("TAU_ENV", "development")
    if runtime_env == "test":
        return True

    logger.error(
        "Ignoring TAU_FORCE_TEST outside TAU_ENV=test (current env: %s).",
        runtime_env,
    )
    return False


def _preprocess_rule_for_tau(rule_text: str | None) -> str | None:
    """Return the CANONICAL full-width normalized rule text (never shrunk).

    This is the authoritative form that gets persisted and hashed. Shrinking is
    layered on top by `_prepare_rule_for_tau`.
    """
    if rule_text is None:
        return None
    if tau_direct_interface and hasattr(tau_direct_interface, "preprocess_spec_text"):
        return tau_direct_interface.preprocess_spec_text(rule_text)
    text = str(rule_text).replace('\n', ' ')
    if text.lstrip().startswith("always"):
        text = normalize_rule_bitvector_sizes(text)
    return text


def _assert_representation_compatible(prepared) -> None:
    """Refuse any representation this process cannot type.

    Applies to EVERY preparation exit, including the whole-rule fallbacks: a
    fallback widens every stream it touches, not just the one whose optimization
    was refused, and the engine commits a stream's width on the first accepted
    revision and never re-types it. Checking only the stream that caused the
    fallback would let the others through.
    """
    runtime_shrunk = frozenset(_runtime_shrunk_streams)
    wide = frozenset(getattr(prepared, "wide_streams_unshrunk", ()) or ())
    # The engine types a bare reference with no width source from the shrunk
    # width, while the inputs of its equality partners stay full width.
    untyped = tau_shrink.untyped_input_streams(
        getattr(prepared, "canonical_text", "") or ""
    ) & runtime_shrunk
    conflict = (wide & runtime_shrunk) | untyped
    conflict |= _evaluator_state.conflicts(
        prepared, width=tau_shrink.current_shrink_width()
    )
    if conflict:
        # The author can fix an untyped reference, so give that fix first.
        hint = f"{tau_shrink.untyped_shrunk_stream_error(untyped)} " if untyped else ""
        raise tau_shrink.ShrinkTypeConflict(
            hint
            + "rule references "
            + ", ".join(tau_defs.numbered_name(i, "in") for i in sorted(conflict))
            + " at a width this process has already committed differently; no "
            "representation of it can be typed here. A fresh process rebuilds "
            "from the canonical full-width state."
        )


def _prepare_rule_for_tau(rule_text: str | None) -> "tau_shrink.PreparedTauSpec | None":
    """Canonical/runtime split for a rule. canonical_text is persisted; the
    interpreter is fed runtime_text.

    W3: this layer -- not tau_shrink, which stays stateless about the live
    interpreter -- owns the compatibility decision. Falling back to full width is
    the right answer at process start and a guaranteed engine error once the
    stream is typed: the engine commits a stream's width on the first ACCEPTED
    revision that mentions it and never re-types it, so a wide occurrence of an
    already-shrunk stream cannot be dispatched in either form.
    """
    canonical = _preprocess_rule_for_tau(rule_text)
    if canonical is None:
        return None
    prepared = tau_shrink.prepare_rule(canonical)
    _assert_representation_compatible(prepared)
    return prepared


def get_canonical_spec() -> str | None:
    """The full-width spec safe to persist/hash. NEVER the interpreter's
    (possibly shrunk) `get_current_spec()`."""
    return last_known_tau_spec


def _normalize_tau_input_value(value: str | None) -> str | None:
    if value is None:
        return None
    if tau_direct_interface and hasattr(tau_direct_interface, "_normalize_assignment_value"):
        return tau_direct_interface._normalize_assignment_value(value)
    text = str(value).replace('\n', ' ').strip()
    if not text or text.startswith(("#x", "#b", "{")):
        return text
    if re.fullmatch(r"[0-9a-fA-F]+", text) and any(ch in "abcdefABCDEF" for ch in text):
        return f"#x{text}"
    return text


class AmbiguousStreamKey(ValueError):
    """Two input-stream keys in one request resolve to the same stream index."""


def normalize_stream_key(key):
    """Canonical input-stream index for a request key, or None if it is not one.

    W4: `"i12"` and `12` must resolve identically. The manager used to do a bare
    `int(k)`, so a string key like `"i12"` silently skipped value encoding while
    the native adapter happily accepted it. Leading-zero spellings are ambiguous
    and are rejected rather than normalised.
    """
    if isinstance(key, bool):
        return None
    if isinstance(key, int):
        return key if key >= 0 else None
    if not isinstance(key, str):
        return None
    text = key.strip()
    row = tau_defs.input_stream(text)
    if row is not None:
        return row.index
    if text[:1].lower() == "i":
        text = text[1:]
    if not text.isdigit():
        return None
    if len(text) > 1 and text[0] == "0":
        return None
    return int(text)


def _resolve_stream_keys(input_stream_values):
    """Map each request key to its stream index, rejecting duplicate aliases.

    Runs BEFORE any merge of user-supplied and host-owned inputs, so a user key
    can never override a consensus field just because two layers spell the same
    stream differently.
    """
    resolved = {}
    seen = {}
    for key in input_stream_values:
        idx = normalize_stream_key(key)
        resolved[key] = idx
        if idx is None:
            continue
        if idx in seen and seen[idx] != key:
            raise AmbiguousStreamKey(
                f"input keys {seen[idx]!r} and {key!r} both name stream "
                f"{tau_defs.numbered_name(idx, 'in')}"
            )
        seen[idx] = key
    return resolved


def _collect_i0_prepared(input_stream_values):
    """Prepare any rule(s) supplied via the i0 input stream (rare), ONCE.

    W5: `_normalize_inputs` used to prepare the same text a second time. A probe
    made the first preparation narrow and the second fall back, so the wrapper
    dispatched wide text while committing narrow bookkeeping. The preparation is
    now cached per (key, position) and the normaliser reuses it, so the bytes that
    are validated are the bytes that are dispatched.

    Returns (preps, by_slot) -- the ordered list, and the cache the normaliser
    reads.
    """
    preps = []
    by_slot = {}
    if not input_stream_values:
        return preps, by_slot
    key_index = _resolve_stream_keys(input_stream_values)
    for k, v in input_stream_values.items():
        if key_index.get(k) != _RULE_INPUT.index:
            continue
        items = v if isinstance(v, (list, tuple)) else [v]
        for pos, p in enumerate(items):
            prep = _prepare_rule_for_tau(str(p).replace('\n', ' '))
            if prep is not None:
                preps.append(prep)
                by_slot[(k, pos)] = prep
    return preps, by_slot


def _normalize_inputs(input_stream_values, effective_shrunk: frozenset, i0_prepared=None):
    """Normalize every stream value, encoding allowlisted address streams.

    May raise tau_shrink.ShrinkUnavailable if a value that MUST shrink (its index
    is in effective_shrunk) cannot be interned -- the caller fails closed -- or
    AmbiguousStreamKey if two keys name the same stream."""
    if not input_stream_values:
        return None

    key_index = _resolve_stream_keys(input_stream_values)
    cache = i0_prepared or {}

    def _one(k, p, pos=0):
        idx = key_index.get(k)
        p_str = str(p).replace('\n', ' ')
        # The rule stream is i0, identified by its KEY. Never by sniffing the
        # value for a leading "always": dispatch comes from the typed input
        # contract, not from the first word of a user-supplied string.
        if idx == _RULE_INPUT.index:
            prep = cache.get((k, pos))
            if prep is None:                    # no cache supplied (direct callers)
                prep = _prepare_rule_for_tau(p_str)
            return (prep.runtime_text if prep else p_str) or ""
        base = _normalize_tau_input_value(p_str) or ""
        if idx is not None:
            base = tau_shrink.shrink_stream_value(base, idx, effective_shrunk)
        return base

    normalized = {}
    for k, v in input_stream_values.items():
        if isinstance(v, (list, tuple)):
            normalized[k] = [_one(k, p, pos) for pos, p in enumerate(v)]
        else:
            normalized[k] = _one(k, v)
    return normalized


def _commit_runtime_spec(prepared, *, accumulate: bool = False) -> None:
    """Commit the runtime shrink state (which input streams to shrink) for a
    successfully-loaded spec. MUST be called under tau_comm_lock, AFTER the
    interpreter update succeeds. Does NOT touch last_known_tau_spec: that stays
    the full COMPOSED interpreter spec (see communicate_with_tau), which
    createblock save/restore and persistence both depend on.

    `accumulate`: incremental i0 rule applications each carry only THEIR OWN
    shrunk streams, but the live interpreter accumulates every applied rule via
    the u-stream. Replacing the set per call makes it reflect only the LAST rule
    -- so e.g. after replaying builtins [insufficient, src==dest(i3/i4 bv[384]),
    zero, echo] the set ends up empty (the echo rule shrinks nothing), and a
    later transfer feeds a raw `{ #x.. }:bv[384]` the engine rejects. Union so
    the set tracks the composed spec. (restore_full_tau_spec replaces, since it
    rebuilds from a complete spec / re-pins explicitly.)"""
    global _current_prepared_spec, _runtime_shrunk_streams
    _current_prepared_spec = prepared
    try:
        _evaluator_state.apply_prepared(prepared, width=tau_shrink.current_shrink_width())
        _evaluator_state.advance()
    except ValueError as exc:
        # The engine never re-types a stream in-process; a disagreement here means
        # our bookkeeping and the interpreter have diverged.
        logger.error("tau_manager: evaluator state rejected a commitment: %s", exc)
        _evaluator_state.mark_unusable(str(exc))
    if accumulate:
        _runtime_shrunk_streams = frozenset(_runtime_shrunk_streams) | frozenset(prepared.shrunk_streams)
    else:
        _runtime_shrunk_streams = prepared.shrunk_streams


def _union_runtime_shrunk_streams(streams) -> None:
    """Fold additional shrunk-stream indices into the committed set (under
    tau_comm_lock). Used when several rules are applied in one call."""
    global _runtime_shrunk_streams
    _runtime_shrunk_streams = frozenset(_runtime_shrunk_streams) | frozenset(streams)


def _handle_width_overflow(exc: "tau_shrink.ShrinkWidthOverflow"):
    """A newly-interned address overflowed the current process shrink width. The
    width cannot grow in-process (the native engine's per-stream bv typing is
    sticky), so re-exec the process: a fresh process picks the wider of the width
    for the intern table and the width that holds the overflowing id. The
    in-flight tx/block was NOT committed, so nothing is lost; it is re-processed
    after restart. Tests set TAU_NO_WIDTH_REEXEC=1 (or run in tau_test_mode) to
    observe the exception instead of replacing the process."""
    import sys
    if _width_reexec_disabled():
        raise exc
    required = getattr(exc, "required_id", None)
    if required is not None:
        width = max(tau_shrink.width_for_count(required),
                    tau_shrink.min_width_from_env())
        os.environ[tau_shrink.MIN_WIDTH_ENV] = str(width)
    logger.warning(
        "tau_shrink: %s -- re-exec to grow the shrink bv width (sticky per-stream "
        "typing cannot widen in-process).", exc
    )
    os.execv(sys.executable, [sys.executable] + sys.argv)


@contextlib.contextmanager
def reexec_on_width_overflow():
    """Send a ShrinkWidthOverflow to the re-exec, never to a fallback or a plain stream."""
    try:
        yield
    except tau_shrink.ShrinkWidthOverflow as exc:
        _handle_width_overflow(exc)


def _width_reexec_disabled() -> bool:
    return tau_test_mode or os.environ.get("TAU_NO_WIDTH_REEXEC") == "1"


#: Seconds a deferred width re-exec waits for the transport that owes an answer.
WIDTH_REEXEC_GRACE = 2.0
_deferred_width_overflow = None
_deferred_width_timer = None
_deferred_width_owners = 0
_deferred_width_lock = threading.Lock()
_width_reexec_claim = threading.local()


def defer_width_reexec(exc: "tau_shrink.ShrinkWidthOverflow") -> None:
    """Re-exec for a width step after each client that hit it has its answer.

    The request in this thread owns a claim. Its transport gives the claim back
    after the send, and the last owner runs the re-exec. The timer runs it when
    an owner never gives its claim back.
    """
    global _deferred_width_overflow, _deferred_width_timer, _deferred_width_owners
    if _width_reexec_disabled():
        logger.warning("tau_shrink: %s -- the width re-exec is disabled.", exc)
        return
    with _deferred_width_lock:
        joined = not getattr(_width_reexec_claim, "owed", False)
        if joined:
            _width_reexec_claim.owed = True
            _deferred_width_owners += 1
        if _deferred_width_overflow is None:
            _deferred_width_overflow = exc
        elif not joined:
            return
        # A new owner gets the full grace for its own answer.
        if _deferred_width_timer is not None:
            _deferred_width_timer.cancel()
        timer = threading.Timer(WIDTH_REEXEC_GRACE, lambda: _run_deferred(timer))
        timer.daemon = True
        _deferred_width_timer = timer
        timer.start()


def clear_width_reexec_claim() -> None:
    _width_reexec_claim.owed = False


def take_width_reexec_claim() -> bool:
    """Whether a request in this thread deferred a re-exec. Clears the claim."""
    owed = getattr(_width_reexec_claim, "owed", False)
    _width_reexec_claim.owed = False
    return owed


def give_back_width_reexec_claim() -> None:
    """A transport sent the answer of its owning request, or failed to send it."""
    global _deferred_width_owners
    with _deferred_width_lock:
        _deferred_width_owners = max(0, _deferred_width_owners - 1)
        last = _deferred_width_owners == 0
    if last:
        run_deferred_width_reexec()


def run_deferred_width_reexec() -> None:
    _run_deferred(None)


def _run_deferred(expected_timer) -> None:
    global _deferred_width_overflow, _deferred_width_timer, _deferred_width_owners
    with _deferred_width_lock:
        # A timer that a new owner replaced can still fire. It must not re-exec.
        if expected_timer is not None and expected_timer is not _deferred_width_timer:
            return
        exc, _deferred_width_overflow = _deferred_width_overflow, None
        if _deferred_width_timer is not None:
            _deferred_width_timer.cancel()
            _deferred_width_timer = None
        _deferred_width_owners = 0
    if exc is not None:
        _handle_width_overflow(exc)


def reset_deferred_width_reexec() -> None:
    """Tests: forget a deferred re-exec and stop its timer, without the re-exec."""
    global _deferred_width_overflow, _deferred_width_timer, _deferred_width_owners
    with _deferred_width_lock:
        if _deferred_width_timer is not None:
            _deferred_width_timer.cancel()
            _deferred_width_timer = None
        _deferred_width_overflow = None
        _deferred_width_owners = 0
    clear_width_reexec_claim()


def _set_unless_stopped(event: threading.Event) -> None:
    # request_shutdown() sets the flag before it clears the event, so one of the two clears it.
    event.set()
    if server_should_stop.is_set():
        event.clear()


def start_and_manage_tau_process():
    global tau_ready, tau_process_ready, server_should_stop, tau_process_lock, tau_test_mode, restart_in_progress
    global tau_direct_interface, last_known_tau_spec

    if server_should_stop.is_set():
        logger.info("Server shutdown requested before the Tau manager started.")
        return

    tau_ready.clear()
    tau_process_ready.clear()
    restart_in_progress.clear()
    tau_test_mode = False
    last_known_tau_spec = None

    if is_force_test_enabled():
        logger.warning("TAU_FORCE_TEST enabled. Running in TEST MODE without Tau Engine.")
        tau_test_mode = True
        _set_unless_stopped(tau_process_ready)
        _set_unless_stopped(tau_ready)
        while not server_should_stop.is_set():
            time.sleep(0.05)
        logger.info("Server shutdown requested, Tau manager exiting.")
        return

    logger.info("Direct Bindings Mode Enabled. Initializing Tau Native Interface...")
    try:
        tau_direct_interface = tau_native.TauInterface(config.TAU_PROGRAM_FILE)
        # request_shutdown() sets the flag before it drops the interface, so one of the two drops it.
        if server_should_stop.is_set():
            tau_direct_interface = None
            logger.info("Server shutdown requested, Tau manager exiting (during init).")
            return
        logger.info("Tau Native Interface initialized successfully.")
        # Pick the smallest shrink width for this process from the current intern
        # table. Sticky per-stream typing means it is fixed until the next re-exec.
        tau_shrink.set_shrink_width_from_db()
        _set_unless_stopped(tau_process_ready)

        if _state_restore_callback:
            try:
                logger.info("Invoking state restore callback (Direct Mode)...")
                _state_restore_callback()
                logger.info("State restore callback completed successfully.")
            except Exception as e:
                # Fail closed. A restore that did not complete leaves an
                # interpreter that describes some other state; publishing
                # readiness for it is how a node answers for a chain it never
                # loaded. Readiness stays down and startup reports it.
                logger.critical("State restore callback failed in Direct Mode: %s", e)
                while not server_should_stop.is_set():
                    time.sleep(0.05)
                return

        _set_unless_stopped(tau_ready)
        
        while not server_should_stop.is_set():
            time.sleep(1)
            
        logger.info("Server shutdown requested, Tau manager exiting (Direct Mode).")
    except Exception as e:
        # Fail closed. This used to switch the node into MOCK mode and publish
        # readiness -- a production node with a broken native binding went on
        # accepting transactions against fabricated Tau verdicts. Mock execution
        # is only ever the explicitly requested test configuration.
        logger.critical(f"Failed to initialize Tau Native Interface: {e}")
        while not server_should_stop.is_set():
            time.sleep(0.05)
        logger.info("Server shutdown requested, Tau manager exiting (native init failed).")
        return


def start_manager_thread() -> threading.Thread:
    """Start the manager thread. Clear the stop flag here, before the start,
    so that a request_shutdown() right after this call is not lost."""
    server_should_stop.clear()
    thread = threading.Thread(
        target=start_and_manage_tau_process,
        name="tau-manager (start_and_manage_tau_process)",
        daemon=True,
    )
    thread.start()
    return thread


def communicate_with_tau(
    rule_text: str | None = None,
    target_output_stream_index: int = _RULE_ACK.index,
    input_stream_values: dict[int | str, str | list[str]] | None = None,
    source: str = "unknown",
    apply_rules_update: bool = True,
    wait_for_ready: bool = True,
):
    global tau_ready, tau_comm_lock, last_known_tau_spec, tau_direct_interface

    if inprocess_out_of_service.is_set():
        raise TauEngineCrash(_OUT_OF_SERVICE)
    total_wait_time = 0.0
    while wait_for_ready:
        wait_step = config.CLIENT_WAIT_TIMEOUT * 2
        if not tau_ready.wait(timeout=wait_step):
            total_wait_time += wait_step
            logger.warning("communicate_with_tau: Timeout waiting for Tau readiness (total wait: %.1fs). Retrying...", total_wait_time)
            
            if total_wait_time > config.PROCESS_TIMEOUT + 60:
                 msg = f"Timed out ({total_wait_time}s) waiting for Tau to become ready."
                 filepath = tau_io_logger.dump_crash_log("TauEngineCrash", msg)
                 raise TauEngineCrash(msg)

            if server_should_stop.is_set():
                raise TauEngineCrash("Server is stopping.")
            continue
        break

    try:
        tau_comm_lock.acquire()
    except Exception as e:
        raise TauCommunicationError("Failed to acquire communication lock")

    _write_status(start=True, source=source)
    try:
        if tau_test_mode:
            if target_output_stream_index == _RULE_ACK.index:
                return tau_defs.ACK_RULE_PROCESSED
            elif target_output_stream_index == _SETTLED:
                if input_stream_values and _AMOUNT in input_stream_values:
                    v = input_stream_values[_AMOUNT]
                    if isinstance(v, (list, tuple)) and v:
                        return v[0]
                    return v
                return tau_defs.TRANSACTION_VALIDATION_SUCCESS
            elif target_output_stream_index == _FUNDS_OK:
                # Balance check: i1=amount, i2=balance
                try:
                    amt = int((input_stream_values or {}).get(_AMOUNT, 0))
                    bal = int((input_stream_values or {}).get(_BALANCE, 0))
                    return "1" if amt <= bal else "0"
                except Exception:
                    return "0"
            elif target_output_stream_index == _DISTINCT_OK:
                # Address inequality check: i3=from, i4=to
                try:
                    src = str((input_stream_values or {}).get(_SENDER, ""))
                    dst = str((input_stream_values or {}).get(_RECIPIENT, ""))
                    return "0" if src == dst else "1"
                except Exception:
                    return "0"
            elif target_output_stream_index == _NONZERO_OK:
                # Non-zero amount check: i1=amount
                try:
                    amt = int((input_stream_values or {}).get(_AMOUNT, 0))
                    return "0" if amt == 0 else "1"
                except Exception:
                    return "0"
            return tau_defs.TAU_VALUE_ZERO

        if not tau_direct_interface:
             msg = "Direct Tau Interface used but not initialized."
             filepath = tau_io_logger.dump_crash_log("TauEngineCrash", msg)
             raise TauEngineCrash(msg)

        # A receipt describes ONE call; never let a previous one answer for this
        # one if this call raises before recording its own.
        global _last_revision_receipt
        _last_revision_receipt = None

        # --- Shrink: canonical (persisted) vs runtime (interpreter) split ---
        prepared = None
        if rule_text is not None:
            prepared = _prepare_rule_for_tau(rule_text)
            if prepared is not None:
                rule_text = prepared.runtime_text  # feed the interpreter the shrunk form

        i0_stream_preps, i0_by_slot = _collect_i0_prepared(input_stream_values)

        # Effective shrink set for THIS evaluation: a spec update redefines it,
        # otherwise use the committed runtime set.
        if prepared is not None:
            # Union with the already-committed set: a rule update accumulates into
            # the live interpreter, so its shrunk streams add to (not replace) the
            # streams already shrunk by previously-applied rules.
            effective_shrunk = set(prepared.shrunk_streams) | set(_runtime_shrunk_streams)
        else:
            effective_shrunk = set(_runtime_shrunk_streams)
        for p in i0_stream_preps:
            effective_shrunk |= set(p.shrunk_streams)
        effective_shrunk = frozenset(effective_shrunk)

        try:
            normalized_inputs = _normalize_inputs(
                input_stream_values, effective_shrunk, i0_prepared=i0_by_slot
            )
        except tau_shrink.ShrinkUnavailable as exc:
            # A stream value that must shrink could not be interned while a shrunk
            # convention is active. Abort rather than feed a mixed-width wrong verdict.
            raise TauCommunicationError(
                f"Shrink unavailable for stream value: {exc}", last_state=last_known_tau_spec
            )

        try:
            _print_tau_dispatch(
                source=source,
                rule_text=rule_text,
                input_stream_values=normalized_inputs or input_stream_values,
                target_output_stream_index=target_output_stream_index,
            )
            output_val = tau_direct_interface.communicate(
                rule_text=rule_text,
                target_output_stream_index=target_output_stream_index,
                input_stream_values=normalized_inputs or input_stream_values,
                source=source,
                apply_rules_update=apply_rules_update,
                # W9: if we rewrote the author's text, an engine type/parse
                # refusal is OUR integration failure, not an invalid rule.
                node_generated=bool(
                    (prepared is not None and prepared.shrink_enabled)
                    or any(p.shrink_enabled for p in i0_stream_preps)
                ),
            )
        except (TauSpecRejected, TauSpecIntegrationError):
            # W9: typed, deterministic verdicts about the INPUT. Flattening these
            # into TauCommunicationError erased the only signal that said whose
            # fault the failure was.
            raise
        except Exception as ex:
            raise TauCommunicationError(f"Direct Tau communication failed: {ex}", last_state=last_known_tau_spec)

        # Optional disk logging of the response (best-effort)
        try:
            prefix = (f"RECV source={source} <<< "
                      f"{tau_defs.numbered_name(target_output_stream_index, 'out')}")
            if "source=unknown" not in prefix:
                tau_io_logger.append_to_debug_file(
                    config.COMM_DEBUG_PATH,
                    prefix,
                    str(output_val or ""),
                )
        except Exception:
            pass

        _last_revision_receipt = getattr(
            tau_direct_interface, "last_revision_receipt", None
        )

        # Commit runtime shrink state (shrunk-stream set) AFTER a successful
        # interpreter update.
        spec_for_commit = i0_stream_preps[-1] if i0_stream_preps else prepared
        if spec_for_commit is not None:
            # Incremental rule application: accumulate shrunk streams (union) so the
            # set tracks the composed interpreter, not just the last rule applied.
            _commit_runtime_spec(spec_for_commit, accumulate=True)
            if len(i0_stream_preps) > 1:
                # Several rules arrived on i0 this call; fold in every rule's set.
                extra = set()
                for p in i0_stream_preps:
                    extra |= set(p.shrunk_streams)
                _union_runtime_shrunk_streams(extra)

        # last_known_tau_spec is kept ONLY as a debug/error-state aid. It is the
        # interpreter's composed (possibly shrunk) spec and is NEVER hashed or
        # persisted -- the authoritative application-rules state is the canonical
        # raw accumulation in chain_state (fed below), so consensus is width-independent.
        try:
            if hasattr(tau_direct_interface, "get_current_spec"):
                last_known_tau_spec = tau_direct_interface.get_current_spec() or last_known_tau_spec
        except Exception:
            pass

        # Persist the CANONICAL full-width rule text (append to the raw accumulation).
        # Only application-rule updates (target o0, apply_rules_update=True); consensus
        # rules are tracked separately via "\n".join(rule_revisions).
        if apply_rules_update and target_output_stream_index == _RULE_ACK.index and _rules_handler and spec_for_commit is not None:
            try:
                _rules_handler(spec_for_commit.canonical_text)
            except Exception as e:
                logger.error("Failed to save updated spec: %s", e)

        try:
            output_val = tau_shrink.expand_output_value(output_val, target_output_stream_index)
        except Exception:
            pass

        try:
            return utils.normalize_tau_atoms(str(output_val))
        except Exception:
            return output_val

    except tau_shrink.ShrinkWidthOverflow as wexc:
        _handle_width_overflow(wexc)  # re-execs (or re-raises in test mode)
    finally:
        _write_status(start=False)
        tau_comm_lock.release()


def communicate_with_tau_multi(
    input_stream_values: dict[int | str, str | list[str]] | None = None,
    source: str = "unknown",
    apply_rules_update: bool = True,
    wait_for_ready: bool = True,
) -> dict[int, str]:
    global tau_direct_interface, tau_test_mode

    if inprocess_out_of_service.is_set():
        raise TauEngineCrash(_OUT_OF_SERVICE)
    if tau_test_mode:
        result = {}
        if input_stream_values:
            stream_queues = {}
            for raw_idx, raw_value in input_stream_values.items():
                try:
                    idx = int(raw_idx)
                except (TypeError, ValueError):
                    continue
                if isinstance(raw_value, (list, tuple)):
                    stream_queues[idx] = raw_value[0] if raw_value else "0"
                else:
                    stream_queues[idx] = str(raw_value)
            if 1 in stream_queues:
                result[1] = stream_queues[1]
            else:
                result[1] = tau_defs.TRANSACTION_VALIDATION_SUCCESS
        else:
            result[1] = tau_defs.TRANSACTION_VALIDATION_SUCCESS
        # Consensus verify in stake mode reads o6/o7 from this dict; default
        # them to "valid/eligible" in test mode like the single-target shim does.
        result.setdefault(6, "1")
        result.setdefault(7, "1")
        return result

    if not tau_direct_interface:
        msg = "Direct Tau Interface used but not initialized."
        filepath = tau_io_logger.dump_crash_log("TauEngineCrash", msg)
        raise TauEngineCrash(msg)

    # Serialize on tau_comm_lock like the single-output path. This used to be
    # deliberately lock-free because the lock was non-reentrant and this path can
    # be entered while it is already held (consensus/engine.py wraps its calls;
    # the rule-exec path in apply_block nests) -- tau_comm_lock is now an RLock,
    # so nesting is safe and the admission path (commands/sendtx.py) no longer
    # races the block producer inside the native engine. Two threads in
    # `tau.step` at once corrupt each other's StdOutCapture fd-1 redirect
    # ("[Errno 9] Bad file descriptor" -> valid txs rejected, sender sequence
    # then drifts) and interleave inputs into the one stateful interpreter.
    # Acquire BEFORE _write_status so queueing time is not charged to the
    # watchdog's in-flight comm window (config.COMM_TIMEOUT).
    tau_comm_lock.acquire()
    _write_status(start=True, source=source)
    try:
        i0_stream_preps, i0_by_slot = _collect_i0_prepared(input_stream_values)
        effective_shrunk = set(_runtime_shrunk_streams)
        for p in i0_stream_preps:
            effective_shrunk |= set(p.shrunk_streams)
        effective_shrunk = frozenset(effective_shrunk)

        try:
            normalized_inputs = _normalize_inputs(
                input_stream_values, effective_shrunk, i0_prepared=i0_by_slot
            )
        except tau_shrink.ShrinkUnavailable as exc:
            raise TauCommunicationError(
                f"Shrink unavailable for stream value: {exc}", last_state=last_known_tau_spec
            )

        try:
            _print_tau_dispatch(
                source=source,
                input_stream_values=normalized_inputs or input_stream_values,
            )
            result = tau_direct_interface.communicate_multi(
                rule_text=None,
                input_stream_values=normalized_inputs or input_stream_values,
                source=source,
                apply_rules_update=apply_rules_update,
            )
        except Exception as ex:
            raise TauCommunicationError(f"Direct Tau multi-output communication failed: {ex}", last_state=last_known_tau_spec)

        if i0_stream_preps:
            _commit_runtime_spec(i0_stream_preps[-1])
    except tau_shrink.ShrinkWidthOverflow as wexc:
        _handle_width_overflow(wexc)  # re-execs (or re-raises in test mode)
    finally:
        _write_status(start=False)
        tau_comm_lock.release()

    # Optional disk logging of the multi-response (best-effort)
    try:
        for idx, val in (result or {}).items():
            prefix = f"RECV source={source} <<< o{idx}"
            if "source=unknown" in prefix:
                continue
            tau_io_logger.append_to_debug_file(
                config.COMM_DEBUG_PATH,
                prefix,
                str(val or ""),
            )
    except Exception:
        pass

    normalized_result = {}
    for idx, val in result.items():
        try:
            expanded = tau_shrink.expand_output_value(val, idx)
        except Exception:
            expanded = val
        try:
            normalized_result[idx] = utils.normalize_tau_atoms(str(expanded))
        except Exception:
            normalized_result[idx] = str(expanded)
    return normalized_result


def reset_tau_state(rule_text: str, *, source: str = "unknown", apply_rules_update: bool = True) -> None:
    communicate_with_tau(
        rule_text=rule_text or "",
        target_output_stream_index=_RULE_ACK.index,
        source=source,
        apply_rules_update=apply_rules_update,
        wait_for_ready=True,
    )


def get_runtime_shrunk_streams() -> frozenset:
    """Snapshot of the input-stream indices currently shrunk in the live
    interpreter. Pair this with get_current_spec()/last_known_tau_spec whenever
    you snapshot+restore live Tau state, and pass it back to
    restore_full_tau_spec(runtime_shrunk_streams=...) so the shrunk-stream set is
    re-pinned to match the restored (already-shrunk) interpreter."""
    return frozenset(_runtime_shrunk_streams)


def restore_full_tau_spec(spec_text: str, *, runtime_shrunk_streams: "frozenset | None" = None) -> None:
    """
    Replace the direct-mode interpreter with a fully composed persisted spec.
    This is used at startup/recovery instead of sending the whole spec through i0.

    `runtime_shrunk_streams`: when the spec_text is the interpreter's already-shrunk
    runtime form (e.g. a get_current_spec() snapshot whose address streams are
    bv[W<MIN_SHRINK_WIDTH]), prepare_rule below re-classifies nothing and the
    commit would WIPE the shrunk-stream set -- leaving the bookkeeping out of sync
    with the restored interpreter, so a later transfer feeds a wide bv[384] literal
    the shrunk interpreter cannot parse (wrong verdict). Pass the pre-restore set
    (from get_runtime_shrunk_streams()) to re-pin it.
    """
    global tau_direct_interface, last_known_tau_spec, _runtime_shrunk_streams

    if tau_test_mode:
        last_known_tau_spec = spec_text or ""
        if runtime_shrunk_streams is not None:
            _runtime_shrunk_streams = frozenset(runtime_shrunk_streams)
        return

    if not tau_direct_interface:
        raise TauEngineCrash("Cannot restore Tau spec before direct interface initialization.")

    # `update_spec` is an engine entry (it rebuilds the interpreter), so it has to
    # be serialized against evaluations exactly like the comm paths -- otherwise a
    # concurrent admission evaluation both corrupts the fd-1 capture and reads a
    # half-replaced interpreter. Reentrant: callers may already hold the lock.
    with tau_comm_lock:
        # Feed the interpreter the shrunk runtime form (matching the i0 path) so
        # runtime stream values stay consistent post-recovery.
        canonical = tau_direct_interface.preprocess_spec_text(spec_text or "")
        # Do NOT re-pick the shrink width here: restores run mid-process while the
        # intern table grows, and the engine never re-types a stream it typed.
        # Widening is only safe via re-exec.
        prepared = tau_shrink.prepare_rule(canonical)
        # The restore path builds its own preparation, so it needs the same
        # gate: the engine's type commitments are process-global and survive
        # the interpreter rebuild this function performs.
        _assert_representation_compatible(prepared)
        _print_tau_send("restore_full_tau_spec update_spec", prepared.runtime_text)
        tau_direct_interface.update_spec(prepared.runtime_text)
        _commit_runtime_spec(prepared)
        if runtime_shrunk_streams is not None:
            # Re-pin the caller-supplied set: _commit_runtime_spec just set it from the
            # re-prepared (already-shrunk -> empty) spec, which is wrong here.
            _runtime_shrunk_streams = frozenset(runtime_shrunk_streams)
        try:
            last_known_tau_spec = tau_direct_interface.get_current_spec() or canonical
        except Exception:
            last_known_tau_spec = canonical
        # Full composed interpreter spec (== canonical when nothing is shrunk).
        last_known_tau_spec = tau_direct_interface.get_current_spec() or prepared.canonical_text


def get_tau_process_status():
    global tau_ready, tau_direct_interface
    if inprocess_out_of_service.is_set():
        return "Running, Out of Service (restart the node)"
    if tau_direct_interface:
        if tau_ready.is_set():
            return "Running and Ready"
        return "Running, Not Ready (Initializing)"
    return "Not Running"


def get_recent_stderr():
    return []


def request_shutdown():
    global tau_direct_interface, last_known_tau_spec
    logger.info("Shutdown requested.")
    server_should_stop.set()
    last_known_tau_spec = None
    tau_direct_interface = None
    with tau_process_lock:
        tau_direct_interface = None
        tau_ready.clear()
        tau_process_ready.clear()


def _note_interface_replaced(reason: str) -> None:
    """The interface object changed. W2: process type commitments are NOT cleared
    -- `kill_tau_process` builds another interface in the SAME process, and the
    engine's committed widths do not go away with the old object."""
    _evaluator_state.new_generation(reason)


def kill_tau_process():
    """Rebuild the interpreter after a failure.

    Deliberately does NOT take tau_comm_lock: an evaluation that hung inside the
    engine still holds it, and recovery must not queue behind it (the external
    watchdog SIGKILLs the process on COMM_TIMEOUT, but in-process callers --
    server.py's shutdown path -- would block). FD-1 safety across the concurrent
    interpreter construction comes from `tau_native._stdout_capture_lock`, whose
    critical section is one `tau.step` and therefore always short.
    """
    global tau_ready, tau_process_ready, tau_direct_interface, restart_in_progress
    logger.warning("Resetting direct Tau interface after failure.")
    tau_ready.clear()
    tau_process_ready.clear()
    with tau_process_lock:
        tau_direct_interface = None
    try:
        recovered_interface = tau_native.TauInterface(config.TAU_PROGRAM_FILE)
        with tau_process_lock:
            tau_direct_interface = recovered_interface
        # request_shutdown() sets the flag before it drops the interface, so one of the two drops it.
        if server_should_stop.is_set():
            with tau_process_lock:
                tau_direct_interface = None
            restart_in_progress.clear()
            logger.info("Shutdown requested, Tau interface rebuild dropped.")
            return
        _set_unless_stopped(tau_process_ready)
        if _state_restore_callback:
            _state_restore_callback()
        _set_unless_stopped(tau_ready)
        restart_in_progress.clear()
    except Exception as e:
        logger.error("Failed to recover direct Tau interface: %s", e)
        with tau_process_lock:
            tau_direct_interface = None


def parse_tau_output(output_val: str) -> int:
    """The int of a Tau output literal. Bad or empty text gives 0."""
    if not output_val:
        return 0
    val = output_val.strip()
    try:
        return tau_defs.decode_tau_int(val)
    except Exception:
        return 0


__all__ = [
    "communicate_with_tau",
    "communicate_with_tau_multi",
    "get_canonical_spec",
    "get_tau_process_status",
    "get_recent_stderr",
    "request_shutdown",
    "kill_tau_process",
    "parse_tau_output",
    "set_rules_handler",
    "set_state_restore_callback",
    "is_force_test_enabled",
    "start_and_manage_tau_process",
    "start_manager_thread",
    "reset_tau_state",
]
