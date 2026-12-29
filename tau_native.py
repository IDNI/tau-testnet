import contextlib
import ctypes
import importlib.metadata
import json
import logging
import os
import re
import subprocess
import tempfile
import sys
import threading
import time
from collections import deque
from pathlib import Path

from errors import (
    TauEngineBug,
    TauEngineCrash,
    TauSpecIntegrationError,
    TauSpecRejected,
)
import tau_defs
import tau_engine_profile
import tau_io_logger

# Setup logging
logger = logging.getLogger(__name__)


def _step_io_debug_enabled() -> bool:
    """
    Per-step IO logging in communicate()/communicate_multi() (Input Key, Step
    Inputs, [MEM] tau.step, Step Outputs) is extremely verbose: each Tau step
    emits ~20 DEBUG lines, and the miner ticks roughly once per second. Gate
    those lines behind an opt-in env var so plain DEBUG level stays usable.

    Set TAU_DEBUG_STEP_IO=1 (or true/yes/on) to re-enable.
    """
    return os.environ.get("TAU_DEBUG_STEP_IO", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


# Global reference to the loaded tau module
tau = None

# ANSI color codes for debug output
COLOR_BLUE = "\033[94m"
COLOR_YELLOW = "\033[93m"
COLOR_GREEN = "\033[92m"
COLOR_MAGENTA = "\033[95m"
COLOR_RESET = "\033[0m"
_RULE_INPUT = tau_defs.stream("rule_update")
_RULE_ACK = tau_defs.stream("rule_ack")
_HEX_LITERAL_RE = re.compile(r"^[0-9a-fA-F]+$")

def get_memory_rss_mb() -> float:
    try:
        with open("/proc/self/statm") as f:
            pages = int(f.read().split()[1])
            page_size = os.sysconf("SC_PAGE_SIZE")
            return (pages * page_size) / (1024 * 1024)
    except Exception:
        return 0.0

# The engine file that a node hands to its workers, as _stamp() gives it.
_ENGINE_VARIABLE = "TAU_WORKER_ENGINE"
_engine_stamp: "str | None" = None
# An engine in PYTHONPATH hides the installed one, also after a new install.
_USE_THE_PIN = ("remove the folder of this engine from PYTHONPATH, if it is there, "
                "and run scripts/engine_venv.sh")


def engine_file(module) -> "str | None":
    """The extension file of an imported engine. The wheel has the extension
    inside the package `tau`, and a build folder has it as `tau` itself."""
    if hasattr(module, "__path__"):
        module = sys.modules.get("tau.tau", module)
    return getattr(module, "__file__", None)


def _stamp(path) -> str:
    try:
        stat = os.stat(path)
    except OSError as e:
        raise ImportError(f"Cannot read the file of the loaded Tau engine: {e}. Install the engine "
                          "again with scripts/engine_venv.sh, or build it again.") from e
    return f"{stat.st_size} {stat.st_mtime_ns} {os.path.realpath(path)}"


def worker_environment(env=None) -> dict:
    """The environment of a child process that must load the engine of this one."""
    env = dict(os.environ if env is None else env)
    if env.get("PYTHONPATH"):
        # A worker can start in another folder.
        env["PYTHONPATH"] = os.pathsep.join(
            os.path.abspath(p) for p in env["PYTHONPATH"].split(os.pathsep))
    if _engine_stamp:
        env[_ENGINE_VARIABLE] = _engine_stamp
    return env


def _import_tau_module():
    missing = (f"No Tau engine is installed for {sys.executable}. Run scripts/engine_venv.sh, "
               "or name the folder of a tau-lang build in PYTHONPATH.")
    try:
        import tau as module
    except ImportError as e:
        # Python does not see an extension file with the tag of another Python.
        files = [str(f) for folder in sys.path for pattern in ("tau.*.so", "tau/tau.*.so")
                 for f in Path(folder).glob(pattern)]
        if e.name == "tau" and isinstance(e, ModuleNotFoundError) and not files:
            raise ImportError(missing) from e
        raise ImportError(
            f"The Tau engine does not load: {e} (engine files: {', '.join(files) or 'none'}). "
            f"The engine is for another Python than {sys.version_info.major}.{sys.version_info.minor}, "
            f"or a system library is missing. Install the library, or {_USE_THE_PIN}.") from e
    if getattr(module, "__file__", None) is None:
        raise ImportError(missing)
    return module


def _check_worker_engine(stamp):
    """Another engine can give another verdict, so a worker must not use it."""
    expected = os.environ.get(_ENGINE_VARIABLE)
    if expected and expected != stamp:
        raise ImportError(f"The Tau engine {stamp} is not the engine of the node, which {_ENGINE_VARIABLE} "
                          f"names: {expected}. If this process is a worker, restart the node. If it is "
                          f"the node, remove {_ENGINE_VARIABLE} from its environment.")


def _loaded_cvc5_file() -> "str | None":
    try:
        with open("/proc/self/maps", encoding="utf-8", errors="replace") as f:
            for line in f:
                path = line.rstrip("\n").split(None, 5)[5:]
                if path and os.path.basename(path[0]).startswith("libcvc5.so"):
                    return path[0]
    except OSError:
        pass  # only Linux has this file
    return None


def _log_engine(module):
    version = "unknown"
    try:
        wheel = importlib.metadata.distribution("tau-nanobind")
        # A build in PYTHONPATH can hide the installed wheel.
        if os.path.samefile(wheel.locate_file("tau/__init__.py"), module.__file__):
            version = wheel.version
    except (ImportError, OSError):
        pass
    cvc5 = _loaded_cvc5_file()
    logger.info("Tau engine: version %s, file %s%s", version, engine_file(module),
                f", cvc5 {cvc5}" if cvc5 else "")


def _checked_tau_module(module):
    if not hasattr(module, "result"):
        raise ImportError(f"The Tau engine {engine_file(module)} is too old for this node: it has no "
                          f"tau.result. To use the pinned engine, {_USE_THE_PIN}.")
    init = module.init_report()
    if init.has_error:
        raise ImportError(f"native tau module failed to initialise: {report_errors(init)}")
    return module


def load_tau_module():
    """Import the engine that this Python finds: the installed wheel, or a build in PYTHONPATH."""
    global tau, _engine_stamp
    if tau is not None:
        return tau

    tau_engine_profile.prepare_environment()
    try:
        tau_module = _import_tau_module()
        stamp = _stamp(engine_file(tau_module))
        _check_worker_engine(stamp)
        _checked_tau_module(tau_module)
    except ImportError as e:
        logger.error("%s", e)
        raise
    _log_engine(tau_module)
    tau_engine_profile.apply(tau_module)
    tau = tau_module
    _engine_stamp = stamp
    return tau

# FD 1 is process-global, so StdOutCapture's save/redirect/restore cycle is a
# process-wide critical section: two threads inside it at once leak each other's
# pipe write end into the saved fd, which ends with stdout wired to a closed pipe
# ("[Errno 9] Bad file descriptor" out of the next native call) or a reader
# blocking forever on a pipe whose write end still lives on fd 1. Reentrant so a
# nested capture on the same thread (e.g. interpreter rebuild inside a step)
# still works. This is a safety net for engine entries that do NOT go through
# `tau_manager.tau_comm_lock` (interpreter construction, update_spec); the
# whole-call serialization that keeps the stateful interpreter coherent lives in
# tau_manager.
_stdout_capture_lock = threading.RLock()


class StdOutCapture:
    """
    Context manager to capture C-level stdout AND stderr output.
    Required because nanobind/C++ prints directly to file descriptors,
    bypassing sys.stdout / sys.stderr.

    Both fds matter: the native engine routes its `(Error)` diagnostics to
    fd 2, so a capture of fd 1 alone silently loses every engine error and
    makes the rule-validation gates no-ops. `output` is the concatenation of
    both streams so engine log output can be re-printed and logged.

    Backed by temp files rather than pipes: a pipe's ~64 KiB kernel buffer
    deadlocks the engine mid-call as soon as it prints a large normalized
    spec, because nothing drains the read end until __exit__.

    Mutually exclusive across threads: `__enter__` holds `_stdout_capture_lock`
    until `__exit__`. Only usable as a context manager -- the fd bookkeeping is
    set up in `__enter__`, not in `__init__`, so it stays inside the lock.
    """

    # (fd, attribute holding the captured text)
    _CAPTURED_FDS = ((1, "stdout_output"), (2, "stderr_output"))

    def __init__(self):
        # FD 1/2 are used directly because C++ std::cout / boost::log write to
        # them regardless of any sys.stdout redirection by pytest/CaptureIO.
        self._saved = {}   # fd -> dup'd original fd
        self._files = {}   # fd -> temp file object
        self.output = ""
        self.stdout_output = ""
        self.stderr_output = ""

        # Load C standard library for flushing
        try:
            self.libc = ctypes.CDLL(None)
        except Exception:
            self.libc = None

    def _flush_all(self):
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        if self.libc:
            self.libc.fflush(None)

    def __enter__(self):
        _stdout_capture_lock.acquire()
        try:
            self._flush_all()
            for fd, _attr in self._CAPTURED_FDS:
                tmp = tempfile.TemporaryFile(mode="w+b")
                self._files[fd] = tmp
                self._saved[fd] = os.dup(fd)
                os.dup2(tmp.fileno(), fd)
        except BaseException:
            # Never hold the lock if the redirect never took effect.
            self._restore_and_close()
            _stdout_capture_lock.release()
            raise
        return self

    def _restore_and_close(self):
        for fd, _attr in self._CAPTURED_FDS:
            saved = self._saved.pop(fd, None)
            if saved is not None:
                try:
                    os.dup2(saved, fd)
                except OSError:
                    pass
                try:
                    os.close(saved)
                except OSError:
                    pass
            tmp = self._files.pop(fd, None)
            if tmp is not None:
                try:
                    tmp.close()
                except OSError:
                    pass

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            self._flush_all()
            texts = []
            for fd, attr in self._CAPTURED_FDS:
                text = ""
                tmp = self._files.get(fd)
                saved = self._saved.get(fd)
                if tmp is not None:
                    try:
                        # Restore first so any read error still leaves the fd sane.
                        if saved is not None:
                            os.dup2(saved, fd)
                        tmp.seek(0)
                        text = tmp.read().decode("utf-8", errors="replace")
                    except Exception:
                        text = ""
                setattr(self, attr, text)
                texts.append(text)
            self.output = "".join(texts)
        finally:
            self._restore_and_close()
            _stdout_capture_lock.release()


# Codes (tau-lang diagnostics.h) meaning the text/value handed in was refused, as
# opposed to the engine itself failing: each leaves spec_revision and time_point
# untouched and the interpreter usable.
_INPUT_FAULT_CODES = frozenset({1, 4, 7, 8, 9, 10, 12, 13, 15})


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text) -> str:
    return _ANSI_RE.sub("", text or "")


def _unwrap(res):
    """Split a `tau.result` into (value or None, report). Presence is
    `value is not None`: an engaged result may hold an empty value."""
    return (res.value if res else None), res.report


def _call_native(fn, *args):
    try:
        return fn(*args)
    except RuntimeError as e:
        raise TauEngineCrash(str(e)) from e


def report_errors(report) -> str:
    return "; ".join(s for s in (str(e).strip() for e in report.errors) if s)


def _report_message(report) -> str:
    detail = report_errors(report) or str(report).strip()
    return f"Tau native step reported an error: {detail}"


def log_report(report, context):
    lines = [("ERROR", t) for t in report.errors]
    lines += [("WARNING", t) for t in report.warnings]
    if _step_io_debug_enabled():
        lines += [("INFO", t) for t in report.infos]
    for severity, text in lines:
        tau_io_logger.log_native_stdout(f"[{context}] {severity}: {text}")


def _classify_report(report, msg: str, node_generated: bool):
    """Turn an engine report into the right exception, and dump a crash log
    ONLY for a genuine engine fault."""
    if _INPUT_FAULT_CODES.intersection(report.codes):
        if node_generated:
            logger.error(
                "Tau refused text this node generated from valid canonical input "
                "(integration failure, not an invalid rule): %s", msg
            )
            return TauSpecIntegrationError(msg)
        logger.warning("Tau refused the supplied rule/value: %s", msg)
        return TauSpecRejected(msg, codes=(int(c) for c in report.codes))
    filepath = tau_io_logger.dump_crash_log("TauEngineBug", msg)
    if filepath:
        logger.error(f"Dumped Tau crash log to {filepath}")
    return TauEngineBug(msg)


ACCEPTED_CHANGED = "ACCEPTED_CHANGED"
ACCEPTED_NOOP = "ACCEPTED_NOOP"
REJECTED_NOT_ROUTED = "REJECTED_NOT_ROUTED"
REJECTED_RULE = "REJECTED_RULE"
INCOMPLETE = "INCOMPLETE"


def _interpreter_spec_revision(interpreter):
    """The engine's own revision counter, or None when the binding predates it."""
    try:
        return int(getattr(interpreter, "spec_revision"))
    except Exception:
        return None


def _build_revision_receipt(*, delivered, outputs, before, after, has_error):
    """Classify what the engine did with a revision.

    Measured on the real engine, on the router the node boots:

    * `o0='F'` means the revision branch was taken -- the candidate was consumed;
    * `spec_revision` advancing means the specification actually changed;
    * `o0='T'` with a candidate sent means it was NOT routed at all, which is how
      an unsatisfiable rule is treated -- a rejection, not a no-op;
    * `step` returning no value means it was refused outright, and nothing advanced;
    * the engine never asking for i0 means the candidate was never submitted, so
      a returned output says nothing about it.
    """
    named = {}
    if outputs:
        for key, value in outputs.items():
            named[getattr(key, "name", str(key))] = str(value)
    if not delivered:
        outcome = INCOMPLETE
    elif not outputs:
        outcome = REJECTED_RULE
    elif named.get(_RULE_ACK.engine_name) != "F":
        outcome = REJECTED_NOT_ROUTED
    elif before is not None and after is not None and after > before:
        outcome = ACCEPTED_CHANGED
    elif before is None or after is None:
        # No counter to read: fall back to "it was consumed and did not error".
        outcome = ACCEPTED_CHANGED if not has_error else REJECTED_RULE
    else:
        outcome = ACCEPTED_NOOP
    return {
        "outcome": outcome,
        "accepted": outcome in (ACCEPTED_CHANGED, ACCEPTED_NOOP),
        "changed": outcome == ACCEPTED_CHANGED,
        "delivered": delivered,
        "outputs": named or None,
        "spec_revision_before": before,
        "spec_revision_after": after,
    }

class TauInterface:
    def __init__(self, program_file):
        """
        Initialize the Tau Direct Interface.
        
        Args:
            program_file (str): Path to the .tau logic specification file.
        """
        self.tau = load_tau_module()
        self.program_file = program_file
        
        # Read the spec
        try:
            with open(program_file, "r", encoding="utf-8", errors="replace") as f:
                raw_spec = f.read()

            self.rule_text = self.preprocess_spec_text(raw_spec)

            # Initialize accumulated spec with the genesis content
            self.accumulated_spec = self.rule_text
                
        except Exception as e:
            logger.error(f"Failed to read/preprocess program file {program_file}: {e}")
            raise

        # Create interpreter
        logger.info(f"Initializing direct Tau interpreter with spec from {program_file}")
        self.interpreter = self._build_interpreter_from_spec(
            self.rule_text,
            reason=f"initial spec from {program_file}",
        )
             
        # Initial step might be needed to prime it?
        # In example, they loop: get_inputs -> step. 
        # State is maintained in the interpreter object.

    @staticmethod
    def _ensure_trailing_period(spec_text: str) -> str:
        text = (spec_text or "").strip()
        if text and not text.endswith("."):
            logger.debug("Appending missing '.' to spec for native interpreter compatibility.")
            text += "."
        return text

    @staticmethod
    def _strip_nonliteral_hash_comments(line: str) -> str:
        """
        Strip hash comments while preserving Tau bitvector literals.

        Tau formulas use '#b...' and '#x...' literals; those hashes must remain.
        Any other '#' sequence is treated as a comment start until end-of-line.
        """
        out = []
        i = 0
        while i < len(line):
            ch = line[i]
            if ch != "#":
                out.append(ch)
                i += 1
                continue

            nxt = line[i + 1] if i + 1 < len(line) else ""
            if nxt.lower() in ("b", "x"):
                out.append(ch)
                i += 1
                continue

            # Regular comment marker: ignore the remainder of this line.
            break
        return "".join(out)

    @staticmethod
    def _type_untyped_quantifiers(spec_text: str) -> str:
        """
        A Tau specification may contain untyped quantifiers like:
            all b1 b1 != 0 || b1 != i10[t]:bv[16]
        Some Tau builds require explicit types on quantified variables.

        We patch these cases by inferring a bv width from nearby typed terms
        (e.g. i10[t]:bv[16]) and rewriting to:
            all b1:bv[16] ...
        """
        text = spec_text or ""
        if "all " not in text:
            return text

        # Identify candidate "all <var>" occurrences where <var> is not already typed.
        # This is intentionally conservative: one var per 'all' is the common pattern
        # in current engine outputs.
        quant_re = re.compile(r"\ball\s+([A-Za-z_]\w*)\b(?!\s*:)")

        def _infer_width(var_name: str, full_text: str) -> int | None:
            # Try to infer width from comparisons involving the var and a typed bv[n] term.
            # Examples:
            #   b1 != i10[t]:bv[16]
            #   i10[t]:bv[16] != b1
            # Also allow equality and (not-)less-than variants used by Tau pretty-printer.
            op = r"(?:!=|=|<|!<|<=|>=)"
            typed_term = r"(?:\b[A-Za-z_]\w*\[t\]\s*:\s*bv\[\s*(\d+)\s*\]|\{\s*[^}]+\s*\}\s*:\s*bv\[\s*(\d+)\s*\])"
            patterns = [
                re.compile(rf"\b{re.escape(var_name)}\b\s*{op}\s*{typed_term}"),
                re.compile(rf"{typed_term}\s*{op}\s*\b{re.escape(var_name)}\b"),
            ]
            for pat in patterns:
                m = pat.search(full_text)
                if not m:
                    continue
                # typed_term has two alternative capture groups; pick whichever matched.
                for g in m.groups():
                    if g and str(g).isdigit():
                        return int(g)
            return None

        def _rewrite(match: re.Match) -> str:
            var = match.group(1)
            width = _infer_width(var, text)
            if width is None:
                return match.group(0)
            return f"all {var}:bv[{width}]"

        rewritten = quant_re.sub(_rewrite, text)
        return rewritten

    @classmethod
    def preprocess_spec_text(cls, spec_text: str) -> str:
        """
        Normalize a full Tau spec for native interpreter consumption.

        - removes `tau ... = ...` binding lines
        - removes `#tau ...` directive lines
        - strips hash comments while preserving `#b...` / `#x...` literals
        - flattens everything to a single line
        - ensures a trailing period
        """
        clean_lines = []
        for raw_line in (spec_text or "").splitlines():
            line = raw_line.replace("\ufeff", "").replace("\x00", "")
            sline = line.strip()

            if not sline:
                continue

            lowered = sline.lower()
            if lowered.startswith("tau ") and "=" in sline:
                logger.info("Ignored tau binding line in spec: %s", sline)
                continue
            if lowered.startswith("#tau "):
                logger.info("Ignored tau directive line in spec: %s", sline)
                continue

            cleaned = cls._strip_nonliteral_hash_comments(line)
            if cleaned.strip():
                clean_lines.append(cleaned.strip())

        flattened = " ".join(clean_lines).strip()
        flattened = cls._type_untyped_quantifiers(flattened)
        return cls._ensure_trailing_period(flattened)

    @classmethod
    def _normalize_assignment_value(cls, value, *, allow_hex_literal: bool = True) -> str:
        text = str(value).replace("\n", " ").strip()
        if not allow_hex_literal:
            return text
        if not text or text.startswith(("#x", "#b", "{")):
            return text
        if _HEX_LITERAL_RE.fullmatch(text) and any(ch in "abcdefABCDEF" for ch in text):
            return f"#x{text}"
        return text

    @staticmethod
    def _fallback_value_for_stream(stream_name: str) -> str:
        # Docker mode sends "F" for i0 (rule stream), and 0 for all other inputs.
        if stream_name == _RULE_INPUT.engine_name:
            return "F"
        return "0"

    def _build_interpreter_from_spec(self, spec_text: str, *, reason: str):
        mem_before = get_memory_rss_mb()
        prepared = self.preprocess_spec_text(spec_text)
        interpreter, report = _unwrap(_call_native(self.tau.get_interpreter, prepared))
        log_report(report, reason)
        mem_after = get_memory_rss_mb()
        logger.debug(f"[MEM] _build_interpreter_from_spec ({reason}): {mem_before:.2f} MB -> {mem_after:.2f} MB (Diff: {mem_after - mem_before:.2f} MB)")

        if interpreter is None:
            msg = f"Failed to create Tau interpreter ({reason}): {report_errors(report)}"
            filepath = tau_io_logger.dump_crash_log("TauEngineCrash", msg)
            if filepath:
                 logger.error(f"Dumped Tau crash log to {filepath}")
            raise TauEngineCrash(msg)
        self.accumulated_spec = prepared
        return interpreter

    def _rebuild_interpreter_from_spec(self, spec_text: str, *, reason: str):
        mem_before = get_memory_rss_mb()
        new_interpreter = self._build_interpreter_from_spec(spec_text, reason=reason)
        old_interpreter = self.interpreter
        self.interpreter = new_interpreter
        del old_interpreter
        mem_after = get_memory_rss_mb()
        logger.debug(f"[MEM] _rebuild_interpreter_from_spec ({reason}): {mem_before:.2f} MB -> {mem_after:.2f} MB (Diff: {mem_after - mem_before:.2f} MB)")

    @staticmethod
    def _coerce_stream_name(raw_key) -> str | None:
        if isinstance(raw_key, str):
            key = raw_key.strip()
            row = tau_defs.input_stream(key)
            if row is not None:
                return row.engine_name
            if tau_defs.numbered_index(key, "in") is not None:
                return key
            if key.isdigit():
                return tau_defs.numbered_name(int(key), "in")
            return None
        try:
            return tau_defs.numbered_name(int(raw_key), "in")
        except (TypeError, ValueError):
            return None

    def _build_input_queues(self, input_stream_values) -> dict[str, deque[str]]:
        queues: dict[str, deque[str]] = {}
        for raw_stream_idx, raw_value in (input_stream_values or {}).items():
            stream_name = self._coerce_stream_name(raw_stream_idx)
            if not stream_name:
                logger.debug(
                    "Ignoring non-input stream key for native assignment: %r",
                    raw_stream_idx,
                )
                continue

            if isinstance(raw_value, (list, tuple)):
                values = [
                    self._normalize_assignment_value(v)
                    for v in raw_value
                    if v is not None
                ]
            else:
                values = [self._normalize_assignment_value(raw_value)]

            if values:
                queues[stream_name] = deque(values)
        return queues

    @staticmethod
    def _engine_bug(msg: str) -> TauEngineBug:
        filepath = tau_io_logger.dump_crash_log("TauEngineBug", msg)
        if filepath:
            logger.error(f"Dumped Tau crash log to {filepath}")
        return TauEngineBug(msg)

    def _run_step(self, rule_text, input_stream_values, node_generated, record_receipt):
        """Drive one Tau step to completion, feeding each prompted input, and
        return the emitted outputs (stream_at -> str)."""
        queues = self._build_input_queues(input_stream_values)
        rule = None
        if rule_text is not None:
            rule = self._normalize_assignment_value(rule_text, allow_hex_literal=False)
        rule_delivered = False

        receipt_wanted = record_receipt and rule_text is not None
        if record_receipt:
            self.last_revision_receipt = None
        revision_before = _interpreter_spec_revision(self.interpreter)
        delivered = False
        outputs = None
        captured_output = ""

        def fail(exc, *, has_error=True):
            if receipt_wanted:
                exc.receipt = self.last_revision_receipt = _build_revision_receipt(
                    delivered=delivered,
                    outputs=outputs,
                    before=revision_before,
                    after=_interpreter_spec_revision(self.interpreter),
                    has_error=has_error,
                )
            raise exc

        try:
            for _ in range(100):
                required_inputs, report = _unwrap(
                    _call_native(self.tau.get_inputs_for_step, self.interpreter)
                )
                log_report(report, "get_inputs_for_step")
                if report.has_error:
                    fail(_classify_report(report, _report_message(report), node_generated))
                if required_inputs is None:
                    fail(self._engine_bug("Tau get_inputs_for_step returned no value"))

                assignments = {}
                taken: dict[str, int] = {}
                offered_rule = False
                for input_obj in required_inputs:
                    name = input_obj.name
                    queue = queues.get(name)
                    index = taken.get(name, 0)

                    if queue and index < len(queue):
                        value_to_assign = queue[index]
                        taken[name] = index + 1
                        reason = "Sending queued input"
                    elif name == _RULE_INPUT.engine_name and rule is not None and not rule_delivered:
                        value_to_assign = rule
                        offered_rule = True
                        reason = "Sending rule text"
                    else:
                        value_to_assign = self._fallback_value_for_stream(name)
                        reason = "Sending fallback"

                    assignments[input_obj] = value_to_assign
                    tau_io_logger.log_native_input(name, value_to_assign)
                    if _step_io_debug_enabled():
                        logger.debug(
                            "Input Key: %r (name=%s) -> Value: %s (%s)",
                            input_obj,
                            name,
                            value_to_assign,
                            reason,
                        )
                delivered = offered_rule

                if assignments and _step_io_debug_enabled():
                    logger.debug(f"{COLOR_MAGENTA}[TAU_DIRECT] Step Inputs:{COLOR_RESET}")
                    for k, v in assignments.items():
                        val_str = str(v)
                        if "\n" in val_str:
                            logger.debug(f"  {k.name}:")
                            for line in val_str.splitlines():
                                logger.debug(f"{COLOR_GREEN}    >>> {line}{COLOR_RESET}")
                        else:
                            logger.debug(f"  {k.name}: {COLOR_GREEN}{val_str}{COLOR_RESET}")

                time_before = self.interpreter.time_point
                mem_before = get_memory_rss_mb()
                with StdOutCapture() as capture:
                    step_result = _call_native(self.tau.step, self.interpreter, assignments)
                mem_after = get_memory_rss_mb()
                if _step_io_debug_enabled():
                    logger.debug(f"[MEM] tau.step: {mem_before:.2f} MB -> {mem_after:.2f} MB (Diff: {mem_after - mem_before:.2f} MB)")
                captured_output += capture.output
                outputs, report = _unwrap(step_result)
                log_report(report, "step")
                time_moved = self.interpreter.time_point != time_before

                if outputs is not None or time_moved:
                    for name, count in taken.items():
                        for _pop in range(count):
                            queues[name].popleft()
                        if not queues[name]:
                            del queues[name]
                    rule_delivered = rule_delivered or offered_rule

                if outputs is not None:
                    if report.has_error:
                        fail(_classify_report(report, _report_message(report), node_generated))
                    break

                if report.awaiting_input:
                    if not time_moved:
                        continue
                    fail(self._engine_bug(
                        "Tau step completed without inputs; the interactive step dropped its outputs"
                    ))

                if report.has_error:
                    fail(_classify_report(report, _report_message(report), node_generated))
                fail(self._engine_bug("Tau step stopped cleanly without outputs"), has_error=False)
            else:
                fail(
                    self._engine_bug("Tau step failed (returned None after 100 iterations)"),
                    has_error=False,
                )
        finally:
            if captured_output:
                print(captured_output, end='')
                tau_io_logger.log_native_stdout(captured_output)

        if receipt_wanted:
            self.last_revision_receipt = _build_revision_receipt(
                delivered=delivered,
                outputs=outputs,
                before=revision_before,
                after=_interpreter_spec_revision(self.interpreter),
                has_error=report.has_error,
            )

        revision_after = _interpreter_spec_revision(self.interpreter)
        if (
            revision_before is not None
            and revision_after is not None
            and revision_after > revision_before
        ):
            self.accumulated_spec = self._ensure_trailing_period(
                self.interpreter.current_spec()
            )
            logger.info(
                f"{COLOR_YELLOW}[TAU_DIRECT] Spec Replaced: {self.accumulated_spec}{COLOR_RESET}"
            )

        if outputs:
            for k, v in outputs.items():
                tau_io_logger.log_native_output(k.name, str(v))
            if _step_io_debug_enabled():
                logger.debug(f"{COLOR_MAGENTA}[TAU_DIRECT] Step Outputs:{COLOR_RESET}")
                for k, v in outputs.items():
                    val_str = str(v)
                    if "\n" in val_str:
                        logger.debug(f"  {k.name}:")
                        for line in val_str.splitlines():
                            logger.debug(f"{COLOR_BLUE}    <<< {line}{COLOR_RESET}")
                    else:
                        logger.debug(f"  {k.name}: {COLOR_BLUE}{val_str}{COLOR_RESET}")
        elif _step_io_debug_enabled():
            logger.debug(f"{COLOR_MAGENTA}[TAU_DIRECT] Step Outputs: (None){COLOR_RESET}")

        return outputs

    def communicate(self,
                   rule_text=None,
                   target_output_stream_index=0,
                   input_stream_values=None,
                   source="unknown",
                   apply_rules_update=True,
                   node_generated=False):
        """
        Simulate the `communicate_with_tau` signature but using direct bindings.

        One discrete step of interaction: provide inputs (rule text on i0, queued
        per-stream values, fallbacks) and return the target output as a string
        ("0" when the stream was not emitted).
        """
        # Keep signature parity with docker path.
        _ = source
        _ = apply_rules_update

        outputs = self._run_step(
            rule_text, input_stream_values, node_generated, record_receipt=True
        )

        target_name = tau_defs.numbered_name(target_output_stream_index, "out")
        result_value = "0"
        found = False
        for output_obj, value in outputs.items():
            if output_obj.name == target_name:
                result_value = str(value)
                found = True

        if not found:
            logger.debug(f"Warning: Target output {target_name} not found in step outputs: {[k.name for k in outputs.keys()]}")

        return result_value

    def communicate_multi(self,
                          rule_text=None,
                          input_stream_values=None,
                          source="unknown",
                          apply_rules_update=True,
                          node_generated=False) -> dict[int, str]:
        """
        Run one Tau step and return ALL actually-emitted output streams.

        Returns:
            dict[int, str]: Mapping of output stream index to its string value.
            Only outputs actually produced by Tau are included.
            Missing outputs are NOT synthesized — this is consensus-critical
            (missing o5 = no policy emitted vs o5 = "0" = explicit block).
        """
        # Keep signature parity with docker path.
        _ = source
        _ = apply_rules_update

        outputs = self._run_step(
            rule_text, input_stream_values, node_generated, record_receipt=False
        )

        result: dict[int, str] = {}
        for output_obj, value in outputs.items():
            index = tau_defs.numbered_index(output_obj.name, "out")
            if index is not None:
                result[index] = str(value)

        return result

    def get_current_spec(self):
        """Returns the full accumulated specification."""
        return self.accumulated_spec

    def update_spec(self, new_spec):
        self._rebuild_interpreter_from_spec(
            self.preprocess_spec_text(new_spec),
            reason="explicit update_spec request",
        )

    @classmethod
    def compile_revisions_isolated(
        cls,
        consensus_rules_text: str,
        revisions,
    ):
        """
        Compile each revision against an isolated, throwaway Tau interpreter
        built the SAME way the live interpreter is: the FIRST rule unit of
        `consensus_rules_text` seeds the interpreter (it is a single parseable
        spec -- the genesis i0->u conditional, or the active consensus formula),
        and every remaining unit is replayed through i0 so the genesis u-stream
        joins them. Returns None on success, or a string describing the first
        compile failure encountered.

        IMPORTANT: `consensus_rules_text` may be the raw newline accumulation
        from chain_state.get_rules_state() (genesis conditional + builtin units +
        prior rules). That blob is NOT a single parseable spec -- the genesis
        conditional has no trailing '.', so `get_interpreter(blob)` fails at the
        first ') always'. Seeding from unit[0] and replaying the rest via i0
        avoids that. For a single-unit consensus seed this is identical to the
        previous behavior.

        Used by mempool admission and sendtx to reject syntactically or
        semantically bad revisions before they reach `engine.apply_block` at the
        activation height. The throwaway interpreter is local to this call: no
        module-level state (`tau` global, live `tau_direct_interface`,
        `_application_rules_state`, etc.) is mutated.
        """
        tau_module = load_tau_module()
        prefix = "Tau staging compile error"

        units = [
            u for u in (consensus_rules_text or "").split("\n") if u.strip()
        ]
        if not units:
            # No baseline to revise against; admission falls back to its
            # cheap structural pass.
            return None

        seed_spec = cls.preprocess_spec_text(units[0])
        if not seed_spec:
            return None

        try:
            with StdOutCapture():
                interpreter, report = _unwrap(tau_module.get_interpreter(seed_spec))
        except RuntimeError as e:
            return f"{prefix}: {e}"
        except Exception as e:
            return f"Failed to construct staging Tau interpreter: {e}"

        if interpreter is None:
            err = report_errors(report)
            return (
                f"Failed to construct staging Tau interpreter from current consensus rules: {err}"
                if err
                else "Failed to construct staging Tau interpreter from current consensus rules."
            )
        if report.has_error:
            return f"{prefix}: {report_errors(report)}"

        # Replay the remaining accumulated units (joined via i0 -> u like the
        # live interpreter), then the candidate revisions, through i0.
        staged_inputs = list(units[1:]) + list(revisions or [])
        for rev in staged_inputs:
            if not isinstance(rev, str) or not rev.strip():
                continue

            # Same normalization the live apply path gives a revision.
            prepared_rev = cls._normalize_assignment_value(
                cls.preprocess_spec_text(rev), allow_hex_literal=False
            )
            rev_consumed = False

            # Bounded lazy-prompt loop matching _run_step's shape: keep feeding
            # required inputs (rev for the first i0, fallbacks for everything
            # else) until tau.step yields a value or we hit the iteration cap.
            #
            # `get_inputs_for_step` is checked too: the engine defers type
            # errors to the *next* prompt, so a bv-width conflict introduced by
            # `rev` surfaces there rather than out of `step`.
            for _ in range(100):
                try:
                    with StdOutCapture():
                        required_inputs, report = _unwrap(
                            tau_module.get_inputs_for_step(interpreter)
                        )
                except Exception as e:
                    return f"{prefix}: {e}"

                if report.has_error:
                    return f"{prefix}: {report_errors(report)}"
                if required_inputs is None:
                    return f"{prefix}: engine returned no input prompt"

                assignments = {}
                consumed_this_iteration = False
                for input_obj in required_inputs:
                    name = input_obj.name
                    if name == _RULE_INPUT.engine_name and not rev_consumed:
                        assignments[input_obj] = prepared_rev
                        rev_consumed = True
                        consumed_this_iteration = True
                    else:
                        assignments[input_obj] = cls._fallback_value_for_stream(name)

                try:
                    with StdOutCapture():
                        outputs, report = _unwrap(tau_module.step(interpreter, assignments))
                except Exception as e:
                    return f"{prefix}: {e}"

                if report.has_error:
                    return f"{prefix}: {report_errors(report)}"

                if outputs is not None:
                    if consumed_this_iteration:
                        o0 = next(
                            (str(v) for k, v in outputs.items() if k.name == _RULE_ACK.engine_name),
                            None,
                        )
                        if o0 is not None and o0 != "F":
                            return f"{prefix}: engine did not route revision (o0={o0})"
                    break

                if consumed_this_iteration:
                    # The engine refused the revision itself: it returned no
                    # value for the very step that fed it. Continuing would
                    # re-prompt i0, feed the benign "F" fallback, succeed, and
                    # report the malformed rule as clean.
                    detail = report_errors(report)
                    return (
                        f"{prefix}: engine rejected revision: {detail}"
                        if detail
                        else f"{prefix}: engine rejected revision (no outputs)"
                    )

        # Drain one more prompt so a type error deferred past the final
        # revision's step still surfaces instead of going unobserved.
        try:
            with StdOutCapture():
                _, tail_report = _unwrap(tau_module.get_inputs_for_step(interpreter))
        except Exception as e:
            return f"{prefix}: {e}"
        if tail_report.has_error:
            return f"{prefix}: {report_errors(tail_report)}"

        # `interpreter` falls out of scope here and is reclaimed; no live state touched.
        return None



_COMPILE_WORKER_MODULE = "tau_compile_worker"
_COMPILE_RESULT_SENTINEL = "__TAU_COMPILE_RESULT__"


class NativeTauUnavailable(Exception):
    """
    Raised by `compile_revisions_isolated_subprocess` when the isolated compile
    could not run at all (native bindings absent, worker un-spawnable). Distinct
    from a rule rejection.

    The op-"0" admission caller (`commands/sendtx.py`) maps this to a structured
    ``ADMISSION_UNAVAILABLE`` rejection and does NOT fall back to an in-process
    live compile: that fallback (plus its restore) is unbounded and watchdog-blind
    and was the indefinite-hang vector in issue #24. The activation-height compile
    in ``apply_block`` re-validates the rule deterministically, so a rare transient
    admission-time skip is safe.
    """


class RuleCompileTimeout(NativeTauUnavailable):
    """
    Raised by `compile_revisions_isolated_subprocess` when the isolated compile
    overran its wall-clock ``timeout`` (the child was SIGKILLed). Subclasses
    NativeTauUnavailable so existing ``except NativeTauUnavailable`` sites still
    catch it, but lets the caller emit a distinct ``ADMISSION_TIMEOUT`` code.
    """


def admission_compile_timeout() -> float:
    """Wall-clock ceiling for an isolated compile run on the admission path.

    Shared by every admission caller so the bound cannot drift between the
    user op-"0" path and the consensus-revision path. `admission_budget` sits
    below the shipped client's socket timeout, so the structured
    ADMISSION_TIMEOUT actually reaches the caller instead of the client giving
    up first; `comm_timeout` still caps it, so lowering that lowers this too.

    Inside `admission_deadline` it is at most the time that is left.

    Imported lazily: this module is also loaded inside the compile worker child,
    which must not need the parent's config.
    """
    import config
    budget = getattr(config, "ADMISSION_BUDGET", None) or config.COMM_TIMEOUT
    budget = float(min(budget, config.COMM_TIMEOUT))
    deadline = getattr(_admission_local, "deadline", None)
    if deadline is None:
        return budget
    return min(budget, max(0.0, deadline - time.monotonic()))


# Per thread: the standby and warm builds run on own threads with own budgets.
_admission_local = threading.local()


@contextlib.contextmanager
def admission_deadline(deadline: float):
    """Bound each admission step of this thread by one `time.monotonic()` deadline."""
    _admission_local.deadline = deadline
    try:
        yield
    finally:
        _admission_local.deadline = None


def compile_revisions_isolated_subprocess(
    consensus_rules_text: str,
    revisions,
    timeout: float,
):
    """
    Run `TauInterface.compile_revisions_isolated` in a throwaway child process
    with a hard wall-clock `timeout`.

    Returns:
        None        -- the revisions compiled successfully.
        str         -- a rejection reason (native crash, bad rule, or a worker
                       that died without reporting). The caller must reject the
                       transaction (TX_REJECTED).
    Raises:
        RuleCompileTimeout   -- the compile overran ``timeout`` (child SIGKILLed);
                       caller should reject with ADMISSION_TIMEOUT.
        NativeTauUnavailable -- the compile could not run (native bindings
                       absent / worker un-spawnable); caller should reject with
                       ADMISSION_UNAVAILABLE (NOT fall back to live validation).

    This is the watchdog-free path's safety net — the in-process classmethod can
    hang indefinitely inside native Tau with no status stamp for the server
    watchdog to catch, so we isolate it where we can SIGKILL it on timeout.
    """
    repo_root = os.path.dirname(os.path.abspath(__file__))
    request = json.dumps(
        {
            "consensus_rules_text": consensus_rules_text or "",
            "revisions": list(revisions or []),
        }
    )

    # worker_environment() names the engine of this process only after its load.
    try:
        load_tau_module()
    except Exception:
        pass  # the worker reports the engine as unavailable
    child_env = worker_environment()
    extra_paths = [repo_root]
    existing_pp = child_env.get("PYTHONPATH", "")
    child_env["PYTHONPATH"] = os.pathsep.join(
        extra_paths + ([existing_pp] if existing_pp else [])
    )

    try:
        proc = subprocess.run(
            [sys.executable, "-m", _COMPILE_WORKER_MODULE],
            input=request,
            capture_output=True,
            text=True,
            cwd=repo_root,
            timeout=timeout,
            env=child_env,
        )
    except subprocess.TimeoutExpired as exc:
        # subprocess.run already SIGKILLed the child on timeout.
        logger.warning(
            "Isolated rule compile timed out after %.1fs; rejecting transaction.",
            timeout,
        )
        raise RuleCompileTimeout(
            f"Rule compile timed out after {timeout:.0f}s."
        ) from exc
    except Exception as exc:
        # Could not spawn the worker at all (e.g. missing interpreter).
        logger.warning("Isolated rule compile worker failed to run: %s", exc)
        raise NativeTauUnavailable(str(exc)) from exc

    for line in (proc.stdout or "").splitlines():
        if line.startswith(_COMPILE_RESULT_SENTINEL):
            try:
                result = json.loads(line[len(_COMPILE_RESULT_SENTINEL):])
            except Exception as exc:
                return f"Rule compile worker returned unparseable result: {exc}"
            if result.get("ok"):
                return None
            if result.get("unavailable"):
                # Native bindings absent in the worker: degrade to the live
                # validation path rather than rejecting the transaction.
                logger.warning(
                    "Isolated rule compile worker reports native tau unavailable: %s",
                    result.get("error"),
                )
                raise NativeTauUnavailable(result.get("error") or "native tau unavailable")
            return result.get("error") or "Rule compile failed."

    # No sentinel: worker died before reporting (crash/OOM/killed). Reject.
    tail = (proc.stderr or proc.stdout or "").strip()[-500:]
    return f"Rule compile worker produced no result (exit={proc.returncode}). {tail}"

