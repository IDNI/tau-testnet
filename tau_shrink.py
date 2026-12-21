"""
Eval-only shrinking of long equality-only bitvectors for the Tau interpreter.

Long bitvectors that are only ever compared for equality (`=`) or emptiness
(`!= 0`) -- wallet pubkeys, hashes -- are expensive in the native interpreter.
This module interns each distinct long value to a small integer in the local
`tau_shrink_ids` table (db.get_shrink_id) and rewrites the formula text + input
stream values to the small `bv[64]` form *right before* the interpreter runs.

The intern table is the shrink layer's OWN dense id space. It used to share
`tau_strings` with the per-block consensus yids (proposer / parent hash / claims
json), which made the assigned ids -- and therefore the shrink width -- track the
block count rather than the address count.

CRITICAL INVARIANTS (see plan: the-problem-in-replicated-taco.md):

* Shrinking is EVAL-ONLY and NODE-LOCAL. The shrunk id is a per-node
  autoincrement value. It is safe for the consensus-critical boolean outputs
  ONLY because those depend solely on equality/emptiness relations, which are
  invariant under any injective relabeling.
* The shrunk form must NEVER reach persisted spec, the consensus state hash,
  block data, or an output stream compared across nodes. Callers persist the
  `canonical_text`, never the `runtime_text`.
* Width is NOT the classifier. A value is shrunk only when the conservative
  usage scanner proves it is used exclusively in `=`/`!=` contexts. Anything
  ambiguous fails closed (not shrunk). Prefer false negatives over false
  positives.
* Interning is width-tagged and value-canonical: equal bitvectors of the same
  declared width always map to the same id (zero-padded lowercase hex key).
"""
from __future__ import annotations

import logging
import os
import re
import threading
from dataclasses import dataclass, replace

import db
import tau_allocator

logger = logging.getLogger(__name__)

# Shrunk runtime width. Reuses tau_manager.DEFAULT_RULE_BV_WIDTH (64) without
# importing it (avoid an import cycle: tau_manager imports this module).
# Reserved id for the empty/zero value. tau_shrink_ids autoincrements from 1, so
# 0 is never assigned to a real value and is a safe "empty" sentinel.
RESERVED_EMPTY_ID = 0
# Only literals/streams at least this wide are shrink candidates. Arithmetic
# operands (amounts, balances, heights) are decimals well under this and never match.
MIN_SHRINK_WIDTH = 128

# The engine types each stream once per process, so the width is chosen once
# (width_for_count) and grows only by a re-exec (ShrinkWidthOverflow).
DEFAULT_SHRINK_WIDTH = 8
_current_shrink_width: int = DEFAULT_SHRINK_WIDTH
# True once the width has been chosen for this process. A later recompute is
# REFUSED, not applied: the engine types each stream on first use and never
# re-types it, so widening in-process makes every subsequent rule
# (`i12[t]:bv[16]`) clash with the interpreter's existing bv[8] typing --
# "Incompatible type information in i12:untyped, expected :bv[8], found :bv[16]".
# Growth is handled by re-exec (ShrinkWidthOverflow) instead.
_width_pinned: bool = False

# Output stream indices whose values are boolean verdicts, never addresses.
# Used by the (deferred) output-expansion guard to avoid false alarms on 0/1.
_VERDICT_OUTPUT_STREAMS = frozenset({0, 1, 5, 6, 7})


def width_for_count(count: int) -> int:
    """Smallest byte-multiple bv width whose usable range [1, 2^W-2] holds `count`
    ids and the next one.

    A speculative allocation never persists its ids, so a process that re-execs
    on the next id sees the same count: a full width here would never grow.
    """
    w = DEFAULT_SHRINK_WIDTH
    while count + 1 > tau_allocator.usable_ceiling(w):
        w += 8
    return w


def current_shrink_width() -> int:
    return _current_shrink_width


def allocator_width(plan) -> int:
    """The id ceiling of an allocator that runs under `plan`.

    prepare_rule types the runtime text at the process width, so the plan width
    alone would refuse ids that the process can type.
    """
    return max(int(plan.width), _current_shrink_width)


# A width re-exec passes the width that holds the overflowing id. The intern
# table alone cannot give it, because a speculative id is never stored.
MIN_WIDTH_ENV = "TAU_SHRINK_MIN_WIDTH"


def min_width_from_env() -> int:
    raw = os.environ.get(MIN_WIDTH_ENV)
    if not raw:
        return 0
    try:
        width = int(raw)
    except ValueError:
        width = 0
    if width <= 0 or width % 8:
        logger.warning("tau_shrink: ignoring %s=%r, not a positive multiple of 8",
                       MIN_WIDTH_ENV, raw)
        return 0
    return width


def set_shrink_width(width: int, *, pin: bool = False) -> None:
    global _current_shrink_width, _width_pinned
    _current_shrink_width = max(DEFAULT_SHRINK_WIDTH, int(width))
    if pin:
        _width_pinned = True


def reset_shrink_width(width: int = DEFAULT_SHRINK_WIDTH) -> None:
    """Drop the process pin so a fresh width can be chosen. Tests only -- a live
    node grows its width by re-exec, never by resetting the pin in place."""
    global _width_pinned
    _width_pinned = False
    set_shrink_width(width)


def set_shrink_width_from_db() -> int:
    """Pick the process shrink width from the current intern-table max id.

    Call ONCE at interpreter init (process start). Later calls are REFUSED: the
    engine's per-stream bv typing is sticky, so recomputing mid-process (restores
    run per block) would emit rules at a width the live interpreter cannot type.
    A wider recomputed value only means the next NEW interned id will overflow,
    and `tau_manager._handle_width_overflow` re-execs -- the one safe way to grow.

    The max is read from the shrink id space alone (db.get_max_shrink_id), so it
    reflects the number of distinct interned addresses. It does NOT make the pin
    redundant: a process that interns its 255th address still has to re-exec.
    """
    try:
        max_id = db.get_max_shrink_id()
    except Exception:
        max_id = 0
    width = max(width_for_count(max_id or 0), min_width_from_env())
    if _width_pinned:
        if width != _current_shrink_width:
            logger.warning(
                "tau_shrink: refusing shrink width bv[%d] -> bv[%d] mid-process "
                "(max interned id=%s); per-stream typing is sticky, so growth "
                "waits for the next re-exec.",
                _current_shrink_width, width, max_id,
            )
        return _current_shrink_width
    set_shrink_width(width, pin=True)
    logger.info("tau_shrink: shrink width set to bv[%d] (max interned id=%s)",
                _current_shrink_width, max_id)
    return _current_shrink_width


class ShrinkUnavailable(Exception):
    """Raised internally when a value cannot be interned (DB error).

    Callers treat this as a transient, fail-closed condition: never produce a
    partially-shrunk spec, never emit an invalid literal.
    """


class ShrinkWidthOverflow(Exception):
    """Raised when an interned id no longer fits the current process shrink width.

    `required_id` is the id that did not fit. A speculative allocation never
    persists it, so the re-exec carries the width that holds it. The node must
    re-exec (NOT rebuild the interpreter in-process -- the engine's per-stream bv
    typing is sticky). Distinct from ShrinkUnavailable so it is NOT swallowed by
    fail-closed disable paths.
    """

    def __init__(self, message: str, *, required_id: int | None = None):
        super().__init__(message)
        self.required_id = required_id


class ShrinkTypeConflict(Exception):
    """A rule references a stream the live process already typed at the shrunk
    width, but the classifier refuses to shrink it here -- so NEITHER form can be
    typed and there is no correct text to dispatch.

    Deliberately not a subclass of ShrinkUnavailable or ShrinkWidthOverflow:
    neither the "fall back to full width" handler nor the re-exec handler must
    swallow it. Node-local, never a consensus verdict about the rule.
    """


@dataclass(frozen=True)
class PreparedTauSpec:
    """The explicit two-representation contract handed back by prepare_rule.

    canonical_text -- full-width; the ONLY thing persisted/hashed.
    runtime_text   -- shrunk; fed to the interpreter.
    shrink_enabled -- False => runtime_text == canonical_text (no shrink applied).
    shrunk_streams -- input stream indices whose runtime values must be shrunk
                      to stay consistent with the shrunk rule literals.
    wide_streams_unshrunk -- wide input streams left at full width by this
                      preparation (fallbacks included).
    """

    canonical_text: str
    runtime_text: str
    shrink_enabled: bool
    shrunk_streams: frozenset
    # Input streams the text references at >= MIN_SHRINK_WIDTH that are NOT shrunk.
    # Populated on EVERY return path, including the fallbacks, so a caller can see
    # that a stream stayed full-width and compare that against the live process.
    wide_streams_unshrunk: frozenset = frozenset()


# --- Canonicalisation / interning ---------------------------------------------

def _hex_is_zero(hex_digits: str) -> bool:
    return len(hex_digits) > 0 and set(hex_digits) <= {"0"}


def canonical_intern_key(hex_digits: str, width: int) -> str:
    """Width-tagged, value-canonical key for the intern store.

    Lowercase, strip `#x`/whitespace, zero-pad to width/4 hex chars, prefix
    `bv<width>:`. So `{ #x01 }:bv[384]` and `{ #x000..01 }:bv[384]` map to the
    SAME key. Width is part of the key because Tau bitvectors are typed and only
    same-width equality is valid -- so equal-width values share an id, and a
    rule literal and its matching stream value (both the declared width) always
    collide on the same id.
    """
    cleaned = hex_digits.strip().lower()
    if cleaned.startswith("#x"):
        cleaned = cleaned[2:]
    pad = max(0, (width + 3) // 4)
    return f"bv{width}:{cleaned.zfill(pad)}"


# An allocator override, installed for the duration of a speculative evaluation.
# `db.get_shrink_id` inserts and COMMITS, so without this a proposal that is later
# rejected permanently burns an id and moves the mapping epoch -- the interpreter
# would be isolated while the allocator was not.
#
# PER THREAD. A block proposal runs on the chain thread while admission contexts
# run on request threads, each with an overlay of its own. One module global
# would let a request thread's `__exit__` restore its predecessor underneath a
# proposal that is mid-preparation, and the proposal's next literal would be
# interned into the admission overlay -- or into the committed table.
_local = threading.local()


def current_allocator():
    """The overlay installed on THIS thread, or None."""
    return getattr(_local, "allocator", None)


class speculative_allocation:
    """Install a private allocation overlay for a speculative evaluation.

    The overlay is a `tau_allocator.Allocator` over a read-through snapshot of the
    committed mapping, so it inherits every committed binding, mints new ids above
    the committed high-water mark, and publishes nothing. Transaction children
    come off the same object, which is what lets an accepted transaction's
    allocations be visible to the next one while a rejected transaction's are not.
    """

    def __init__(self, allocator=None):
        self._explicit = allocator
        self.allocator = None
        self._previous = None

    def __enter__(self):
        if self._explicit is not None:
            self.allocator = self._explicit
        else:
            snapshot = tau_allocator.DbMappingSnapshot()
            self.allocator = tau_allocator.Allocator(
                snapshot, width=_current_shrink_width, label="proposal"
            )
        self._previous = current_allocator()
        _local.allocator = self.allocator
        return self.allocator

    def __exit__(self, *exc):
        _local.allocator = self._previous
        return False


def intern_value(hex_digits: str, width: int) -> int:
    """Intern a hex bitvector value to its small id. Zero -> RESERVED_EMPTY_ID.

    `width` is the ORIGINAL value width (e.g. 384) used for the canonical key.
    Raises ShrinkUnavailable on DB error; ShrinkWidthOverflow if the id no longer
    fits the allocator or the current process OUTPUT shrink width (-> node must
    re-exec wider).
    """
    if _hex_is_zero(hex_digits):
        return RESERVED_EMPTY_ID
    key = canonical_intern_key(hex_digits, width)
    allocator = current_allocator()
    try:
        if allocator is not None:
            id_num = int(allocator.id_for(key))
        else:
            id_num = int(db.get_shrink_id(key))
    except ShrinkWidthOverflow:
        raise
    except Exception as exc:  # DB unavailable, malformed id, etc.
        # An allocator may report something that is NOT a transient storage
        # problem -- a replay whose journal references a value the committed
        # mapping lacks is a disagreement between two anchors. Flattening that
        # into ShrinkUnavailable turns it into a silent full-width fallback and
        # hides the mismatch.
        if type(exc).__name__ == "ReconstructionMismatch":
            raise
        if isinstance(exc, tau_allocator.AllocatorCapacityExceeded):
            raise ShrinkWidthOverflow(
                f"interned id {exc.required_id} exceeds bv[{exc.width}] usable range; "
                f"process must re-exec to widen",
                required_id=exc.required_id,
            ) from exc
        raise ShrinkUnavailable(f"intern failed: {exc}") from exc
    if id_num < 0:
        raise ShrinkUnavailable(f"interned id {id_num} is negative")
    if id_num > tau_allocator.usable_ceiling(_current_shrink_width):
        raise ShrinkWidthOverflow(
            f"interned id {id_num} exceeds bv[{_current_shrink_width}] usable range; "
            f"process must re-exec to widen",
            required_id=id_num,
        )
    return id_num


# --- Tokeniser ----------------------------------------------------------------
#
# W1: the scanner recognises a deliberately RESTRICTED fragment and consumes every
# token. Anything it cannot account for disqualifies the streams it touches -- it
# never silently classifies as NEUTRAL and keeps going.

_TOKEN_RE = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<bvlit>\{[^{}]*\}\s*:\s*bv\[\s*\d+\s*\])
    | (?P<streamref>[io]\d+\s*\[[^\[\]]*\]\s*(?::\s*bv\[\s*\d+\s*\])?)
    | (?P<hexnum>\#x[0-9a-fA-F]+|\#b[01]+)
    | (?P<num>\d+)
    | (?P<op><->|->|<-|\^\^|!=|<=|>=|<<|>>|&&|\|\||'|[=<>+\-*/%&|\^!])
    | (?P<group>[()])
    | (?P<dot>\.)
    | (?P<comma>,)
    | (?P<ident>[A-Za-z_]\w*)
    | (?P<colon>:)
    | (?P<other>.)
    """,
    re.VERBOSE,
)

# A stream reference, with its time expression and optional type annotation kept as
# separate spans so a rewrite can touch the ANNOTATION ONLY and leave `[t-1]` alone.
_STREAMREF_RE = re.compile(
    r"([io])(\d+)\s*\[\s*(?P<time>t\s*[-+]\s*\d+|t|\d+)\s*\]"
    r"(?P<ann>\s*:\s*bv\[\s*(?P<width>\d+)\s*\])?"
)
_BVLIT_RE = re.compile(r"\{\s*(?P<body>[^{}]*?)\s*\}\s*:\s*bv\[\s*(?P<width>\d+)\s*\]")
# A bare `iN` / `oN` that did NOT parse as a stream reference: an occurrence the
# analyzer does not understand. It must disqualify, never disappear from the audit.
_BARE_STREAM_IDENT_RE = re.compile(r"^([io])(\d+)$")

# Operators that mean "this operand is not an equality/emptiness operand".
# `'` (postfix complement) is here deliberately: complementing an interned id
# computes over a node-local value, which is a wrong answer, not a crash.
_DISQ_OPS = frozenset(
    {"<", ">", "<=", ">=", "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "!", "'"}
)
_EQ_OPS = frozenset({"=", "!="})
# Boolean connectives: they delimit formulas, so an operand beside one is still a
# complete comparison. They are NOT disqualifying and NOT equality operators.
_WFF_OPS = frozenset({"->", "<-", "<->", "^^", "&&", "||"})
# Temporal / quantifier keywords that legitimately precede '(' and are NOT
# function calls. Any OTHER identifier before a '(' wraps the operand in something
# this analyzer cannot reason about -> fail closed, through ANY nesting depth.
_KEYWORDS_BEFORE_PAREN = frozenset({"always", "sometimes", "all", "ex"})


@dataclass
class _Tok:
    kind: str
    text: str
    start: int
    end: int


@dataclass
class _Ref:
    """One stream occurrence, with source spans."""
    pos: int            # token index
    io: str             # "i" or "o"
    index: int
    time_expr: str      # verbatim, e.g. "t" or "t-1"
    width: int          # declared width, or -1 when unannotated
    ann_start: int      # absolute span of the ":bv[N]" annotation, -1 when absent
    ann_end: int


def _read(text: str) -> str:
    """`text` in the one spelling that the scanner reads.

    The rule screen admits more spellings than the scanner knows. Its own tokens
    give the text, so both see the same operands. A text that the screen cannot
    read, such as a genesis rule with a lookback, stays as it is.
    """
    from consensus.rule_fragment import one_spelling
    return one_spelling(text) or text


def input_streams(text: str) -> frozenset:
    """Each input stream that `text` names, at any width and in any form."""
    return frozenset(int(n) for n in re.findall(r"\bi(\d+)\b", text or ""))


def _type_follows(toks: list, pos: int) -> bool:
    """True when a type that the scanner did not attach starts at `pos`."""
    return (pos + 1 < len(toks) and toks[pos].kind == "colon"
            and toks[pos + 1].kind == "ident" and toks[pos + 1].text == "bv")


def _tokenize(text: str) -> list:
    toks = []
    for m in _TOKEN_RE.finditer(text):
        kind = m.lastgroup
        if kind == "ws":
            continue
        toks.append(_Tok(kind, m.group(), m.start(), m.end()))
    return toks


def _ref_of(tok: _Tok, pos: int):
    """Parse a streamref token into a _Ref, or None if it is not one."""
    m = _STREAMREF_RE.match(tok.text)
    if not m:
        return None
    width = int(m.group("width")) if m.group("width") is not None else -1
    if m.group("ann") is not None:
        ann_start = tok.start + m.start("ann")
        ann_end = tok.start + m.end("ann")
    else:
        ann_start = ann_end = -1
    time_expr = re.sub(r"\s+", "", m.group("time"))
    return _Ref(pos, m.group(1), int(m.group(2)), time_expr, width, ann_start, ann_end)


def _streamref_info(tok: _Tok):
    """Back-compat shim: (index, width_or_None) for an INPUT stream token."""
    ref = _ref_of(tok, -1)
    if ref is None or ref.io != "i":
        return None
    return ref.index, (None if ref.width < 0 else ref.width)


def _lit_of(tok: _Tok):
    """Validate a bitvector literal. Returns a dict or None.

    A literal is internable only if its body is a COMPLETE supported constant that
    is representable at its declared width -- never an arbitrary `#x`-prefixed
    string, and never an expression.
    """
    m = _BVLIT_RE.match(tok.text)
    if not m or m.end() != len(tok.text):
        return None
    body = m.group("body").strip()
    width = int(m.group("width"))
    low = body.lower()
    if low.startswith("#x"):
        digits = low[2:]
        if not digits or any(c not in "0123456789abcdef" for c in digits):
            return None
        value, hex_digits = int(digits, 16), digits
    elif low.startswith("#b"):
        bits = low[2:]
        if not bits or any(c not in "01" for c in bits):
            return None
        value = int(bits, 2)
        hex_digits = format(value, "x")
    elif low.isdigit():
        value = int(low)
        hex_digits = format(value, "x")
    else:
        return None
    if width <= 0 or value >= (1 << width):
        return None  # not representable at its declared width
    return {
        "width": width,
        "value": value,
        "hex_digits": hex_digits,
        "is_zero": value == 0,
        "body_start": tok.start + m.start("body"),
        "body_end": tok.start + m.end("body"),
    }


def _bvlit_info(tok: _Tok):
    """Back-compat shim: (hex_digits_or_None, width, is_zero)."""
    info = _lit_of(tok)
    if info is None:
        return None
    if info["is_zero"]:
        return None if info["hex_digits"] in ("", None) else info["hex_digits"], info["width"], True
    return info["hex_digits"], info["width"], False


def _enclosing_is_funccall(toks: list, idx: int) -> bool:
    """True if the operand at idx sits inside `<ident>( ... )` at ANY nesting depth.

    The old version stopped at the nearest enclosing paren, so an extra pair of
    parentheses defeated it.
    """
    depth = 0
    j = idx - 1
    while j >= 0:
        t = toks[j]
        if t.kind == "group" and t.text == ")":
            depth += 1
        elif t.kind == "group" and t.text == "(":
            if depth == 0:
                if j > 0 and toks[j - 1].kind == "ident":
                    if toks[j - 1].text.lower() not in _KEYWORDS_BEFORE_PAREN:
                        return True
                # keep walking outward -- nesting must not launder the context
                idx = j
                j = idx - 1
                continue
            depth -= 1
        j -= 1
    return False


def _neighbor_class(tok) -> str:
    """Classify an adjacent token as EQ / DISQ / NEUTRAL."""
    if tok is None:
        return "NEUTRAL"
    if tok.kind == "op":
        if tok.text in _EQ_OPS:
            return "EQ"
        if tok.text in _DISQ_OPS:
            return "DISQ"
    return "NEUTRAL"


@dataclass
class _Plan:
    """What prepare_rule intends to do, and the evidence the audit re-checks."""
    shrunk: set                 # input stream indices to shrink
    refs: list                  # every _Ref found
    unknown_streams: set        # streams with an occurrence we could not parse
    unresolved: set             # streams whose canonical width is not established
    ann_edits: list             # (start, end, replacement) for annotations
    lit_edits: list             # (tok, kind) approved literal rewrites
    edges: list                 # (left_pos, right_pos, op_text)


def _classify(text: str, exclude_streams=frozenset()):
    """Return (shrunk_streams:set[int], literal_edits:list[(tok, kind)], toks).

    Conservative supported-subset analysis. A stream is shrinkable only when every
    one of its occurrences is an operand of a supported equality/emptiness edge
    whose opposite operand carries the SAME declared canonical width, its own
    annotation is present and consistent everywhere, and nothing about it is
    unparsed. Comparing two operands of DIFFERENT canonical widths is never made
    to look well-typed by narrowing both sides.
    """
    plan = _plan(text, exclude_streams)
    return plan.shrunk, plan.lit_edits, _tokenize(text)


_VALUEISH = {"bvlit", "streamref", "num", "hexnum", "ident"}


def _equality_edges(toks: list) -> list:
    """(left_pos, right_pos, op_text) of each equality with two complete
    single-token operands. This rejects `= A B` (juxtaposition AND) and `= A'`."""
    n = len(toks)

    def _operand_complete(pos: int, outward: int) -> bool:
        j = pos + outward
        if j < 0 or j >= n:
            return True
        nb = toks[j]
        if nb.kind in _VALUEISH:
            return False
        if nb.kind == "op" and nb.text in _DISQ_OPS:
            return False
        return True

    edges = []
    for pos, t in enumerate(toks):
        if t.kind == "op" and t.text in _EQ_OPS:
            if pos - 1 < 0 or pos + 1 >= n:
                continue
            if not _operand_complete(pos - 1, -1) or not _operand_complete(pos + 1, +1):
                continue          # compound operand -> outside the supported fragment
            if _type_follows(toks, pos + 2) or (pos >= 2 and toks[pos - 1].text == "]"):
                continue          # the type of an operand is not part of its token
            edges.append((pos - 1, pos + 1, t.text))
    return edges


def _bare_ref_widths(toks: list, edges: list) -> dict:
    """Width of each bare stream reference, by token position: the canonical
    width of the stream, else the one width that all its equality partners declare."""
    partners: dict = {}
    for lpos, rpos, _op in edges:
        partners.setdefault(lpos, []).append(rpos)
        partners.setdefault(rpos, []).append(lpos)
    widths = {}
    for pos, t in enumerate(toks):
        if t.kind != "streamref":
            continue
        ref = _ref_of(t, pos)
        if ref is None or ref.width >= 0:
            continue
        canonical = _canonical_width_for(ref.index) if ref.io == "i" else None
        if canonical is not None:
            widths[pos] = canonical
            continue
        found = set()
        for other in partners.get(pos, ()):
            ot = toks[other]
            if ot.kind == "bvlit":
                info = _lit_of(ot)
                if info is not None:
                    found.add(info["width"])
            elif ot.kind == "streamref":
                oref = _ref_of(ot, other)
                if oref is not None and oref.width >= 0:
                    found.add(oref.width)
        if len(found) == 1:
            widths[pos] = found.pop()
    return widths


def _plan(text: str, exclude_streams=frozenset()) -> _Plan:
    toks = _tokenize(text)
    edges = _equality_edges(toks)
    bare_widths = _bare_ref_widths(toks, edges)

    refs: list = []
    occurrences: dict = {}
    unknown: set = set()
    for pos, t in enumerate(toks):
        if t.kind == "streamref":
            ref = _ref_of(t, pos)
            if ref is not None and pos in bare_widths:
                # The rewrite inserts the annotation right after the `]`.
                at = t.start + _STREAMREF_RE.match(t.text).end()
                ref = replace(ref, width=bare_widths[pos], ann_start=at, ann_end=at)
            if ref is None:
                # a streamref-shaped token we cannot parse: disqualify loudly
                m = re.match(r"([io])(\d+)", t.text)
                if m and m.group(1) == "i":
                    unknown.add(int(m.group(2)))
                continue
            refs.append(ref)
            if ref.io == "i":
                occurrences.setdefault(ref.index, []).append(ref)
        elif t.kind == "ident":
            m = _BARE_STREAM_IDENT_RE.match(t.text)
            if m and m.group(1) == "i":
                unknown.add(int(m.group(2)))  # `i12` with no `[...]` -> not understood

    ref_at = {r.pos: r for r in refs}
    edge_of: dict = {}
    for lpos, rpos, op in edges:
        edge_of.setdefault(lpos, []).append((rpos, op))
        edge_of.setdefault(rpos, []).append((lpos, op))

    def operand_width(pos):
        """Declared canonical width of a single-token operand, or None."""
        t = toks[pos]
        if t.kind == "streamref":
            ref = ref_at.get(pos)
            return None if ref is None or ref.width < 0 else ref.width
        if t.kind == "bvlit":
            info = _lit_of(t)
            return None if info is None else info["width"]
        if t.kind == "num" and t.text == "0":
            return 0      # bare zero: width-agnostic emptiness operand
        return None

    def is_zero_operand(pos):
        t = toks[pos]
        if t.kind == "num" and t.text == "0":
            return True
        if t.kind == "bvlit":
            info = _lit_of(t)
            return bool(info and info["is_zero"])
        return False

    # Per-stream resolution: one consistent, explicit, wide-enough annotation.
    unresolved: set = set(unknown)
    for sidx, occ in occurrences.items():
        widths = {r.width for r in occ}
        if -1 in widths or len(widths) != 1:
            unresolved.add(sidx)          # no width source or inconsistent -> never invent one
    candidates = set()
    for sidx, occ in occurrences.items():
        if sidx in unresolved or sidx in exclude_streams:
            continue
        if occ[0].width < MIN_SHRINK_WIDTH:
            continue
        candidates.add(sidx)

    def occurrence_ok(ref: _Ref, live: set) -> bool:
        partners = edge_of.get(ref.pos)
        if not partners:
            return False                              # not an equality operand
        if _enclosing_is_funccall(toks, ref.pos):
            return False
        for other_pos, _op in partners:
            # The engine compares the written widths, also that of a zero. Only
            # the bare zero (0) has none and takes the width of the stream.
            if operand_width(other_pos) not in (0, ref.width):
                return False
            if is_zero_operand(other_pos):
                continue
            ot = toks[other_pos]
            if ot.kind == "bvlit":
                continue
            if ot.kind == "streamref":
                oref = _ref_of(ot, other_pos)
                if oref is None or oref.io != "i" or oref.index not in live:
                    return False
                continue
            return False
        return True

    # Dependency closure, once, to a fixpoint.
    changed = True
    while changed:
        changed = False
        for sidx in list(candidates):
            if not all(occurrence_ok(r, candidates) for r in occurrences[sidx]):
                candidates.discard(sidx)
                changed = True

    # Literal edits derive from the SETTLED set, in both orientations.
    lit_edits = []
    seen_lit = set()
    for sidx in candidates:
        for ref in occurrences[sidx]:
            for other_pos, _op in edge_of.get(ref.pos, []):
                if other_pos in seen_lit:
                    continue
                ot = toks[other_pos]
                if ot.kind == "bvlit":
                    info = _lit_of(ot)
                    if info is None:
                        continue
                    seen_lit.add(other_pos)
                    lit_edits.append((ot, "zero" if info["is_zero"] else "hex"))
                elif ot.kind == "num" and ot.text == "0":
                    seen_lit.add(other_pos)
                    lit_edits.append((ot, "zero"))

    return _Plan(
        shrunk=candidates,
        refs=refs,
        unknown_streams=unknown,
        unresolved=unresolved,
        ann_edits=[],
        lit_edits=lit_edits,
        edges=edges,
    )


def wide_input_streams(text: str) -> frozenset:
    """Input streams referenced at >= MIN_SHRINK_WIDTH, from a standalone scan.

    Used on the fallback paths so a classifier failure cannot report a falsely
    empty set.
    """
    out = set()
    try:
        toks = _tokenize(_read(text or ""))
        bare_widths = _bare_ref_widths(toks, _equality_edges(toks))
        for pos, t in enumerate(toks):
            if t.kind != "streamref":
                continue
            ref = _ref_of(t, pos)
            if ref is None or ref.io != "i":
                continue
            width = bare_widths.get(pos, ref.width)
            if width >= MIN_SHRINK_WIDTH:
                out.add(ref.index)
    except Exception:  # a scan must never break the eval path
        pass
    return frozenset(out)


def declared_input_widths(text: str) -> dict:
    """{stream: width} of each input stream that `text` declares at one width only."""
    found: dict = {}
    try:
        toks = _tokenize(_read(text or ""))
        bare_widths = _bare_ref_widths(toks, _equality_edges(toks))
        for pos, t in enumerate(toks):
            if t.kind != "streamref":
                continue
            ref = _ref_of(t, pos)
            if ref is None or ref.io != "i":
                continue
            width = bare_widths.get(pos, ref.width)
            if width >= 0:
                found.setdefault(ref.index, set()).add(width)
    except Exception:  # a scan must never break the eval path
        return {}
    return {s: ws.pop() for s, ws in found.items() if len(ws) == 1}


def untyped_input_streams(text: str) -> frozenset:
    """Input streams with a bare reference that has no width source.

    The engine infers the width of such a reference from its context, so it
    cannot follow a stream that another rule made shrunk.
    """
    out = set()
    try:
        toks = _tokenize(_read(text or ""))
        bare_widths = _bare_ref_widths(toks, _equality_edges(toks))
        for pos, t in enumerate(toks):
            if t.kind != "streamref" or pos in bare_widths:
                continue
            ref = _ref_of(t, pos)
            if ref is not None and ref.io == "i" and ref.width < 0:
                out.add(ref.index)
    except Exception:  # a scan must never break the eval path
        pass
    return frozenset(out)


#: Engine report codes of a type-inference failure: type_error and
#: missing_type_information in the diagnostics of the parser library.
TYPE_INFERENCE_CODES = frozenset({4, 8})


def untyped_shrunk_hint(rule_text: str, shrunk_streams, codes):
    """The author's fix for a type-inference failure at a bare reference to a
    shrunk stream, or None for any other refusal."""
    if not TYPE_INFERENCE_CODES.intersection(codes or ()):
        return None
    streams = set(shrunk_streams) & untyped_input_streams(rule_text)
    return untyped_shrunk_stream_error(streams) if streams else None


def untyped_shrunk_stream_error(streams) -> str:
    """The author-facing reason for a rule the engine refused because a bare
    reference met a stream this node runs shrunk."""
    names = ", ".join(f"i{i}" for i in sorted(streams))
    forms = ", ".join(f"i{i}[t]:bv[384]" for i in sorted(streams))
    return (
        f"The rule references {names} without a width, and another rule makes "
        f"this node run {names} shrunk, so the engine cannot infer the width. "
        f"Write {forms} (or the width of the stream values) at every reference."
    )


# --- Rewrite ------------------------------------------------------------------

def _shrunk_streamref_text(tok: _Tok, width: int) -> str:
    """Back-compat helper. Rewrites ONLY the type annotation, preserving the time
    expression -- `i12[t-1]:bv[384]` must not become `i12[t]:bv[W]`."""
    ref = _ref_of(tok, -1)
    if ref is None:
        return tok.text
    return f"{ref.io}{ref.index}[{ref.time_expr}]:bv[{width}]"


def _apply_edits(text: str, edits: list) -> str:
    """edits: list of (start, end, replacement). Applied right-to-left."""
    for start, end, repl in sorted(edits, key=lambda e: e[0], reverse=True):
        text = text[:start] + repl + text[end:]
    return text


class ShrinkAuditFailure(Exception):
    """The rewrite did not match the plan. The classifier and the rewriter
    disagree, which is the invariant this module rests on -- never dispatch."""


def _audit(canonical: str, runtime: str, plan: _Plan, width: int, id_by_pos: dict) -> None:
    """Independent edit-coverage audit.

    Deliberately does NOT re-run the classifier on the rewritten text -- that would
    share its blind spots. It compares the tokens actually produced against the
    ORIGINAL occurrence/type information: only approved type-annotation and
    literal-payload spans may differ, every other token is identical, time
    expressions are unchanged, and each literal substitution matches the plan.
    """
    before = _tokenize(canonical)
    after = _tokenize(runtime)
    if len(before) != len(after):
        raise ShrinkAuditFailure(
            f"token count changed: {len(before)} -> {len(after)}"
        )
    approved_lit = {tok.start: kind for tok, kind in plan.lit_edits}
    covered = {s: 0 for s in plan.shrunk}
    for pos, (b, a) in enumerate(zip(before, after)):
        if b.kind != a.kind:
            approved_zero = (
                b.kind == "num" and a.kind == "bvlit"
                and approved_lit.get(b.start) == "zero"
            )
            if not approved_zero:
                raise ShrinkAuditFailure(f"token {pos} kind {b.kind} -> {a.kind}")
        if b.text == a.text:
            if b.kind in ("bvlit", "num") and b.start in approved_lit:
                raise ShrinkAuditFailure(f"planned literal at {pos} was not rewritten")
            continue
        # Changed: it must be an approved annotation or literal-payload edit.
        if b.kind == "streamref":
            rb, ra = _ref_of(b, pos), _ref_of(a, pos)
            if rb is None or ra is None:
                raise ShrinkAuditFailure(f"unparsable streamref at {pos}")
            if rb.io != ra.io or rb.index != ra.index:
                raise ShrinkAuditFailure(f"stream identity changed at {pos}")
            if rb.time_expr != ra.time_expr:
                raise ShrinkAuditFailure(
                    f"time expression changed at {pos}: {rb.time_expr} -> {ra.time_expr}"
                )
            if rb.index not in plan.shrunk:
                raise ShrinkAuditFailure(f"unplanned stream rewrite at {pos}")
            if ra.width != width:
                raise ShrinkAuditFailure(
                    f"stream {rb.index} rewritten to bv[{ra.width}], expected bv[{width}]"
                )
            covered[rb.index] = covered.get(rb.index, 0) + 1
        elif b.kind in ("bvlit", "num"):
            kind = approved_lit.get(b.start)
            if kind is None:
                raise ShrinkAuditFailure(f"unplanned literal rewrite at {pos}")
            info = _lit_of(a)
            if info is None:
                raise ShrinkAuditFailure(f"rewritten literal at {pos} is not a valid constant")
            if info["width"] != width:
                raise ShrinkAuditFailure(
                    f"literal at {pos} rewritten at bv[{info['width']}], expected bv[{width}]"
                )
            expected = 0 if kind == "zero" else id_by_pos.get(b.start)
            if expected is None or info["value"] != expected:
                raise ShrinkAuditFailure(
                    f"literal at {pos} encodes {info['value']}, plan said {expected}"
                )
        else:
            raise ShrinkAuditFailure(f"unapproved change at token {pos}: {b.text!r} -> {a.text!r}")
    # One width for both operands hides a pair that the engine refuses.
    ref_widths = {r.pos: r.width for r in plan.refs}

    def written_width(pos):
        tok = before[pos]
        if tok.kind == "num" and tok.text == "0":
            return None           # the bare zero takes the width of its partner
        if tok.kind == "bvlit":
            info = _lit_of(tok)
            return info["width"] if info else -1
        return ref_widths.get(pos, -1)

    for lpos, rpos, _op in plan.edges:
        if before[lpos].text == after[lpos].text and before[rpos].text == after[rpos].text:
            continue
        if len({written_width(lpos), written_width(rpos)} - {None}) != 1:
            raise ShrinkAuditFailure(f"operands {lpos} and {rpos} have two widths")
    # The screen must read the same operands after the rewrite. A text that
    # the screen cannot read, such as a genesis rule with a lookback, is free.
    from consensus.rule_fragment import one_spelling
    if one_spelling(canonical) == canonical and one_spelling(runtime) != runtime:
        raise ShrinkAuditFailure("the screen reads other operands in the rewritten text")
    # Every occurrence of a shrunk stream must have been rewritten.
    for sidx in plan.shrunk:
        want = sum(1 for r in plan.refs if r.io == "i" and r.index == sidx)
        if covered.get(sidx, 0) != want:
            raise ShrinkAuditFailure(
                f"stream {sidx}: rewrote {covered.get(sidx, 0)} of {want} occurrences"
            )


def prepare_rule(full_width_text: str, exclude_streams=frozenset()) -> PreparedTauSpec:
    """Produce the canonical/runtime split for a normalized full-width rule.

    On DB/intern failure, or on any audit failure, the whole spec falls back to
    full-width (shrink disabled, all-or-nothing -- never a partial mix). MAY raise
    ShrinkWidthOverflow if a rule literal interns to an id beyond the current
    process width -- propagated deliberately so the node can re-exec (do not swallow).
    """
    canonical = full_width_text or ""
    if not canonical.strip():
        return PreparedTauSpec(canonical, canonical, False, frozenset(), frozenset())

    width = current_shrink_width()

    read = _read(canonical)
    try:
        plan = _plan(read, exclude_streams)
    except Exception as exc:  # classifier must never break the eval path
        logger.warning("tau_shrink: classify failed, disabled reason=%s", exc)
        return PreparedTauSpec(
            canonical, canonical, False, frozenset(), wide_input_streams(canonical)
        )

    if not plan.shrunk and not plan.lit_edits:
        return PreparedTauSpec(
            canonical, canonical, False, frozenset(), wide_input_streams(canonical)
        )

    # Intern ALL literals first (all-or-nothing). On DB failure: full-width.
    # ShrinkWidthOverflow is NOT caught here -- it must propagate to trigger re-exec.
    edits = []
    id_by_pos = {}
    try:
        for tok, kind in plan.lit_edits:
            if kind == "zero":
                id_by_pos[tok.start] = 0
                edits.append((tok.start, tok.end, f"{{ 0 }}:bv[{width}]"))
            else:
                info = _lit_of(tok)
                id_num = intern_value(info["hex_digits"], info["width"])
                id_by_pos[tok.start] = id_num
                edits.append((tok.start, tok.end, f"{{ {id_num} }}:bv[{width}]"))
    except ShrinkUnavailable as exc:
        logger.warning("tau_shrink: intern failed, disabled reason=%s", exc)
        return PreparedTauSpec(
            canonical, canonical, False, frozenset(), wide_input_streams(canonical)
        )

    # Annotation-only rewrites, every occurrence of every shrunk stream.
    for ref in plan.refs:
        if ref.io != "i" or ref.index not in plan.shrunk:
            continue
        if ref.ann_start < 0:
            # an occurrence with no width source never reaches here (it is
            # unresolved), but fail closed rather than synthesize a type.
            logger.error("tau_shrink: unannotated occurrence of shrunk i%s", ref.index)
            return PreparedTauSpec(
                canonical, canonical, False, frozenset(), wide_input_streams(canonical)
            )
        edits.append((ref.ann_start, ref.ann_end, f":bv[{width}]"))

    runtime_text = _apply_edits(read, edits)

    try:
        _audit(read, runtime_text, plan, width, id_by_pos)
    except ShrinkAuditFailure as exc:
        # NOT a fallback. Choosing an unoptimized representation is legitimate when
        # the fragment is merely unsupported; this is the implementation violating
        # its own edit plan, and the full-width text it would fall back to can be
        # incompatible with a width this process already committed to. Surface it
        # as a preparation failure and let the caller decide, rather than
        # dispatching something nobody checked.
        logger.error("tau_shrink: preparation failed its own edit audit: %s", exc)
        raise

    logger.info(
        "tau_shrink: shrunk %d literals, streams=%s, width=bv[%d]",
        len(plan.lit_edits),
        sorted(plan.shrunk),
        width,
    )
    wide_left = frozenset(
        r.index for r in plan.refs
        if r.io == "i" and r.width >= MIN_SHRINK_WIDTH and r.index not in plan.shrunk
    )
    return PreparedTauSpec(
        canonical, runtime_text, True, frozenset(plan.shrunk), wide_left
    )



# --- Stream value shrink ------------------------------------------------------


class RuntimeEncoded(str):
    """A stream value that is ALREADY in runtime (interned) form.

    W4: the adapter must never guess. Previously a bare decimal was assumed to be
    an internal id and passed through, so an externally supplied canonical `"1"`
    compared equal to whichever 384-bit address happened to hold interned id 1.
    Re-normalising an already-encoded value is a real internal need, so it gets an
    explicit, distinguishable type instead of a heuristic.
    """
    __slots__ = ()

_STREAM_LITERAL_RE = re.compile(r"^\{\s*([^{}]*?)\s*\}\s*:\s*bv\[\s*(\d+)\s*\]$")

# The engine reads more in an input value than the rule screen admits in a rule:
# 0x in braces, spaces inside a type, a type with no width, a final period, \v
# and \f. It refuses #X and #B.
_NUMBER_RE = re.compile(
    r"(?P<dec>[0-9]+)|(?:#x|0[xX])(?P<hex>[0-9a-fA-F]+)|(?:#b|0[bB])(?P<bin>[01]+)")
_VALUE_WS = " \t\r\n\v\f"
#: Decimal digits of a number, with no leading zero. A stream of 384 bits needs
#: 116, and int() has a limit that is a setting of the process.
_MAX_DECIMAL_DIGITS = 200


def _number(text: str):
    """The number that the engine reads from `text`, a constant with no braces, or None."""
    m = _NUMBER_RE.fullmatch(text)
    if m is None:
        return None
    digits = m.group(m.lastgroup).lstrip("0") or "0"
    if m.lastgroup == "dec" and len(digits) > _MAX_DECIMAL_DIGITS:
        return None
    return int(digits, {"dec": 10, "hex": 16, "bin": 2}[m.lastgroup])


def stream_number(text: str, width: int):
    """The number that the engine reads from the input value `text` on a stream of
    `width` bits, or None when the engine refuses the value."""
    if text.startswith("{"):
        text, closed, tail = text[1:].partition("}")
        tail = tail.translate(dict.fromkeys(map(ord, _VALUE_WS))).removesuffix(".")
        if not closed or tail not in ("", ":bv", f":bv[{width}]"):
            return None
        text = text.strip(_VALUE_WS)
    number = _number(text)
    return None if number is None or number >> width else number


def shrink_stream_value(value, stream_index: int, shrunk_streams,
                        declared_widths=None) -> str:
    """Encode ONE canonical input-stream value for the runtime representation.

    The native engine expects input-stream VALUES as BARE constants (`1`, `#x..`)
    -- never the `{ .. }:bv[N]` wrapper, which is in-spec literal syntax only.

    For a stream in `shrunk_streams` the value is interned BY VALUE at the
    stream's declared canonical width. A bare decimal is a canonical value like
    any other; it is NOT accepted as an internal id, because an external caller
    can supply one (apply forwards user custom inputs here). Pass a
    `RuntimeEncoded` when the value is genuinely already encoded.

    `declared_widths` maps a stream to the width its rules declare. With a known
    width, each form of a number that the engine reads is interned at that width,
    and a value that does not fit it stays as it is, so the engine refuses it as a
    full-width stream does.

    Raises ShrinkUnavailable if a value that MUST shrink cannot be interned --
    callers fail closed rather than feed a mixed-width convention.
    """
    if isinstance(value, RuntimeEncoded):
        return str(value)
    text = "" if value is None else str(value).strip()
    if stream_index not in shrunk_streams or not text:
        return text

    declared = (declared_widths or {}).get(stream_index) or _canonical_width_for(stream_index)
    m = _STREAM_LITERAL_RE.match(text)
    if m:
        inner = m.group(1).strip()
        # A full-width step drops the type of an input value.
        width = declared if declared is not None else int(m.group(2))
        if width < MIN_SHRINK_WIDTH:
            return text
    else:
        # bare constant: canonical value at the stream's shrink-eligible width
        inner = text
        width = declared

    number = _number(inner)
    if number is None or width is None:
        return text

    if number == 0:
        return "0"
    if number >> width:
        return text
    # Extra leading zeros must not give a second key for the same value.
    return str(intern_value(format(number, "x"), width))


# Canonical widths for shrink-eligible input streams. A bare stream value has no
# declared width of its own, and the intern key is width-tagged, so the adapter
# needs the stream's canonical width to land on the same id as the rule literal.
_CANONICAL_STREAM_WIDTHS = {3: 384, 4: 384, 12: 384}
for _slot in range(18, 26):
    _CANONICAL_STREAM_WIDTHS[_slot] = 384


def _canonical_width_for(stream_index: int):
    return _CANONICAL_STREAM_WIDTHS.get(stream_index)


def expand_output_value(value, output_index=None) -> str:
    """Identity.

    W4: the previous implementation guessed that an ordinary numeric output was a
    leaked interned id whenever that number happened to exist in the intern table
    -- numeric overlap is not provenance, and an ordinary fee could be diagnosed
    as a leak. The optimization is instead RESTRICTED so encoded values cannot
    reach an output at all: `_plan` only ever treats INPUT streams as candidates,
    and an equality whose opposite operand is an output stream disqualifies the
    component. So there is nothing here to expand, and nothing to guess about.
    """
    return "" if value is None else str(value).strip()