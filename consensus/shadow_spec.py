"""Production shadow replay for the shared-spec rules view (issue #42).

Step 2 of the bounty-02 design. The effective shared spec -- the spec the
engine actually runs after pointwise revision -- cannot be read truthfully
from the append-only accumulation (`chain_state._application_rules_state`
stores submitted canonical text; a later unit can displace part of an
earlier one while both stay in the text), and it must not be scraped from
the live interpreter either: that process's composed spec is eval-only,
possibly shrunk to a node-local width, and per the warnings at its
assignment sites is never hashed or persisted.

So the node keeps a second, isolated TauInterface -- the *shadow* --
genesis-booted from the same program file as the live interpreter and
advanced at block commit with the rule revisions of the committed
journal (tau_journal_v1), in journal order. The journal -- not the
accumulation -- is the feed source because the two disagree exactly
where it matters: the accumulation dedups exact units, so a unit that
is submitted, displaced, and submitted AGAIN (a resend) enters it only
once, while the engine applies the rule per transaction and ends up
running the resent unit. The journal records every application,
resends included, so a shadow fed from it tracks what the engine last
applied. After each block whose journal delta carries rule revisions,
the shadow's normalized spec is snapshotted as {height, shadow_revision,
normalized_text, sha256(normalized_text)} and persisted
(db.spec_snapshots); the `getaccountrules` view is served from those
snapshots, never from the live process and never from submitted text.

Registry-routed (clause) transactions are routed before they reach the
evaluator session, so they record no journal revision and never advance
the shadow -- the shadow's revision stream therefore also cross-checks
the routing split. A rebuild replays the committed journal from
sequence 0 through a fresh shadow and reproduces the same snapshots,
which is what makes two nodes' views comparable byte-for-byte.

The driver sits behind the same interface the node already uses for the
live engine (`TauInterface.communicate` / `get_current_spec`), so the
snapshot, persistence and view logic is testable against a scripted driver
where the native bindings are unavailable.

Step 3 (the survival ledger) reuses the same replay: `advance_journal`
records the per-unit steps of each block (the normalized text right
after each unit was fed), the commit path persists them with the
submitting tx's attribution (db.spec_unit_feeds), and the ledger is
recomputed from the canonical blocks' steps by diffing consecutive
texts at top-level conjunct granularity (`split_spec_fragments`).
Because only canonical blocks are replayed, a reorg that drops a
displacing block restores the displaced unit's status with no explicit
reversal records. The ledger's `holds` field is defined there
(db.get_survival_ledger): every fragment a unit determines is present
verbatim in the normalized text at the served height, where both
texts come from this driver's feed + get_current_spec at commit --
there is no read-time engine call.

Cost per block (review point 1): the shadow consumes exactly the
journal revisions recorded since its cursor -- in steady state, the
current block's revisions, at most one per rule transaction in the
block. Each revision costs one driver feed (TauInterface.communicate
through i0) plus one get_current_spec for the ledger step, and the
block's snapshot stores the full normalized text once. Nothing is
replayed per block as rules accumulate: the cursor is monotonic, the
in-process journal identification counts (does not re-stage) consumed
entries, and a restarted shadow's catch-up stops at the last RESET
(chain_state._journal_groups_after), so catch-up is bounded by the
journal since that reset. The expensive replay is restart/rebuild
only, never per read and never per block.
"""
import hashlib
import logging
import re
from typing import Callable, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Two live Tau interpreters in one process segfault under the engine's
# default tree-node GC floor (256): alternating feeds across interpreters
# collect nodes the other interpreter still roots. Raising the floor far
# above any spec this node builds keeps the collector from running while
# the shadow coexists with the live interpreter; tref budget 0 is the
# engine default (unlimited) and is set explicitly so a lowered budget
# elsewhere cannot refuse shadow steps.
_SHADOW_GC_MIN_SIZE = 100_000_000


def _raise_gc_floor(tau_native) -> None:
    module = getattr(tau_native, "tau", None)
    if module is None:
        return
    set_gc_min_size = getattr(module, "set_gc_min_size", None)
    if callable(set_gc_min_size):
        set_gc_min_size(_SHADOW_GC_MIN_SIZE)
    set_tref_budget = getattr(module, "set_tref_budget", None)
    if callable(set_tref_budget):
        set_tref_budget(0)


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


# --- normalized-spec fragments (the survival ledger's diff granularity) ---

_ASSIGN_FRAGMENT_RE = re.compile(r"^(o\d+\[t\](?::[A-Za-z]+\[\d+\])?)\s*=")
_ALWAYS_LINE_RE = re.compile(r"^always\s*\((?P<body>.*)\)\s*\.\s*$", re.DOTALL)


def _split_top_level(body: str, separator: str = "&&") -> List[str]:
    """Split `body` on `separator` occurrences at bracket depth 0.

    Separator search and bracket counting run in C (`str.find` /
    `str.count`) over each segment between separators: a per-character
    Python scan of the whole spec text at every feed step made the
    ledger recompute several times slower for no semantic gain. The
    depth at a separator is the bracket balance of everything before
    it, exactly as the character scan computed it.
    """
    parts: List[str] = []
    depth = 0
    start = 0
    pos = 0
    while True:
        index = body.find(separator, pos)
        if index < 0:
            break
        segment = body[pos:index]
        depth += (segment.count("(") + segment.count("[")
                  + segment.count("{") - segment.count(")")
                  - segment.count("]") - segment.count("}"))
        if depth == 0:
            parts.append(body[start:index])
            start = index + len(separator)
        pos = index + len(separator)
    parts.append(body[start:])
    return [p.strip() for p in parts if p.strip()]


def _strip_outer_parens(text: str) -> str:
    text = " ".join((text or "").split())
    while len(text) >= 2 and text[0] == "(" and text[-1] == ")":
        depth = 0
        wraps = True
        for index, ch in enumerate(text):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0 and index != len(text) - 1:
                    wraps = False
                    break
        if not wraps or depth != 0:
            break
        text = " ".join(text[1:-1].split())
    return text


def fragment_alternatives(fragment: str) -> List[str]:
    """The top-level alternatives of a disjunctive fragment, normalized.

    When two units meet on one output the engine may keep both as
    alternatives -- ``( o26 = { 7 } || o26 = { 3 } )`` -- instead of
    the later unit overwriting the earlier fragment. The earlier
    unit's fragment then survives verbatim as one alternative, and a
    last-writer fold over assignment fragments would wrongly read it
    as displaced. Only a fragment whose TOP-LEVEL operator is ``||``
    counts: a fragment buried inside an implication or a conjunction
    is not an alternative the engine kept, and returns [] here.
    Alternatives are whitespace-normalized with wrapping parentheses
    stripped, so they compare equal to the plain fragment text.
    """
    if "||" not in fragment:
        # No disjunction anywhere: the split below could only return
        # one part. This C-speed check matters -- the ledger calls
        # this for every fragment of every feed step, and almost all
        # fragments are plain assignments.
        return []
    body = _strip_outer_parens(fragment)
    parts = _split_top_level(body, separator="||")
    if len(parts) < 2:
        return []
    return [_strip_outer_parens(part) for part in parts]


def _fragment_key(fragment: str) -> str:
    """The ledger key of one top-level conjunct fragment.

    A fragment assigning one output stream (`oN[t]... = ...`) is
    keyed by its left-hand side. A disjunctive fragment whose
    top-level alternatives all assign the SAME output -- the form
    kept alternatives take, ``( o26 = { 7 } || o26 = { 3 } )`` --
    is keyed by that output too, parenthesized or not: keying the
    parenthesized form by its own text (it does not start with an
    assignment) left a later unit assigning that output over the
    unchanged disjunction determining no fragment at all in the
    survival ledger, so it read no_change / holds=true vacuously
    even after the disjunction collapsed to the other alternative.
    Any other fragment (a condition, an implication, a disjunction
    whose alternatives assign different outputs, ...) is keyed by
    its own text: it survives verbatim or not at all.
    """
    body = (_strip_outer_parens(fragment)
            if fragment.startswith("(") else fragment)
    assign = _ASSIGN_FRAGMENT_RE.match(body)
    if assign is None and "||" not in fragment:
        return fragment
    if assign is not None and "||" not in body:
        return assign.group(1)
    alternatives = fragment_alternatives(fragment)
    if not alternatives:
        # No top-level disjunction: a plain assignment whose
        # right-hand side contains a buried `||`, or a wrapped
        # assignment. Keyed by its left-hand side when it has one.
        return assign.group(1) if assign else fragment
    lhs = set()
    for alternative in alternatives:
        alt_assign = _ASSIGN_FRAGMENT_RE.match(alternative)
        if alt_assign is None:
            return fragment
        lhs.add(alt_assign.group(1))
    return lhs.pop() if len(lhs) == 1 else fragment


def _unwrap_always(text: str) -> Optional[str]:
    """The body of an exact ``always ( ... )`` / ``always ...`` text.

    None when the text is not one always-wrapped whole: in
    ``always ( a ) || always ( b )`` the first wrapper closes
    before the end, so this returns None and the caller handles
    the disjunction of wrappers instead.
    """
    match = re.match(r"^always\b\s*", text)
    if match is None:
        return None
    rest = text[match.end():].strip()
    if not rest.startswith("("):
        return rest or None
    depth = 0
    for index, ch in enumerate(rest):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                if index != len(rest) - 1:
                    return None
                return rest[1:-1].strip()
    return None


def _append_fragment(fragments: List[Tuple[str, str]],
                     fragment: str) -> None:
    # Fast path for the overwhelmingly common plain assignment
    # fragment: the ledger splits every feed step's full spec
    # text, so per-fragment overhead here is the read cost at
    # scale (evidence/measure_view_costs).
    assign = _ASSIGN_FRAGMENT_RE.match(fragment)
    if assign is not None and "||" not in fragment:
        fragments.append((assign.group(1), fragment))
    else:
        fragments.append((_fragment_key(fragment), fragment))


def _collect_always_fragments(text: str,
                              fragments: List[Tuple[str, str]]) -> None:
    """Fragments of a text carrying ``always`` beyond one wrapper.

    The form this exists for is a disjunction of always-wrapped
    alternatives, ``always ( a ) || always ( b )``: the plain
    line regex above is greedy, so it read that line's body as
    ``a ) || always ( b`` -- one fragment keyed by a's output
    with mutilated text and no alternatives, so neither unit's
    fragment survived verbatim in it. Here each alternative's
    wrapper is stripped and the disjunction is kept as one
    fragment, ``( a ) || ( b )``, keyed and read exactly like
    the same disjunction written inside one wrapper: a unit
    present verbatim as one alternative determines that
    alternative, a unit only entailed by an alternative
    determines the whole disjunction. An alternative body that
    is itself a conjunction is kept whole as one alternative,
    not split into conjuncts: its conjuncts are not top-level
    conjuncts of the spec text, so they do not survive verbatim
    as separate fragments (``holds`` reads the formula text,
    not entailment). ``always ( a ) && always ( b )`` likewise
    splits into the two wrappers' fragments.
    """
    body = _unwrap_always(text)
    if body is not None:
        _collect_always_fragments(body, fragments)
        return
    for conjunct in _split_top_level(text):
        body = _unwrap_always(conjunct)
        if body is not None:
            _collect_always_fragments(body, fragments)
            continue
        stripped = _strip_outer_parens(conjunct)
        if stripped != conjunct and "always" in stripped:
            _collect_always_fragments(stripped, fragments)
            continue
        parts = _split_top_level(stripped, separator="||")
        bodies = [_unwrap_always(_strip_outer_parens(part))
                  for part in parts]
        if len(parts) >= 2 and any(b is not None for b in bodies):
            fragment = " || ".join(
                f"( {body if body is not None else _strip_outer_parens(part)} )"
                for part, body in zip(parts, bodies))
            fragments.append((_fragment_key(fragment), fragment))
            continue
        _append_fragment(fragments, conjunct)


def _always_wrapper_closes_early(body: str) -> bool:
    """True when a ``)`` in `body` closes the line's always wrapper.

    `_ALWAYS_LINE_RE` is greedy: on ``always ( a ) || always
    ( b ).`` it takes ``a ) || always ( b`` as the body. Inside
    a real wrapper the parenthesis depth relative to the body
    never goes negative, so a closing paren at depth 0 is the
    wrapper's own, with more text after it. Segment counting
    runs in C, like `_split_top_level`.
    """
    depth = 0
    pos = 0
    while True:
        index = body.find(")", pos)
        if index < 0:
            return False
        segment = body[pos:index]
        depth += segment.count("(") - segment.count(")")
        if depth <= 0:
            return True
        depth -= 1
        pos = index + 1


def split_spec_fragments(text: str) -> List[Tuple[str, str]]:
    """Split a normalized spec text into its top-level conjunct fragments.

    Returns [(key, fragment)] in text order, keyed by
    `_fragment_key`: an assignment fragment -- including a
    disjunction of assignments to one output, parenthesized or
    not, and a disjunction of always-wrapped alternatives
    (``always ( a ) || always ( b )``, normalized to
    ``( a ) || ( b )``) -- by its left-hand side, because that
    stream assignment is the identity pointwise revision
    overwrites, so a later unit assigning the same stream
    displaces exactly that fragment; any other fragment by its
    own text. This is the granularity at which the survival
    ledger (db.get_survival_ledger) decides what of a submitted
    unit is still in force.
    """
    fragments: List[Tuple[str, str]] = []
    for line in (text or "").split("\n"):
        line = line.strip()
        if not line:
            continue
        match = _ALWAYS_LINE_RE.match(line)
        if "always" in line and (
                line.count("always") > 1
                or not line.startswith("always")
                or match is None
                or _always_wrapper_closes_early(match.group("body"))):
            _collect_always_fragments(
                line[:-1].strip() if line.endswith(".") else line,
                fragments)
            continue
        body = match.group("body") if match else line
        for fragment in _split_top_level(body):
            _append_fragment(fragments, fragment)
    return fragments


class TauInterfaceShadowDriver:
    """Drives a real `tau_native.TauInterface` as a shadow.

    Seeded from the node's program file exactly like the live interpreter
    (tau_manager builds `tau_direct_interface` from
    `config.TAU_PROGRAM_FILE`), then fed journal revision units through
    i0 via the interface's own `communicate` -- with
    `apply_rules_update=False`, because the shadow must not re-fire the
    rules handler (the units it is fed are already committed journal
    revisions; persisting them again is the live path's job, and the
    handler dedups anyway).
    """

    def __init__(self, program_file: Optional[str] = None):
        import config
        import tau_native

        self._tau_native = tau_native
        _raise_gc_floor(tau_native)
        self._interface = tau_native.TauInterface(
            program_file or config.TAU_PROGRAM_FILE
        )
        self._revision: Optional[int] = tau_native._interpreter_spec_revision(
            self._interface.interpreter
        )

    def feed(self, unit: str) -> Optional[Dict]:
        self._interface.communicate(
            rule_text=unit,
            target_output_stream_index=0,
            apply_rules_update=False,
        )
        receipt = getattr(self._interface, "last_revision_receipt", None)
        if receipt is not None and receipt.get("spec_revision_after") is not None:
            self._revision = receipt["spec_revision_after"]
        return receipt

    def current_spec(self) -> str:
        return self._interface.get_current_spec() or ""

    def spec_revision(self) -> Optional[int]:
        if self._revision is not None:
            return self._revision
        return self._tau_native._interpreter_spec_revision(
            self._interface.interpreter
        )


class ShadowDivergence(RuntimeError):
    """A replayed journal entry did not reproduce its recorded outcome."""


class ShadowSpec:
    """An isolated spec replay plus the snapshots it produces.

    Feed discipline is the whole correctness story, and there are two
    disciplines because there are two shapes of input:

    * `advance_journal` -- the production discipline. The input is one
      block's rule revisions from the committed journal, in journal
      order, and EVERY unit is fed, resends included: the engine
      applies a rule per transaction, so a unit that was displaced and
      then submitted again must be fed again or the shadow keeps
      showing the displacing unit. `journal_cursor` tracks how far
      into the durable journal this shadow has replayed, so a commit
      path can hand it only the groups it has not consumed.
    * `advance` -- the cumulative-group discipline, retained for
      `replay`: the input is a block's FULL unit list (the accumulation
      lines), so only never-seen units are fed. Feeding a cumulative
      list journal-style would re-apply earlier blocks' units after
      later ones and end on the wrong spec.
    """

    def __init__(self, driver, driver_factory=None):
        self._driver = driver
        self._driver_factory = driver_factory
        self._fed_units: List[str] = []
        self._fed_set = set()
        self._revision: Optional[int] = driver.spec_revision()
        self._text: str = driver.current_spec() or ""
        self._last_steps: List[Dict] = []
        self._journal_cursor: int = 0
        self._memory_cursor: int = 0
        self._journal_fed_blocks = set()

    # -- introspection ----------------------------------------------------

    @property
    def fed_units(self) -> List[str]:
        return list(self._fed_units)

    @property
    def last_steps(self) -> List[Dict]:
        """The per-unit steps of the most recent `advance`: one
        {unit, text_after, revision_after} per unit actually fed, in feed
        order. `text_after` is the shadow's normalized spec immediately
        after that unit -- the survival ledger's diff input, persisted per
        block by the commit path (db.spec_unit_feeds)."""
        return list(self._last_steps)

    @property
    def revision(self) -> Optional[int]:
        return self._revision

    @property
    def normalized_text(self) -> str:
        return self._text

    @property
    def journal_cursor(self) -> int:
        """How far into the durable committed journal this shadow has
        replayed (a tau_journal_v1 sequence number). Owned by the commit
        path: it reads the groups after the cursor, feeds them with
        `advance_journal`, and advances the cursor past each group. A
        fresh shadow starts at 0, so its first commit-path call replays
        the journal from the beginning -- the restart catch-up."""
        return self._journal_cursor

    @journal_cursor.setter
    def journal_cursor(self, value: int) -> None:
        self._journal_cursor = int(value)

    @property
    def memory_cursor(self) -> int:
        """How many of the in-process journal's accumulated revisions
        this shadow has consumed. The in-process journal carries no
        block attribution and no sequence numbers, so consumption is
        positional: the commit path identifies a block's revisions as
        the next unconsumed run matching the block's submissions and
        advances this cursor past it. Each entry is consumed at most
        once, in journal order -- a resent unit is a later entry, never
        a re-read of its first occurrence, so attribution follows the
        journal position rather than the unit text."""
        return self._memory_cursor

    @memory_cursor.setter
    def memory_cursor(self, value: int) -> None:
        self._memory_cursor = int(value)

    @property
    def journal_fed_blocks(self):
        """Block hashes whose journal revisions this shadow has already
        fed, owned by the commit path as double-record protection:
        feeding is NOT idempotent (a re-fed unit is a resend and changes
        the spec), so a block the recorder is called for twice -- a
        duplicate delivery, a rebuild re-recording a live block -- must
        feed its revisions once, unlike the old accumulation discipline
        where re-feeding was a dedup no-op."""
        return self._journal_fed_blocks

    # -- feeding ------------------------------------------------------------

    def _feed_one(self, unit: str, expected_outcome=None) -> None:
        """Feed one unit and record its step (the ledger's diff input).

        Fail closed: a journal revision was accepted when the chain
        committed it, so a replay receipt that is not accepted -- or
        whose outcome differs from the journal's recorded outcome --
        withholds the snapshot instead of serving a divergent text.
        """
        receipt = self._driver.feed(unit)
        if receipt is not None:
            if receipt.get("accepted") is False:
                raise ShadowDivergence(
                    f"shadow replay refused a committed revision: {receipt.get('outcome')}"
                )
            outcome = receipt.get("outcome")
            if expected_outcome and outcome and outcome != expected_outcome:
                raise ShadowDivergence(
                    f"shadow replay outcome {outcome} != journal outcome {expected_outcome}"
                )
        self._fed_units.append(unit)
        self._fed_set.add(unit)
        revision = None
        if receipt is not None:
            revision = receipt.get("spec_revision_after")
        if revision is None:
            revision = self._driver.spec_revision()
        if revision is not None:
            self._revision = revision
        elif self._revision is not None:
            self._revision += 1
        self._last_steps.append({
            "unit": unit,
            "text_after": self._driver.current_spec() or "",
            "revision_after": self._revision,
        })

    def reset(
        self,
        units: Iterable,
        *,
        height: int,
        block_hash: str,
    ) -> Optional[Dict]:
        """Re-initialize the shadow at a journal RESET (governance activation).

        Main collapses the evaluator to the program baseline plus the
        stored units (each exact text once, first-sent order). The
        shadow must do the same in a fresh driver: replaying the
        pre-reset revisions would keep a resent unit's later position
        and diverge (A,B,A must become A,B after the reset). Persist
        units are the application units and become ledger steps;
        non-persist units are consensus units fed for evaluator
        parity but not attributed to a submitter.
        """
        if self._driver_factory is None:
            raise ShadowDivergence("shadow reset needs a fresh driver factory")
        self._driver = self._driver_factory()
        self._fed_units = []
        self._fed_set = set()
        self._revision = self._driver.spec_revision()
        self._text = self._driver.current_spec() or ""
        self._last_steps = []
        fed = 0
        for raw in units or []:
            if isinstance(raw, (list, tuple)) and len(raw) >= 2:
                unit, persist = str(raw[0] or "").strip(), bool(raw[1])
            elif isinstance(raw, dict):
                unit = str(raw.get("text") or "").strip()
                persist = bool(raw.get("persist"))
            else:
                unit, persist = str(raw or "").strip(), True
            if not unit:
                continue
            before_steps = len(self._last_steps)
            self._feed_one(unit)
            if not persist and len(self._last_steps) > before_steps:
                self._last_steps.pop()
            fed += 1
        # Even an empty reset snapshots: the spec after it is the
        # program baseline, and serving the pre-reset snapshot at
        # this height would mislabel it as current.
        self._text = self._driver.current_spec() or ""
        return {
            "height": int(height),
            "block_hash": block_hash,
            "shadow_revision": self._revision,
            "normalized_text": self._text,
            "sha256": sha256_text(self._text),
            "reset": True,
        }

    def advance_journal(
        self,
        units: Iterable[str],
        *,
        height: int,
        block_hash: str,
        expected_outcomes: Optional[Iterable] = None,
    ) -> Optional[Dict]:
        """Feed one block's journal rule revisions, in journal order.

        Every unit is fed, including a unit this shadow has fed before:
        that is the resend case, where the engine re-applied a displaced
        unit and the running spec is that unit again. Returns the
        snapshot for this block if at least one revision was fed, else
        None -- a block whose rules all went to the clause registry
        records no journal revision, leaves the shadow untouched and
        records nothing.
        """
        self._last_steps = []
        fed = 0
        expected = list(expected_outcomes or [])
        for index, raw in enumerate(units or []):
            unit = (raw or "").strip()
            if not unit:
                continue
            self._feed_one(unit, expected[index] if index < len(expected) else None)
            fed += 1
        if not fed:
            return None
        self._text = self._driver.current_spec() or ""
        return {
            "height": int(height),
            "block_hash": block_hash,
            "shadow_revision": self._revision,
            "normalized_text": self._text,
            "sha256": sha256_text(self._text),
        }

    def advance(
        self,
        units: Iterable[str],
        *,
        height: int,
        block_hash: str,
    ) -> Optional[Dict]:
        """Feed the accumulation units this shadow has not seen yet.

        The cumulative-group discipline, retained for `replay`: the
        input is a block's full unit list, so a unit the list already
        contained is never re-fed. The commit path does NOT use this --
        it feeds per-block journal revisions with `advance_journal`,
        where re-feeding is the whole point.

        Returns the snapshot for this block if the accumulation changed
        (at least one new unit was fed), else None -- a block whose rules
        all went to the clause registry, or that carried no rules, leaves
        the shadow untouched and records nothing.
        """
        fresh: List[str] = []
        seen = set(self._fed_set)
        for raw in units or []:
            unit = (raw or "").strip()
            if unit and unit not in seen:
                seen.add(unit)
                fresh.append(unit)
        self._last_steps = []
        if not fresh:
            return None

        for unit in fresh:
            self._feed_one(unit)

        self._text = self._driver.current_spec() or ""
        return {
            "height": int(height),
            "block_hash": block_hash,
            "shadow_revision": self._revision,
            "normalized_text": self._text,
            "sha256": sha256_text(self._text),
        }

    # -- rebuild ------------------------------------------------------------

    @classmethod
    def replay(
        cls,
        driver_factory: Callable[[], object],
        unit_groups: Iterable,
    ):
        """Rebuild from block 0: a fresh shadow fed the same unit groups.

        `unit_groups` yields (height, block_hash, units) per block, in
        chain order, each block's units being its FULL unit list (the
        accumulation lines) -- the cumulative shape `advance` is the
        discipline for. Returns (shadow, snapshots) -- the snapshots a
        node replaying the persisted accumulation produces, which must
        equal the incremental ones snapshot-for-snapshot (same text,
        same sha256); that equality is the cross-node comparability
        claim. The production rebuild (chain_state.
        rebuild_shadow_from_journal) instead replays the journal's
        per-block revision groups with `advance_journal`.
        """
        shadow = cls(driver_factory())
        snapshots: List[Dict] = []
        for height, block_hash, units in unit_groups:
            snap = shadow.advance(units, height=height, block_hash=block_hash)
            if snap is not None:
                snapshots.append(snap)
        return shadow, snapshots
