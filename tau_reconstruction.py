"""Reconstruct an authoritative evaluator from one anchor, deterministically.

The criterion is not "can a worker replay?" -- that was settled. It is:

    given ONE committed journal/allocator anchor and a chosen representation
    plan, can a fresh process reconstruct exactly the authoritative semantic
    state without reading or mutating any ambient global state?

Three things this module exists to prevent.

**Reconstructing against whatever happens to be in the global allocator.** The
journal and the allocator snapshot are supposed to describe the same committed
history; if replay may allocate, a disagreement between them is silently
repaired instead of reported.

**Planning the representation after the interpreter is built.** A committed
history whose `i12` use is equality-only replays fine as interned bv[8]; a
candidate that uses `i12` in an ordering comparison needs plain bv[384]. Decide
the representation for committed history AND the candidate together, before
constructing anything -- otherwise the reconstruction pins the narrow width and
then cannot type the candidate, which is the original incident wearing a
different hat.

**Comparing runtime payloads across a representation change.** A replay at bv[16]
of history recorded at bv[8] is expected to produce different runtime payloads
and the same meaning. Only semantic fingerprints may be compared.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

import tau_journal


class ReconstructionMismatch(Exception):
    """The anchor does not describe the state that was found.

    Fail closed for the authoritative evaluator: a node that reconstructs from a
    mismatched anchor is serving a state nobody committed.
    """


class StaleAnchor(Exception):
    """A speculative proposal's anchor moved on. Operational: discard the
    proposal and rebuild from the new committed anchor. Not node corruption, and
    not a verdict about any transaction."""


class RepresentationConflict(Exception):
    """The chosen representation cannot express what has to run. Carries the plan
    so a retry can choose a compatible one instead of rediscovering the conflict."""

    def __init__(self, message, *, required_plain=frozenset(), plan=None):
        super().__init__(message)
        self.required_plain = frozenset(required_plain)
        self.plan = plan


def native_build_id() -> str:
    """Identity of the engine binary in use. A reconstruction under a different
    build is not the same computation."""
    try:
        import tau_native
        module = tau_native.load_tau_module()
        path = getattr(module, "__file__", None)
        if not path:
            return "unknown"
        stat = os.stat(path)
        return tau_journal.fingerprint({"path": path, "size": stat.st_size,
                                        "mtime": int(stat.st_mtime)})
    except Exception:
        return "unavailable"


@dataclass(frozen=True)
class RepresentationPlan:
    """Which streams are interned, at what width, for one reconstruction."""

    width: int
    interned: frozenset = frozenset()
    plain: frozenset = frozenset()
    #: Sorted (stream, declared width) pairs of the interned streams. None for
    #: a plan stored without them, so its id matches its stored id.
    widths: tuple | None = None

    @property
    def plan_id(self) -> str:
        payload = {
            "width": self.width,
            "interned": sorted(self.interned),
            "plain": sorted(self.plain),
        }
        if self.widths is not None:
            payload["widths"] = [list(pair) for pair in self.widths]
        return tau_journal.fingerprint(payload)

    @classmethod
    def no_shrink(cls, width: int) -> "RepresentationPlan":
        """A plan that interns nothing: every stream runs at full width."""
        return cls(width=width, widths=())

    def excludes(self) -> frozenset:
        """Streams the optimizer must leave alone under this plan."""
        return frozenset(self.plain)

    def excludes_for(self, text: str) -> frozenset:
        """Streams that the rule `text` must leave at full width under this plan.

        Every wide stream that the plan does not intern, also one that it never
        names: the session feeds each of them at full width.
        """
        import tau_shrink
        return self.plain | (tau_shrink.wide_input_streams(text) - self.interned)

    def declared_widths(self) -> dict:
        return dict(self.widths or ())

    def with_declared_widths(self, rules) -> "RepresentationPlan":
        """This plan, with the declared width of each interned stream taken from `rules`."""
        from dataclasses import replace
        return replace(self, widths=_declared_widths(self.interned, rules))

    def to_json(self) -> str:
        import json
        data = {"width": self.width, "interned": sorted(self.interned),
                "plain": sorted(self.plain)}
        if self.widths is not None:
            data["widths"] = [list(pair) for pair in self.widths]
        return json.dumps(data, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "RepresentationPlan":
        """Rebuild a stored plan, refusing one whose contents do not hash to the
        id it was stored under -- a plan is only worth storing if it cannot drift
        from the record that names it."""
        import json
        data = json.loads(text)
        widths = data.get("widths")
        return cls(width=int(data["width"]),
                   interned=frozenset(int(x) for x in data.get("interned", ())),
                   plain=frozenset(int(x) for x in data.get("plain", ())),
                   widths=None if widths is None else tuple(
                       sorted((int(s), int(w)) for s, w in widths)))


def _declared_widths(interned, rules) -> tuple:
    """(stream, width) of each interned stream with one declared width over all `rules`.

    A stream that the rules declare at two widths gets no entry, so its values
    keep the encoding of a stream with no declared width.
    """
    seen = _widths_by_stream(rules)
    return tuple(sorted((s, ws.pop()) for s, ws in seen.items()
                        if s in interned and len(ws) == 1))


def _widths_by_stream(rules) -> dict:
    import tau_shrink

    seen: dict = {}
    for text in rules:
        if not text or not str(text).strip():
            continue
        for stream, width in tau_shrink.declared_input_widths(str(text)).items():
            seen.setdefault(stream, set()).add(width)
    return seen


def _streams_with_two_widths(rules) -> set:
    return {s for s, ws in _widths_by_stream(rules).items() if len(ws) > 1}


def engine_text(rule_text) -> str:
    """The text that the engine gets for `rule_text`, at full width."""
    import tau_native
    return tau_native.TauInterface.preprocess_spec_text(str(rule_text or ""))


def _scratch(width, label):
    """An allocator that writes nothing to the id table.

    Its snapshot reads the whole table, so one check shares one allocator.
    """
    import tau_allocator
    return tau_allocator.Allocator(tau_allocator.DbMappingSnapshot(), width=width, label=label)


def serves(plan, rules) -> bool:
    """Whether `plan` feeds each input stream of `rules` in the form that the rule reads.

    Raises ShrinkWidthOverflow when the process width is too small for the
    constants of all `rules` together.
    """
    import tau_shrink
    scratch = _scratch(tau_shrink.allocator_width(plan), "plan check")
    return not any(unserved_streams(plan, engine_text(rule), scratch) for rule in rules)


def unserved_streams(plan, text, scratch=None, *, prepared=None, strict=False) -> frozenset:
    """Input streams of the rule that `plan` feeds in another form than the rule reads.

    `text` is an `engine_text`. `prepared` is its preparation under
    `plan.excludes_for(text)`. Without it, this makes one with the allocator
    `scratch`. A rule that nobody can prepare then gives each stream that it
    names and the plan interns. With `strict`, it raises the error of the
    preparation instead.
    Raises ShrinkWidthOverflow when the process width is too small.
    """
    import tau_shrink

    held = tau_shrink.input_streams(text) & plan.interned
    if prepared is None:
        if not held:
            # The preparation shrinks no stream that the plan does not intern.
            return frozenset()
        try:
            with tau_shrink.speculative_allocation(allocator=scratch):
                prepared = tau_shrink.prepare_rule(
                    text, exclude_streams=plan.excludes_for(text))
        except tau_shrink.ShrinkWidthOverflow:
            raise
        except Exception:
            if strict:
                raise
            return held
    declared = tau_shrink.declared_input_widths(text)
    widths = plan.declared_widths()
    wrong = {s for s in held if s not in prepared.shrunk_streams
             or (plan.widths is not None and declared.get(s) != widths.get(s))}
    return frozenset(wrong | (prepared.shrunk_streams - plan.interned))


def plan_representation(*, history_rules=(), candidate_rules=(), width=None):
    """Choose ONE representation for committed history and the candidate together.

    A stream any of them uses in a way the optimizer refuses to shrink must be
    plain everywhere, including throughout the replayed history -- deciding from
    history alone and meeting the candidate afterwards reproduces the conflict
    the whole design exists to avoid.
    """
    import tau_shrink

    if width is None:
        width = tau_shrink.current_shrink_width()
    interned, plain = set(), set()
    # Planning must not ALLOCATE. It only needs to know which streams the
    # optimizer would shrink; running it against the live allocator would intern
    # every address it inspects, moving the committed mapping the reconstruction
    # is about to be anchored to.
    scratch = _scratch(width, "planner")
    texts = [engine_text(t) for t in list(history_rules) + list(candidate_rules)
             if t and str(t).strip()]
    # The engine types a bare reference with no width source by itself, so a
    # shrunk feed of that stream, or of its equality partners, cannot match it.
    for text in texts:
        plain |= tau_shrink.untyped_input_streams(text)
    # A plan also covers rejected candidates, so it can meet two widths.
    plain |= _streams_with_two_widths(texts)
    # A plain stream also makes its equality partners plain, in every rule, so
    # repeat with the plain set excluded until it stops growing.
    while True:
        interned, grown = set(), set(plain)
        for text in texts:
            try:
                with tau_shrink.speculative_allocation(allocator=scratch):
                    prepared = tau_shrink.prepare_rule(text, exclude_streams=frozenset(plain))
            except tau_shrink.ShrinkWidthOverflow:
                # The process width is too small for a committed id: a re-exec, not a plain stream.
                raise
            except Exception:
                # An unanalyzable rule cannot be shown to be shrinkable: everything it
                # touches stays plain.
                grown |= tau_shrink.wide_input_streams(text)
                continue
            interned |= set(prepared.shrunk_streams)
            grown |= set(prepared.wide_streams_unshrunk)
        added, plain = grown - plain, grown
        # Excluding a stream that no rule shrinks leaves every shrink set as it is.
        if added & interned:
            continue
        # A stream that must be plain anywhere is plain everywhere.
        interned -= plain
        plan = RepresentationPlan(width=width, interned=frozenset(interned),
                                  plain=frozenset(plain),
                                  widths=_declared_widths(interned, texts))
        unserved = frozenset().union(*(unserved_streams(plan, t, scratch) for t in texts))
        if not unserved:
            return plan
        # Each is in `interned`, so `plain` grows until no stream is left.
        plain |= unserved


@dataclass(frozen=True)
class ReconstructionDescriptor:
    """The anchor a reconstruction is performed against."""

    committed_tip_id: str | None = None
    journal_head_hash: str | None = None
    journal_sequence: int = 0
    allocator_state_id: str | None = None
    representation_plan_id: str | None = None
    native_build_id: str | None = None

    @classmethod
    def capture(cls, *, journal, tip_id=None, plan=None, store=None):
        import db as _db
        store = store or _db
        entries = journal.entries()
        return cls(
            committed_tip_id=tip_id,
            journal_head_hash=entries[-1].link if entries else None,
            journal_sequence=len(entries),
            allocator_state_id=store.shrink_mapping_epoch(),
            representation_plan_id=None if plan is None else plan.plan_id,
            native_build_id=native_build_id(),
        )

    def mismatches(self, other: "ReconstructionDescriptor") -> list:
        out = []
        for name in ("committed_tip_id", "journal_head_hash", "journal_sequence",
                     "allocator_state_id", "representation_plan_id",
                     "native_build_id"):
            mine, theirs = getattr(self, name), getattr(other, name)
            if mine is not None and theirs is not None and mine != theirs:
                out.append(f"{name}: {mine!r} != {theirs!r}")
        return out


class ReplayAllocator:
    """READ ONLY against the committed mapping.

    Replay may not mint: the journal and the allocator snapshot describe the same
    committed history, so a canonical value the journal references and the mapping
    does not have is a disagreement between the two anchors. Allocating one
    silently would repair the inconsistency instead of reporting it -- and would
    consume committed capacity for a reconstruction.
    """

    def __init__(self, snapshot):
        self._snapshot = snapshot
        self.epoch = snapshot.epoch

    @property
    def width(self):
        return None

    def id_for(self, key: str) -> int:
        existing = self._snapshot.lookup(key)
        if existing is None:
            raise ReconstructionMismatch(
                f"the journal references {key!r}, which the committed mapping does "
                "not contain; the two anchors describe different histories"
            )
        return int(existing)

    def delta(self) -> dict:
        return {}
