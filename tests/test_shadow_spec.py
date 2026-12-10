"""Issue #42, step 2: the shadow replay and the getaccountrules view.

The view of active shared rules must come from the spec the engine runs,
not from the append-only accumulation: apply `o26={7} && o27={9}`, then
`o26={3}`, and the accumulation still contains BOTH units (it would still
show o26 = 7), while the running spec is `o26 = 3 && o27 = 9`. The node
therefore keeps an isolated shadow interface, advanced at commit with
exactly the units that entered the accumulation, and serves the view from
its normalized spec, snapshotted per block with its sha256.

The native tau module is not built in every environment, so -- exactly as
tests/test_rule_outcomes.py does for receipts -- the engine side here is a
scripted driver behind the same interface the production driver uses
(TauInterface.communicate / get_current_spec): pointwise revision for
assignment units is implemented directly, and the satisfiable-mirror
unit's normalized form is scripted from the form measured on the real
engine in the issue thread ({5} !< o26 || o26*3+1 = o26). What is under
test is the feed discipline (registry txs never advance the shadow), the
snapshot persistence, the rebuild equality, and the view -- not Tau
semantics, which the native suites cover.
"""
import hashlib
import json
import re
import types
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_defs
from block import Block
from bls_keys import SK_ALICE, pubkey_hex
from commands import getaccountrules
from consensus import sender_policy
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager
from consensus.policy_mock import MockPolicyEvaluator
from consensus.shadow_spec import (
    ShadowSpec, _raise_gc_floor, fragment_alternatives,
    split_spec_fragments)
from consensus.state import TauStateSnapshot

import test_approval_apply as ap
import test_rule_outcomes as step1

ALICE = step1.ALICE
STREAM = tau_defs.USER_POLICY_STREAM_INDEX
HEIGHT = step1.HEIGHT

PROBE_UNIT_1 = "always ( o26[t]:bv[24] = { 7 }:bv[24] && o27[t]:bv[24] = { 9 }:bv[24] )."
PROBE_UNIT_2 = "always ( o26[t]:bv[24] = { 3 }:bv[24] )."
MIRROR_UNIT = (
    "always ( (o26[t]:bv[24] > { 5 }:bv[24]) "
    "-> (o26[t]:bv[24] = (o26[t]:bv[24]*{ 3 }:bv[24])+{ 1 }:bv[24]) )."
)
# The mirror clause in force, in the normalized form measured on the real
# engine in the issue thread (andrei-idni, 2026-09-27), parenthesized for
# the admitted syntax upstream now screens for.
MIRROR_NORMALIZED = (
    "always ( { 5 }:bv[24] !< o26[t]:bv[24] "
    "|| (o26[t]:bv[24]*{ 3 }:bv[24])+{ 1 }:bv[24] = o26[t]:bv[24] )."
)

_ASSIGN_RE = re.compile(
    r"o(\d+)\[t\](?::bv\[\d+\])?\s*=\s*(\{[^}]*\}(?::bv\[\d+\])?)"
)


class ScriptedTauDriver:
    """A TauInterface-shaped double with pointwise-revision semantics.

    Assignment units (`oN = {v}` conjunctions) revise a per-stream
    assignment map -- a later assignment to the same stream displaces the
    earlier one, which is the whole displacement story. Any other unit is
    conjoined verbatim, unless a test scripts its normalized effect via
    `script_as`. Revisions count accepted changes, like the real
    interpreter's spec_revision.
    """

    def __init__(self):
        self.assignments = {}
        self.extras = []
        self.revision = 0
        self.fed = []
        self._scripted = {}

    def script_as(self, unit, normalized_unit):
        self._scripted[unit.strip()] = normalized_unit

    def rewrite_extra(self, old_normalized, new_normalized):
        """Simulate the engine rewriting a previously kept alternative
        into another normalized form on a later step: the old extra is
        replaced in the spec text, so its fragments are no longer
        present verbatim."""
        self.extras = [new_normalized if e == old_normalized else e
                       for e in self.extras]

    # -- the TauInterface shape the shadow driver uses --------------------

    def feed(self, unit):
        unit = unit.strip()
        self.fed.append(unit)
        before = self.revision
        if unit in self._scripted:
            normalized = self._scripted[unit]
            if normalized not in self.extras:
                self.extras.append(normalized)
            self.revision += 1
        else:
            assignments = _ASSIGN_RE.findall(unit)
            remainder = _ASSIGN_RE.sub("", unit)
            if assignments and not re.search(r"o\d+\[t\]", remainder):
                changed = False
                for stream, value in assignments:
                    value = re.sub(r"\s+", " ", value).strip()
                    if self.assignments.get(stream) != value:
                        self.assignments[stream] = value
                        changed = True
                if changed:
                    self.revision += 1
            elif unit not in self.extras:
                self.extras.append(unit)
                self.revision += 1
        return {
            "outcome": "ACCEPTED_CHANGED" if self.revision > before
                       else "ACCEPTED_NOOP",
            "accepted": True,
            "changed": self.revision > before,
            "spec_revision_before": before,
            "spec_revision_after": self.revision,
        }

    def current_spec(self):
        lines = []
        if self.assignments:
            conjuncts = " && ".join(
                f"o{stream}[t]:bv[24] = {self.assignments[stream]}"
                for stream in sorted(self.assignments, key=int)
            )
            lines.append(f"always ( {conjuncts} ).")
        lines.extend(self.extras)
        return "\n".join(lines)

    def spec_revision(self):
        return self.revision


class Chain(step1.Chain):
    """step1.Chain with real previous-hash linkage, so the canonicality
    walk behind at-height snapshot queries can reach older blocks."""

    def __init__(self):
        super().__init__()
        self.prev_hash = "00" * 32

    def apply(self, txs):
        view = ActiveConsensusView(
            target_height=self.height,
            consensus_rules=self.snapshot.metadata["consensus_rules_state"],
            active_validators=[bytes.fromhex(ap.ALICE)],
            mechanism_specific_metadata={"poa": True, "approval_slots_active": True},
        )
        block = Block.create(
            block_number=self.height, previous_hash=self.prev_hash,
            transactions=txs, proposer_pubkey=ap.ALICE, timestamp=1234567890,
        )
        persisted = []

        def single(**kwargs):
            if kwargs.get("rule_text") and kwargs.get("apply_rules_update"):
                persisted.append(str(kwargs["rule_text"]).strip())
            return "T"

        def multi(**kwargs):
            vals = kwargs.get("input_stream_values") or {}
            return {1: str(vals.get(1, "0")), 5: "1", 8: "0", 9: "0"}

        with patch("tau_manager.communicate_with_tau", side_effect=single), \
             patch("tau_manager.communicate_with_tau_multi", side_effect=multi), \
             patch("tau_manager.get_last_revision_receipt",
                   side_effect=lambda: self.receipt), \
             patch("chain_state.get_application_rules_state",
                   side_effect=lambda: "\n".join(persisted)), \
             patch("tau_manager.tau_ready") as ready:
            ready.is_set.return_value = True
            result = TauConsensusEngine().apply_block(view, block, self.snapshot)
        self.snapshot = result.next_snapshot
        self.lifecycle = self.snapshot.metadata["lifecycle_manager"]
        self.height += 1
        self.prev_hash = block.block_hash
        return block, result


@pytest.fixture()
def shadow_driver():
    driver = ScriptedTauDriver()
    chain_state.set_shadow_driver_factory(lambda: driver)
    yield driver
    chain_state.set_shadow_driver_factory(None)


@pytest.fixture(autouse=True)
def _reset_evaluators():
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, None)
    yield
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, None)


def _genesis_block():
    return Block.create(
        block_number=0, previous_hash="00" * 32, transactions=[],
        proposer_pubkey=ap.ALICE, timestamp=1_700_000_000)


def _commit(chain, blocks_results, genesis=None):
    """Run the commit-path recorders exactly as process_new_block does and
    make the last block the canonical head."""
    genesis = genesis or _genesis_block()
    db.add_block(genesis)
    head = genesis
    for block, result in blocks_results:
        chain_state._record_rule_outcomes(block, result.next_snapshot)
        chain_state._record_registry_snapshot(block, result.next_snapshot)
        chain_state._record_shadow_snapshot(block, result.next_snapshot)
        db.add_block(block)
        head = block
    with db._db_lock:
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_hash', ?)", (head.block_hash,))
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_number', ?)",
            (str(head.header.block_number),))
        db._db_conn.commit()
    return head


def _view(address=ALICE, height=None):
    container = types.SimpleNamespace(db=db, chain_state=chain_state)
    cmd = f"getaccountrules {address}"
    if height is not None:
        cmd += f" {height}"
    resp = json.loads(getaccountrules.execute(cmd, container))
    assert resp["status"] == "ok", resp
    return resp["data"]


def _mixed_chain(shadow_driver):
    """shared unit, then a clause (registry) unit, then a shared unit."""
    chain = Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 3, 4)
    b1 = chain.apply([step1._rule_tx(step1.SHARED_RULE, seq=0)])

    evaluator = MockPolicyEvaluator(pool="apply")
    evaluator.set_verdict(step1.CLAUSE_BODY, "1")
    sender_policy.set_evaluator("apply", evaluator)
    b2 = chain.apply([step1._rule_tx(step1.CLAUSE_RULE, seq=1)])

    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 4, 5)
    shared2 = "always ( o13[t]:bv[24] = i2[t]:bv[24] )."
    b3 = chain.apply([step1._rule_tx(shared2, seq=2)])
    return chain, [b1, b2, b3]


# --- the shadow's feed discipline --------------------------------------------

def test_split_spec_fragments_keys_disjunction_by_assigned_output():
    """A disjunctive assignment fragment is keyed by the output its
    alternatives assign, parenthesized or not: keying the
    parenthesized form by its own text made a third unit over that
    disjunction determine no fragments in the survival ledger. A
    disjunction whose alternatives do not all assign one output,
    and any other fragment, stay keyed by their own text."""
    parenthesized = split_spec_fragments(
        "always ( ( o26[t]:bv[24] = { 7 }:bv[24] || "
        "o26[t]:bv[24] = { 3 }:bv[24] ) && "
        "o27[t]:bv[24] = { 9 }:bv[24] ).")
    unparenthesized = split_spec_fragments(
        "always ( o26[t]:bv[24] = { 7 }:bv[24] || "
        "o26[t]:bv[24] = { 3 }:bv[24] && "
        "o27[t]:bv[24] = { 9 }:bv[24] ).")
    assert [key for key, _ in parenthesized] == [
        "o26[t]:bv[24]", "o27[t]:bv[24]"]
    assert [key for key, _ in unparenthesized] == [
        "o26[t]:bv[24]", "o27[t]:bv[24]"]
    # Wrapped plain assignment: same key as the plain form.
    assert split_spec_fragments(
        "always ( ( o26[t]:bv[24] = { 7 }:bv[24] ) ).")[0][0] == \
        "o26[t]:bv[24]"
    # Alternatives assigning different outputs: own-text key, both
    # written forms.
    for text in (
            "always ( ( o26[t]:bv[24] = { 7 }:bv[24] || "
            "o27[t]:bv[24] = { 3 }:bv[24] ) ).",
            "always ( o26[t]:bv[24] = { 7 }:bv[24] || "
            "o27[t]:bv[24] = { 3 }:bv[24] )."):
        fragments = split_spec_fragments(text)
        assert fragments[0][0] == fragments[0][1]
    # A condition fragment stays keyed by its own text.
    condition = split_spec_fragments(
        "always ( { 5 }:bv[24] !< o26[t]:bv[24] ).")
    assert condition[0][0] == condition[0][1]


def test_split_spec_fragments_always_wrapped_alternatives():
    """A disjunction of always-wrapped alternatives --
    ``always ( a ) || always ( b )`` -- is one fragment keyed by
    the output both alternatives assign, with a and b as its
    verbatim alternatives, exactly like the same disjunction
    written inside one wrapper. The greedy line regex read this
    form's body as ``a ) || always ( b``: one fragment keyed by
    a's output with mutilated text and no alternatives, so
    neither unit's fragment survived verbatim in it. Scripted
    spec texts; which form the native engine emits for kept
    alternatives is not run and not claimed here. An alternative
    body that is a conjunction is kept whole as one alternative,
    not split into conjuncts."""
    a = "o26[t]:bv[24] = { 7 }:bv[24]"
    b = "o26[t]:bv[24] = { 3 }:bv[24]"
    c = "o27[t]:bv[24] = { 9 }:bv[24]"
    fragments = split_spec_fragments(
        f"always ( {a} ) || always ( {b} ).")
    assert fragments == [("o26[t]:bv[24]", f"( {a} ) || ( {b} )")]
    assert fragment_alternatives(fragments[0][1]) == [a, b]
    # The same reading as the parenthesized-inside-one-wrapper form.
    inside = split_spec_fragments(
        f"always ( ( {a} ) || ( {b} ) ).")
    assert fragments == inside
    # Beside a conjunct, and as a conjunction of wrappers.
    assert split_spec_fragments(
        f"( always ( {a} ) || always ( {b} ) ) && {c}.") == [
            ("o26[t]:bv[24]", f"( {a} ) || ( {b} )"),
            ("o27[t]:bv[24]", c)]
    assert split_spec_fragments(
        f"always ( {a} ) && always ( {c} ).") == [
            ("o26[t]:bv[24]", a), ("o27[t]:bv[24]", c)]
    # A conjunction body stays whole as one alternative.
    conjunction = split_spec_fragments(
        f"always ( {a} && {c} ) || always ( {b} && {c} ).")
    assert conjunction == [(
        "o26[t]:bv[24]", f"( {a} && {c} ) || ( {b} && {c} )")]
    assert fragment_alternatives(conjunction[0][1]) == [
        f"{a} && {c}", f"{b} && {c}"]


def test_gc_floor_raised_for_second_interpreter():
    calls = []
    module = types.SimpleNamespace(
        set_gc_min_size=lambda n: calls.append(("gc", n)),
        set_tref_budget=lambda n: calls.append(("tref", n)),
    )
    _raise_gc_floor(types.SimpleNamespace(tau=module))
    assert calls == [("gc", 100_000_000), ("tref", 0)]
    # Bindings without the setters (scripted doubles) are left alone.
    _raise_gc_floor(types.SimpleNamespace(tau=types.SimpleNamespace()))
    _raise_gc_floor(types.SimpleNamespace())


def test_shadow_matches_live_running_spec(temp_database, shadow_driver):
    chain, blocks = _mixed_chain(shadow_driver)
    _commit(chain, blocks)

    shadow = chain_state.get_shadow_spec()
    # Only the two shared-spec units ever reached the shadow: the clause
    # transaction was routed into the registry and must not advance it.
    assert shadow.fed_units == [step1.SHARED_RULE, "always ( o13[t]:bv[24] = i2[t]:bv[24] )."]
    assert shadow_driver.fed == shadow.fed_units

    # The live running spec, as an independent oracle: a fresh driver fed
    # the same shared units in the same order (the differential pattern
    # the design's native variant runs against a fresh TauInterface).
    oracle = ScriptedTauDriver()
    for unit in shadow.fed_units:
        oracle.feed(unit)
    assert shadow.normalized_text == oracle.current_spec()
    assert shadow.revision == oracle.revision == 2

    # Snapshots exist for the two shared blocks and NOT for the clause
    # block: its height serves the previous snapshot, unchanged.
    snap_clause_height = db.get_spec_snapshot_at(blocks[1][0].header.block_number)
    snap_shared2 = db.get_spec_snapshot_at(blocks[2][0].header.block_number)
    assert snap_clause_height["height"] == blocks[0][0].header.block_number
    assert snap_shared2["height"] == blocks[2][0].header.block_number
    assert snap_shared2["sha256"] == hashlib.sha256(
        snap_shared2["normalized_text"].encode("utf-8")).hexdigest()


def test_shadow_rebuild_from_accumulation_equals_incremental(
        temp_database, shadow_driver):
    chain, blocks = _mixed_chain(shadow_driver)
    _commit(chain, blocks)

    incremental = []
    for block, _result in blocks:
        snap = db.get_spec_snapshot_at(block.header.block_number)
        if snap and (not incremental or incremental[-1]["height"] != snap["height"]):
            incremental.append(snap)
    assert len(incremental) == 2

    # Replay from block 0: a fresh shadow fed the per-block unit groups
    # (the accumulation lines of each block's committed snapshot, in
    # order) must reproduce every snapshot -- same text, same sha256.
    groups = []
    for block, result in blocks:
        text = result.next_snapshot.tau_bytes.decode("utf-8")
        groups.append((block.header.block_number, block.block_hash,
                       [u for u in text.split("\n") if u.strip()]))
    _rebuilt, snapshots = ShadowSpec.replay(ScriptedTauDriver, groups)
    assert len(snapshots) == len(incremental)
    for rebuilt, recorded in zip(snapshots, incremental):
        assert rebuilt["height"] == recorded["height"]
        assert rebuilt["normalized_text"] == recorded["normalized_text"]
        assert rebuilt["sha256"] == recorded["sha256"]
        assert rebuilt["shadow_revision"] == recorded["shadow_revision"]


# --- the maintainer's probe, through the view ---------------------------------

def test_displacement_probe_matches_running_spec(temp_database, shadow_driver):
    chain = Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(PROBE_UNIT_1, seq=0)])
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 2, 3)
    b2 = chain.apply([step1._rule_tx(PROBE_UNIT_2, seq=1)])
    _commit(chain, [b1, b2])

    data = _view()
    assert data["status"] == "recorded"
    text = data["shared_spec"]["normalized_text"]
    # The running spec after pointwise revision: o26 displaced to 3, o27
    # survives at 9. The accumulation would still show o26 = { 7 }.
    assert "o26[t]:bv[24] = { 3 }:bv[24]" in text
    assert "o27[t]:bv[24] = { 9 }:bv[24]" in text
    assert "{ 7 }" not in text
    assert data["snapshot"]["height"] == b2[0].header.block_number
    assert data["snapshot"]["sha256"] == hashlib.sha256(
        text.encode("utf-8")).hexdigest()

    # A second node / a replay from block 0 derives the same answer.
    groups = [
        (blk.header.block_number, blk.block_hash,
         [u for u in res.next_snapshot.tau_bytes.decode("utf-8").split("\n")
          if u.strip()])
        for blk, res in (b1, b2)
    ]
    _shadow2, snaps = ShadowSpec.replay(ScriptedTauDriver, groups)
    assert snaps[-1]["normalized_text"] == text
    assert snaps[-1]["sha256"] == data["snapshot"]["sha256"]

    # At-height: the first block's snapshot still reports the pre-displacement
    # spec -- history is served from snapshots, not recomputed.
    at_first = _view(height=b1[0].header.block_number)
    assert at_first["snapshot"]["height"] == b1[0].header.block_number
    assert "o26[t]:bv[24] = { 7 }:bv[24]" in at_first["shared_spec"]["normalized_text"]


def test_resent_unit_restores_displaced_spec_in_view(
        temp_database, shadow_driver):
    # The resend case: unit A installs o26={7} && o27={9}, unit B
    # displaces o26 to {3}, then A is submitted AGAIN. The engine
    # applies the rule per transaction, so it ends up running A
    # (measured on the native engine in the issue thread: o26 goes
    # 7, 3, 7 while the accumulation still lists only [A, B]). The
    # accumulation cannot express the resend -- it dedups exact units,
    # so a shadow fed from it stops at B. The shadow is fed from the
    # committed journal instead, which records every application in
    # order, resends included.
    chain = Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(PROBE_UNIT_1, seq=0)])
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 2, 3)
    b2 = chain.apply([step1._rule_tx(PROBE_UNIT_2, seq=1)])
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 3, 4)
    b3 = chain.apply([step1._rule_tx(PROBE_UNIT_1, seq=2)])
    _commit(chain, [b1, b2, b3])

    # The shadow fed A, B, A -- the journal order, resend included.
    shadow = chain_state.get_shadow_spec()
    assert shadow.fed_units == [PROBE_UNIT_1, PROBE_UNIT_2, PROBE_UNIT_1]

    # An independent oracle fed the same sequence agrees.
    oracle = ScriptedTauDriver()
    for unit in shadow.fed_units:
        oracle.feed(unit)
    assert shadow.normalized_text == oracle.current_spec()

    data = _view()
    assert data["status"] == "recorded"
    text = data["shared_spec"]["normalized_text"]
    # The running spec is A again: o26 back to { 7 }, o27 still { 9 }.
    assert "o26[t]:bv[24] = { 7 }:bv[24]" in text
    assert "o27[t]:bv[24] = { 9 }:bv[24]" in text
    assert "{ 3 }" not in text
    assert data["snapshot"]["height"] == b3[0].header.block_number

    # At-height history is unchanged: block 2's snapshot still shows
    # the displacement the resend later undid.
    at_second = _view(height=b2[0].header.block_number)
    assert "o26[t]:bv[24] = { 3 }:bv[24]" in \
        at_second["shared_spec"]["normalized_text"]


def test_two_updates_in_one_block_both_in_view(temp_database, shadow_driver):
    # Two rule updates to independent outputs land in ONE block. The
    # shadow feeds the block's journal group in journal order, so the
    # view after that block reflects both -- the second update is not
    # folded into the first update's step.
    unit_a = "always ( o26[t]:bv[24] = { 7 }:bv[24] )."
    unit_b = "always ( o27[t]:bv[24] = { 9 }:bv[24] )."
    chain = Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    block, result = chain.apply([
        step1._rule_tx(unit_a, seq=0),
        step1._rule_tx(unit_b, seq=1),
    ])
    assert not result.invalid_tx_ids, result.outcomes
    _commit(chain, [(block, result)])

    shadow = chain_state.get_shadow_spec()
    assert shadow.fed_units == [unit_a, unit_b]
    assert shadow.revision == 2

    oracle = ScriptedTauDriver()
    for unit in shadow.fed_units:
        oracle.feed(unit)
    assert shadow.normalized_text == oracle.current_spec()

    data = _view()
    assert data["status"] == "recorded"
    text = data["shared_spec"]["normalized_text"]
    assert "o26[t]:bv[24] = { 7 }:bv[24]" in text
    assert "o27[t]:bv[24] = { 9 }:bv[24]" in text
    assert data["snapshot"]["height"] == block.header.block_number
    assert data["snapshot"]["shadow_revision"] == 2


def test_mirror_satisfiable_rule_in_force(temp_database, shadow_driver):
    # The scripted driver's normalization of the mirror unit is the form
    # measured on the real engine in the thread; the harness cannot run
    # the native normalizer (bindings not built here), so what is asserted
    # is that the VIEW serves the engine-produced normalized form as in
    # force -- not the submitted text, and not "missing".
    shadow_driver.script_as(MIRROR_UNIT, MIRROR_NORMALIZED)

    chain = Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 5, 6)
    b1 = chain.apply([step1._rule_tx(MIRROR_UNIT, seq=0)])
    assert not b1[1].invalid_tx_ids, b1[1].outcomes
    _commit(chain, [b1])

    data = _view()
    assert data["status"] == "recorded"
    text = data["shared_spec"]["normalized_text"]
    assert MIRROR_NORMALIZED in text
    assert "!<" in text and "(o26[t]:bv[24]*{ 3 }:bv[24])+{ 1 }:bv[24] = o26[t]:bv[24]" in text
    # Not quoted back as submitted: the implication form the user sent is
    # not what the engine runs.
    assert "->" not in text


# --- the view's other half + the not_recorded answer ---------------------------

def test_view_registry_half_and_not_recorded(temp_database, shadow_driver):
    # Before any rule block: no snapshot exists, and the view must say
    # not_recorded rather than reconstructing anything from submitted text.
    data = _view()
    assert data["status"] == "not_recorded"
    assert data["snapshot"] is None
    assert data["shared_spec"] is None
    assert data["registry"]["accepted_clauses"] == []
    # A height with no snapshot at or before it is likewise not served.
    assert _view(height=1)["status"] == "not_recorded"

    # A clause install lands in the registry: the view's registry half
    # shows it with the registry root. The clause transaction itself must
    # NOT advance the shadow: it records no journal revision, so the
    # shadow feeds nothing on this chain and no snapshot exists -- the
    # shared-spec half stays not_recorded. (The genesis program is the
    # shadow driver's baseline, not a journal revision, so the genesis
    # block records no snapshot either.)
    evaluator = MockPolicyEvaluator(pool="apply")
    evaluator.set_verdict(step1.CLAUSE_BODY, "1")
    sender_policy.set_evaluator("apply", evaluator)

    genesis = _genesis_block()
    chain = Chain()
    chain.prev_hash = genesis.block_hash
    chain.height = 1
    chain_state._record_shadow_snapshot(genesis, chain.snapshot)
    assert chain_state.get_shadow_spec().fed_units == []

    b1 = chain.apply([step1._rule_tx(step1.CLAUSE_RULE, seq=0)])
    _commit(chain, [b1], genesis)
    chain_state._lifecycle_manager = chain.lifecycle
    with db._db_lock:
        db._db_conn.execute(
            "INSERT OR REPLACE INTO rule_clauses_v1 "
            "(acceptor_pubkey, target_stream, clause_body) VALUES (?, ?, ?)",
            (ALICE, STREAM, step1.CLAUSE_BODY))
        db._db_conn.commit()

    # The clause block fed nothing and recorded no snapshot.
    shadow = chain_state.get_shadow_spec()
    assert shadow.fed_units == []
    assert db.get_spec_snapshot_at() is None

    data = _view()
    assert data["status"] == "not_recorded"
    assert data["snapshot"] is None
    assert data["shared_spec"] is None
    assert data["registry"]["accepted_clauses"] == [
        {"target_stream": STREAM, "clause_body": step1.CLAUSE_BODY}
    ]
    assert data["registry"]["rule_clauses_root"] == \
        chain.lifecycle.rule_offers.clauses_root().hex()


def test_view_lists_authority_chain_levels(temp_database):
    """Authority entries (levels 1..4 above the policy) are reported as
    authority_rules, lowest level first, never as ordinary clauses."""
    guard_index = tau_defs.RULE_CHANGE_GUARD_INDEX
    rows = [
        (ALICE, STREAM, step1.CLAUSE_BODY),
        (ALICE, guard_index, "guard body"),
        (ALICE, guard_index - 1, "r2 body"),
        (ALICE, guard_index - 3, "r4 body"),
    ]
    with db._db_lock:
        for row in rows:
            db._db_conn.execute(
                "INSERT OR REPLACE INTO rule_clauses_v1 "
                "(acceptor_pubkey, target_stream, clause_body) "
                "VALUES (?, ?, ?)", row)
        db._db_conn.commit()

    data = _view()
    registry = data["registry"]
    assert registry["accepted_clauses"] == [
        {"target_stream": STREAM, "clause_body": step1.CLAUSE_BODY}
    ]
    assert [e["level"] for e in registry["authority_rules"]] == [1, 2, 4]
    assert [e["body"] for e in registry["authority_rules"]] == [
        "guard body", "r2 body", "r4 body"]
    assert all(len(e["sha256"]) == 64 for e in registry["authority_rules"])
    assert registry["rule_change_guard"] == "guard body"


def test_view_registry_at_historical_height(temp_database):
    """Review point 2: a historical answer serves the registry state
    AT that height from the per-block registry snapshots, never
    today's tip registry; a height no snapshot can serve is
    not_recorded, not the tip relabelled."""
    # Canonical chain of linked blocks 0..5, head at 5.
    blocks = []
    prev = "00" * 32
    for number in range(6):
        block = Block.create(
            block_number=number, previous_hash=prev, transactions=[],
            proposer_pubkey=ap.ALICE, timestamp=1_700_000_000 + number)
        db.add_block(block)
        blocks.append(block)
        prev = block.block_hash
    db.set_chain_state_value("canonical_head_hash", blocks[5].block_hash)
    db.set_chain_state_value("canonical_head_number", "5")
    # Tip tables hold a clause that must NOT leak into history.
    with db._db_lock:
        db._db_conn.execute(
            "INSERT OR REPLACE INTO rule_clauses_v1 "
            "(acceptor_pubkey, target_stream, clause_body) VALUES (?, ?, ?)",
            (ALICE, STREAM, "tip-only body"))
        db._db_conn.commit()
    # Registry at height 3: one clause. At height 5: replaced.
    # The commit path records a snapshot for EVERY block, so
    # height 4 (unchanged) has its own hash row resolving to the
    # height-3 state.
    for number in (3, 4):
        db.record_registry_snapshot(blocks[number].block_hash, number, {
            "clauses": [{"acceptor_pubkey": ALICE.lower(),
                         "target_stream": STREAM,
                         "clause_body": "body at three"}],
            "rule_change_requests": [],
            "rule_clauses_root": "aa" * 32,
        })
    db.record_registry_snapshot(blocks[5].block_hash, 5, {
        "clauses": [{"acceptor_pubkey": ALICE.lower(),
                     "target_stream": STREAM,
                     "clause_body": "body at five"}],
        "rule_change_requests": [],
        "rule_clauses_root": "bb" * 32,
    })

    historical = _view(height=3)["registry"]
    assert historical["registry_status"] == "recorded"
    assert historical["registry_height"] == 3
    assert historical["registry_at_requested_height"] is True
    assert historical["accepted_clauses"] == [
        {"target_stream": STREAM, "clause_body": "body at three"}]
    assert historical["rule_clauses_root"] == "aa" * 32

    # Height 4's own snapshot resolves to the unchanged state.
    between = _view(height=4)["registry"]
    assert between["registry_height"] == 4
    assert between["registry_at_requested_height"] is True
    assert between["accepted_clauses"][0]["clause_body"] == "body at three"

    # Before the first snapshot: not_recorded, empty -- not the tip.
    early = _view(height=2)["registry"]
    assert early["registry_status"] == "not_recorded"
    assert early["registry_height"] is None
    assert early["registry_at_requested_height"] is False
    assert early["accepted_clauses"] == []

    at_tip = _view(height=5)["registry"]
    assert at_tip["registry_height"] == 5
    assert at_tip["registry_at_requested_height"] is True
    assert at_tip["accepted_clauses"][0]["clause_body"] == "body at five"

    current = _view()["registry"]
    assert current["registry_height"] == 5
    assert current["accepted_clauses"][0]["clause_body"] == "body at five"


def test_view_lists_open_rule_changes(temp_database):
    """Open requests sent by the account appear beside its registry
    rules, with upstream kind, target, judge and escape fields."""
    guard_index = tau_defs.RULE_CHANGE_GUARD_INDEX
    with db._db_lock:
        db._db_conn.execute(
            "INSERT OR REPLACE INTO rule_clauses_v1 "
            "(acceptor_pubkey, target_stream, clause_body) VALUES (?, ?, ?)",
            (ALICE, guard_index, "guard body"))
        requests = [
            ("req-policy", ALICE, tau_defs.RULE_CHANGE_KIND_SET_POLICY,
             "policy body", "", "{}", "{}", "[]", 0, 10, 2000, 0, ""),
            ("req-r2", ALICE, tau_defs.authority_kind("set", 2),
             "r2 body", "", "{}", "{}", "[]", 1, 11, 2000, 0, ""),
            ("req-closed", ALICE, tau_defs.RULE_CHANGE_KIND_SET_POLICY,
             "old body", "", "{}", "{}", "[]", 0, 9, 2000, 1, ""),
            ("req-other", "cd" * 32, tau_defs.RULE_CHANGE_KIND_SET_POLICY,
             "other body", "", "{}", "{}", "[]", 0, 12, 2000, 0, ""),
        ]
        db._db_conn.executemany(
            "INSERT OR REPLACE INTO rule_change_requests_v1 "
            "(request_id, sender_pubkey, kind, body, offer_id, "
            "approvers_json, voted_json, declined_json, ready, "
            "created_height, expire_at_height, status, failure_reason) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", requests)
        db._db_conn.commit()

    changes = _view()["registry"]["open_rule_changes"]
    assert [entry["request_id"] for entry in changes] == [
        "req-policy", "req-r2"]

    policy, r2 = changes
    assert policy["kind"] == tau_defs.RULE_CHANGE_KIND_SET_POLICY
    assert policy["kind_name"] == "set_policy"
    assert policy["target_level"] == 0
    assert policy["judge_status"] == "judge"
    assert policy["judge_level"] == 1
    assert policy["escape_eligible"] is True
    assert policy["escape_height"] == (
        10 + tau_defs.RULE_CHANGE_DELAY_BLOCKS)
    assert policy["status"] == "open"

    assert r2["kind"] == tau_defs.authority_kind("set", 2)
    assert r2["kind_name"] == "set_guard_r2"
    assert r2["target_level"] == 2
    assert r2["judge_status"] == "judge"
    assert r2["judge_level"] == 1
    assert r2["escape_eligible"] is False
    assert r2["escape_height"] is None
    assert r2["ready"] is True


def test_shadow_reset_collapses_resend_history():
    shadow = ShadowSpec(ScriptedTauDriver(), driver_factory=ScriptedTauDriver)
    shadow.advance_journal([PROBE_UNIT_1], height=1, block_hash="b1")
    shadow.advance_journal([PROBE_UNIT_2], height=2, block_hash="b2")
    shadow.advance_journal([PROBE_UNIT_1], height=3, block_hash="b3")
    assert "o26[t]:bv[24] = { 7 }" in shadow.normalized_text
    snap = shadow.reset(
        [(PROBE_UNIT_1, True), (PROBE_UNIT_2, True)],
        height=4, block_hash="b4")
    assert snap["reset"] is True
    assert "o26[t]:bv[24] = { 3 }" in snap["normalized_text"]
    assert "o27[t]:bv[24] = { 9 }" in snap["normalized_text"]


def test_shadow_replay_fails_closed_on_outcome_mismatch():
    from consensus.shadow_spec import ShadowDivergence
    shadow = ShadowSpec(ScriptedTauDriver(), driver_factory=ScriptedTauDriver)
    with pytest.raises(ShadowDivergence):
        shadow.advance_journal(
            [PROBE_UNIT_1], height=1, block_hash="b1",
            expected_outcomes=["ACCEPTED_NOOP"])
