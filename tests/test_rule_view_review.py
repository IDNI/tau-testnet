"""Issue #42 maintainer review points 1-5, pinned as tests.

1. Shadow at block commit: apply/commit never waits on the shadow to
   decide or persist the block (the recorder runs after publish);
   a failed shadow withholds its snapshot, is dropped rather than
   retried (feeding is not idempotent), and the view serves the last
   persisted snapshot. Per-block cost is the block's journal
   revisions -- counted here, bounded in consensus/shadow_spec.py.
2. Registry half at the height asked, from per-block registry
   snapshots -- not the tip registry relabelled.
3. `holds`: every fragment a unit determines is present verbatim in
   the normalized spec at the served height (mechanism in
   db.get_survival_ledger).
4. Taxonomy: a unit that changed nothing reads `no_change` /
   ACCEPTED_NOOP; a rule tx rejected at apply reads confirmed +
   REJECTED_* rule_outcome inside a canonical block and is absent
   from unit_status.
5. The same exact text from a second account is that account's own
   ledger entry, before and after a journal RESET collapse.

Same scripted-driver discipline as steps 1-3: what is under test is
the recording, attribution and serving machinery, not Tau semantics.
"""
import json
import time
import types

import pytest

import chain_state
import db
from block import Block
from bls_keys import SK_BOB, pubkey_hex, sign_payload
from commands import gettxstatus
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from consensus.shadow_spec import ShadowSpec

import test_approval_apply as ap
import test_rule_outcomes as step1
import test_shadow_spec as step2
import test_survival_ledger as step3

ALICE = step1.ALICE
BOB = pubkey_hex(SK_BOB)


@pytest.fixture(autouse=True)
def _reset_evaluators():
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, None)
    yield
    for pool in ("apply", "admission"):
        sender_policy.set_evaluator(pool, None)


@pytest.fixture()
def shadow_driver():
    driver = step2.ScriptedTauDriver()
    chain_state.set_shadow_driver_factory(lambda: driver)
    yield driver
    chain_state.set_shadow_driver_factory(None)


@pytest.fixture()
def fresh_drivers():
    """A factory returning a NEW driver per call, as production does:
    a journal RESET re-initializes the shadow in a fresh driver."""
    drivers = []

    def factory():
        driver = step2.ScriptedTauDriver()
        drivers.append(driver)
        return driver

    chain_state.set_shadow_driver_factory(factory)
    yield drivers
    chain_state.set_shadow_driver_factory(None)


def _bob_rule_tx(rule, seq=0):
    tx = {
        "tx_id": f"bob-rule-{seq}",
        "tx_type": "user_tx",
        "sender_pubkey": BOB,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "fee_limit": "100",
        "operations": {"0": rule},
    }
    return sign_payload(tx, SK_BOB)


def _unit_status(address=ALICE, height=None):
    data = step2._view(address=address, height=height)
    if data["shared_spec"] is None:
        return data, {}
    return data, {s["unit"]: s for s in data["shared_spec"]["unit_status"]}


# --- point 1: shadow at commit -------------------------------------------

def test_shadow_failure_withholds_snapshot_and_drops_shadow(
        temp_database, shadow_driver):
    """A driver that raises mid-feed: the block's snapshot is
    withheld, the shadow is dropped (never retried -- re-feeding a
    partially consumed group would be a resend the chain never
    made), rule outcomes recorded before the shadow stay recorded,
    and the view serves the last persisted snapshot, labelled."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 2, 3)
    b2 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_2, seq=1)])
    step2._commit(chain, [b1])
    assert db.get_spec_snapshot_at()["height"] == b1[0].header.block_number

    real_feed = shadow_driver.feed

    def exploding_feed(unit):
        raise RuntimeError("shadow driver died")

    shadow_driver.feed = exploding_feed
    # The recorder itself never raises into the commit path.
    chain_state._record_rule_outcomes(b2[0], b2[1].next_snapshot)
    chain_state._record_shadow_snapshot(b2[0], b2[1].next_snapshot)
    db.add_block(b2[0])
    with db._db_lock:
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_hash', ?)", (b2[0].block_hash,))
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_number', ?)",
            (str(b2[0].header.block_number),))
        db._db_conn.commit()

    # Snapshot for the failed block withheld; view serves b1's,
    # labelled with b1's height. Outcomes were recorded before the
    # shadow ran and are unaffected by its failure.
    snap = db.get_spec_snapshot_at()
    assert snap["height"] == b1[0].header.block_number
    assert db.get_rule_outcome(
        b2[0].tx_ids[0], b2[0].block_hash)["outcome"] == "ACCEPTED_CHANGED"
    data, _status = _unit_status()
    assert data["snapshot"]["height"] == b1[0].header.block_number

    # The shadow is dropped and marked unavailable: a later recorder
    # call does not re-feed anything into the poisoned driver.
    assert chain_state.get_shadow_spec() is None
    fed_before = list(shadow_driver.fed)
    shadow_driver.feed = real_feed
    chain_state._record_shadow_snapshot(b2[0], b2[1].next_snapshot)
    assert shadow_driver.fed == fed_before
    assert db.get_spec_snapshot_at()["height"] == b1[0].header.block_number


def test_shadow_feeds_after_outcomes_recorded(temp_database, shadow_driver):
    """Commit order, observed from inside the shadow feed: by the
    time the shadow consumes the block's journal revisions, the
    block's rule outcomes are already recorded -- the shadow runs
    after commit/publish, so apply never waits on it to persist."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    observed = {}
    real_feed = shadow_driver.feed

    def observing_feed(unit):
        observed["outcome_at_feed"] = db.get_rule_outcome(
            b1[0].tx_ids[0], b1[0].block_hash)
        return real_feed(unit)

    shadow_driver.feed = observing_feed
    step2._commit(chain, [b1])
    assert observed["outcome_at_feed"]["outcome"] == "ACCEPTED_CHANGED"


def test_shadow_cost_is_per_block_revisions_not_accumulated():
    """Cost bound, counted: feeding 10 blocks of 20 revisions each
    costs exactly 200 driver feeds and 20 ledger steps per block --
    the block's own revisions, independent of how many rules have
    accumulated before it. (Wall-clock numbers from the measurement
    run are reported with the design text; counts are the bound.)"""
    driver = step2.ScriptedTauDriver()
    shadow = ShadowSpec(driver, driver_factory=step2.ScriptedTauDriver)
    started = time.perf_counter()
    for block in range(10):
        units = [
            f"always ( o{30 + block * 20 + i}[t]:bv[24] = "
            f"{{ {i} }}:bv[24] )."
            for i in range(20)
        ]
        snap = shadow.advance_journal(
            units, height=block + 1, block_hash=f"b{block}")
        assert snap is not None
        assert len(shadow.last_steps) == 20
    elapsed = time.perf_counter() - started
    assert len(driver.fed) == 200
    print(f"\nshadow cost: 200 feeds / 10 blocks in {elapsed:.3f}s "
          f"({elapsed / 200 * 1000:.2f} ms/feed, scripted driver); "
          f"snapshot text {len(snap['normalized_text'])} bytes")


def test_journal_catchup_stops_at_last_reset(temp_database):
    """A restarted shadow's catch-up replays from the last RESET,
    not the whole journal: pre-reset groups are dropped."""
    rows = [
        (1, "revision", "apply", step2.PROBE_UNIT_1, 1, "[]",
         "ACCEPTED_CHANGED", "link1", "hash-a"),
        (2, "reset", "governance", None, 1,
         json.dumps([[step2.PROBE_UNIT_1, True],
                     [step2.PROBE_UNIT_2, True]]),
         None, "link2", "hash-b"),
        (3, "revision", "apply", step2.PROBE_UNIT_1, 1, "[]",
         "ACCEPTED_CHANGED", "link3", "hash-c"),
    ]
    with db._db_lock:
        db._db_conn.executemany(
            "INSERT INTO tau_journal_v1 (seq, kind, phase, rule_text, "
            "accumulate, units, outcome, link, tip) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        db._db_conn.commit()
    groups = chain_state._journal_groups_after(0)
    assert [g["tip"] for g in groups] == ["hash-b", "hash-c"]
    assert groups[0]["reset_units"]
    # An empty RESET is still a reset: catch-up starts there too.
    with db._db_lock:
        db._db_conn.execute(
            "INSERT INTO tau_journal_v1 (seq, kind, phase, accumulate, "
            "units, link, tip) VALUES (4, 'reset', 'governance', 1, "
            "'[]', 'link4', 'hash-d')")
        db._db_conn.commit()
    groups = chain_state._journal_groups_after(0)
    assert [g["tip"] for g in groups] == ["hash-d"]
    assert groups[0]["reset"] is True
    assert groups[0]["reset_units"] == []


# --- point 2: registry at the height asked --------------------------------

def test_registry_half_at_requested_height_end_to_end(
        temp_database, shadow_driver):
    """Shared unit, then a clause install, then a shared unit: the
    registry half at the first block's height shows no clause, at
    the clause block's height shows it -- recorded per block by the
    commit path, not read from the tip tables."""
    chain, blocks = step2._mixed_chain(shadow_driver)
    step2._commit(chain, blocks)
    h1, h2, h3 = (b[0].header.block_number for b in blocks)

    before = step2._view(height=h1)["registry"]
    assert before["registry_status"] == "recorded"
    assert before["registry_at_requested_height"] is True
    assert before["accepted_clauses"] == []

    at_clause = step2._view(height=h2)["registry"]
    assert at_clause["registry_height"] == h2
    assert at_clause["accepted_clauses"] == [
        {"target_stream": step1.STREAM, "clause_body": step1.CLAUSE_BODY}]
    assert at_clause["rule_clauses_root"]

    tip = step2._view()["registry"]
    assert tip["registry_height"] == h3
    assert tip["accepted_clauses"] == at_clause["accepted_clauses"]
    assert tip["rule_clauses_root"] == at_clause["rule_clauses_root"]


def test_registry_snapshot_storage_dedups_unchanged_state(temp_database):
    """Storage bound: an unchanged registry costs one hash row per
    block; the full JSON is stored once per distinct state."""
    state = {"clauses": [{"acceptor_pubkey": ALICE.lower(),
                          "target_stream": step1.STREAM,
                          "clause_body": "body"}],
             "rule_change_requests": [], "rule_clauses_root": "aa" * 32}
    for number in range(5):
        assert db.record_registry_snapshot(f"hash-{number}", number, state)
    with db._db_lock:
        rows = db._db_conn.execute(
            "SELECT block_number, state_json FROM registry_snapshots "
            "ORDER BY block_number").fetchall()
    assert [r[0] for r in rows] == [0, 1, 2, 3, 4]
    assert sum(1 for _n, state_json in rows if state_json) == 1
    # Re-recording the same block (a rebuild) keeps the full JSON.
    assert db.record_registry_snapshot("hash-0", 0, state)
    with db._db_lock:
        rows = db._db_conn.execute(
            "SELECT state_json FROM registry_snapshots "
            "WHERE state_json IS NOT NULL").fetchall()
    assert len(rows) == 1


# --- points 3+4: holds and the no_change taxonomy --------------------------

def test_no_change_unit_holds_until_displaced(temp_database, shadow_driver):
    """A unit that changed nothing (its fragment was already in
    force from a larger unit) reads no_change with holds=True --
    and when that fragment is later displaced, the no-change entry
    is displaced too, holds=False, displacer named. It is not a
    vacuous in_force forever."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    chain.receipt = step1._receipt("ACCEPTED_NOOP", 2, 2)
    b2 = chain.apply([step1._rule_tx(step3.FULL_UNIT_1, seq=1)])
    step2._commit(chain, [b1, b2])

    _data, status = _unit_status()
    assert status[step2.PROBE_UNIT_1]["status"] == "in_force"
    assert status[step2.PROBE_UNIT_1]["holds"] is True
    noop = status[step3.FULL_UNIT_1]
    assert noop["status"] == "no_change"
    assert noop["effect"] == "no_change"
    assert noop["holds"] is True
    assert "displacer" not in noop

    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 2, 3)
    b3 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_2, seq=2)])
    step2._commit(chain, [b3])

    _data, status = _unit_status()
    assert status[step2.PROBE_UNIT_1]["status"] == "partially_displaced"
    # Partially displaced: the unit as submitted no longer holds;
    # the surviving fragment is reported separately.
    assert status[step2.PROBE_UNIT_1]["holds"] is False
    assert status[step2.PROBE_UNIT_1]["surviving_fragment"] == \
        "o27[t]:bv[24] = { 9 }:bv[24]"
    noop = status[step3.FULL_UNIT_1]
    assert noop["status"] == "displaced"
    assert noop["holds"] is False
    assert noop["displacer"]["tx_hash"] == b3[0].tx_ids[0]


def test_rejected_rule_tx_in_canonical_block(temp_database, shadow_driver):
    """Review point 4, rejected side: a rule tx rejected at apply
    inside a canonical block reads confirmed + REJECTED_* rule_outcome
    with an unadvanced revision pair, and never appears in
    unit_status (no journal revision, no shadow feed)."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("REJECTED_NOT_ROUTED", 3, 3)
    b1 = chain.apply([step1._rule_tx(step3.UNSAT_UNIT, seq=0)])
    assert b1[1].invalid_tx_ids
    step2._commit(chain, [b1])

    container = types.SimpleNamespace(db=db)
    resp = json.loads(gettxstatus.execute(
        f"gettxstatus {b1[0].tx_ids[0]}", container))
    assert resp["status"] == "ok", resp
    data = resp["data"]
    assert data["status"] == "confirmed"
    assert data["rule_outcome"]["outcome"] == "REJECTED_NOT_ROUTED"
    assert data["rule_outcome"]["path"] == "shared_spec"
    assert data["rule_outcome"]["evidence"] == {
        "spec_revision_before": 3, "spec_revision_after": 3}

    assert shadow_driver.fed == []
    assert db.get_survival_ledger() == []
    view, _status = _unit_status()
    assert view["status"] == "not_recorded"
    assert view["shared_spec"] is None


# --- point 5: second account, same exact text, before/after reset ---------

def test_second_account_same_text_before_and_after_reset(
        temp_database, fresh_drivers):
    """Alice installs A, Alice displaces part of it with B, Bob
    resends A verbatim: Bob's view lists A as Bob's own in_force
    entry (attributed to Bob's tx), Alice's A is in force again and
    her B displaced by Bob's tx. After a journal RESET collapses
    the stored units to A,B in first-sent order, both accounts' A
    reads partially_displaced with holds=False, Alice's B in_force;
    the pre-reset height still reads as it did."""
    chain = step2.Chain()
    chain.snapshot.metadata["balances"][BOB] = 1_000_000
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 2, 3)
    b2 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_2, seq=1)])
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 3, 4)
    b3 = chain.apply([_bob_rule_tx(step2.PROBE_UNIT_1, seq=0)])
    assert not b3[1].invalid_tx_ids, b3[1].outcomes
    step2._commit(chain, [b1, b2, b3])
    h3 = b3[0].header.block_number

    _data, alice = _unit_status(ALICE)
    assert alice[step2.PROBE_UNIT_1]["status"] == "in_force"
    assert alice[step2.PROBE_UNIT_1]["tx_hash"] == b1[0].tx_ids[0]
    assert alice[step2.PROBE_UNIT_1]["holds"] is True
    assert alice[step2.PROBE_UNIT_2]["status"] == "displaced"
    assert alice[step2.PROBE_UNIT_2]["displacer"]["tx_hash"] == \
        b3[0].tx_ids[0]

    _data, bob = _unit_status(BOB)
    assert set(bob) == {step2.PROBE_UNIT_1}
    assert bob[step2.PROBE_UNIT_1]["status"] == "in_force"
    assert bob[step2.PROBE_UNIT_1]["tx_hash"] == b3[0].tx_ids[0]
    assert bob[step2.PROBE_UNIT_1]["holds"] is True

    # Governance activation: journal RESET with the stored units in
    # first-sent order (A then B), recorded at the next block.
    reset_block = Block.create(
        block_number=h3 + 1, previous_hash=b3[0].block_hash,
        transactions=[], proposer_pubkey=ap.ALICE,
        timestamp=1234567891)
    with db._db_lock:
        db._db_conn.execute(
            "INSERT INTO tau_journal_v1 (seq, kind, phase, accumulate, "
            "units, link, tip) VALUES (1, 'reset', 'governance', 1, "
            "?, 'link-reset', ?)",
            (json.dumps([[step2.PROBE_UNIT_1, True],
                         [step2.PROBE_UNIT_2, True]]),
             reset_block.block_hash))
        db._db_conn.commit()
    chain_state._record_registry_snapshot(reset_block, chain.snapshot)
    chain_state._record_shadow_snapshot(reset_block, chain.snapshot)
    db.add_block(reset_block)
    with db._db_lock:
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_hash', ?)", (reset_block.block_hash,))
        db._db_conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) "
            "VALUES ('canonical_head_number', ?)", (str(h3 + 1),))
        db._db_conn.commit()

    # The reset re-initialized the shadow in a fresh driver.
    assert len(fresh_drivers) == 2
    data, alice = _unit_status(ALICE)
    assert "{ 3 }" in data["shared_spec"]["normalized_text"]
    assert alice[step2.PROBE_UNIT_1]["status"] == "partially_displaced"
    assert alice[step2.PROBE_UNIT_1]["holds"] is False
    assert alice[step2.PROBE_UNIT_2]["status"] == "in_force"
    assert alice[step2.PROBE_UNIT_2]["holds"] is True

    _data, bob = _unit_status(BOB)
    assert bob[step2.PROBE_UNIT_1]["status"] == "partially_displaced"
    assert bob[step2.PROBE_UNIT_1]["holds"] is False
    assert bob[step2.PROBE_UNIT_1]["tx_hash"] == b3[0].tx_ids[0]
    # Displaced by the reset step: height named, no submitting tx.
    assert bob[step2.PROBE_UNIT_1]["displacer"] == {
        "tx_hash": None, "block_height": h3 + 1}

    # History is unchanged: at the pre-reset height Bob's A held.
    _data, bob_before = _unit_status(BOB, height=h3)
    assert bob_before[step2.PROBE_UNIT_1]["status"] == "in_force"
    assert bob_before[step2.PROBE_UNIT_1]["holds"] is True


# --- alternative / disjunction boundary (round-4) ------------------------

def test_alternative_form_boundary_is_verbatim(temp_database, shadow_driver):
    """`holds` is verbatim fragment presence in the normalized spec,
    not semantic equivalence. A unit whose effect the engine keeps as
    an alternative in another form determines the fragments of that
    normalized form. Scripted driver: the alternative unit is
    scripted to normalize to a spec text carrying the o26 fragment as
    its own conjunct; a later plain assignment to o26 does not remove
    that conjunct from the scripted spec text, so the entry still
    reads in_force / holds=true -- the ledger reports verbatim
    presence of the normalized fragment, it does not decide whether
    the alternative still protects the account semantically. The
    converse is pinned below: when a later step rewrites the
    alternative into another form, the determined fragment is absent
    verbatim and the entry reads displaced / holds=false. What is
    pinned is the ledger boundary, not Tau semantics; a native run
    of a guard-over-unit / disjunction case is listed as not run in
    the design text."""
    alt_unit = ("always ( o26[t]:bv[24] = { 7 }:bv[24] || "
                "o26[t]:bv[24] = { 8 }:bv[24] ).")
    shadow_driver.script_as(
        alt_unit, "always ( o26[t]:bv[24] = { 7 }:bv[24] ).")
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(alt_unit, seq=0)])
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 2, 3)
    b2 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_2, seq=1)])
    step2._commit(chain, [b1, b2])
    _data, status = _unit_status()
    # Verbatim boundary: the normalized alternative fragment is
    # still present in the served spec text, so holds stays true
    # even though o26's assignment fragment was displaced to { 3 }.
    assert status[alt_unit]["status"] == "in_force"
    assert status[alt_unit]["holds"] is True

    # Converse: a later step rewrites the alternative into another
    # form (scripted: o26 = { 7 } becomes o26 <= { 8 }), so the
    # fragment the alternative unit determined is absent verbatim.
    # The entry must read displaced / holds=false even though a
    # reader could argue o26 <= { 8 } still covers the { 7 } case --
    # the ledger reports verbatim presence, not protection.
    shadow_driver.rewrite_extra(
        "always ( o26[t]:bv[24] = { 7 }:bv[24] ).",
        "always ( o26[t]:bv[24] <= { 8 }:bv[24] ).")
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 3, 4)
    b3 = chain.apply([step1._rule_tx(
        "always ( o28[t]:bv[24] = { 1 }:bv[24] ).", seq=2)])
    step2._commit(chain, [b3])
    _data, status = _unit_status()
    assert status[alt_unit]["status"] == "displaced"
    assert status[alt_unit]["holds"] is False


def test_two_units_kept_as_alternatives_both_hold(temp_database):
    """Two units meeting on one output, kept by the engine as
    alternatives: U1 installs o26={7} (and o27={9}), U2's step
    normalizes to (o26={7} || o26={3}) && o27={9} -- the engine kept
    both, it did not overwrite. A last-writer fold over assignment
    fragments reads U1 partially_displaced / holds=false; the ledger
    must read both in_force / holds=true, because U1's fragment
    survives verbatim as a top-level alternative. Converse: a later
    step rewriting the disjunction to plain o26={3} displaces U1,
    with that step named as displacer, while U2 stays in force.
    Scripted spec texts (the feed rows are what the shadow persists
    from get_current_spec); Tau semantics are not under test."""
    blocks = _linked_blocks(4)
    u1, u2 = step2.PROBE_UNIT_1, step2.PROBE_UNIT_2
    s1 = u1
    s2 = ("always ( ( o26[t]:bv[24] = { 7 }:bv[24] || "
          "o26[t]:bv[24] = { 3 }:bv[24] ) && "
          "o27[t]:bv[24] = { 9 }:bv[24] ).")
    s3 = ("always ( o26[t]:bv[24] = { 3 }:bv[24] && "
          "o27[t]:bv[24] = { 9 }:bv[24] ).")
    db.record_spec_unit_feeds(blocks[1].block_hash, 1, [{
        "unit_text": u1, "tx_hash": "11" * 32, "account": ALICE,
        "spec_text_after": s1}])
    db.record_spec_unit_feeds(blocks[2].block_hash, 2, [{
        "unit_text": u2, "tx_hash": "22" * 32, "account": ALICE,
        "spec_text_after": s2}])
    ledger = {e["unit"]: e for e in
              db.get_survival_ledger(height=2, account=ALICE)}
    assert ledger[u1]["status"] == "in_force"
    assert ledger[u1]["holds"] is True
    assert ledger[u2]["status"] == "in_force"
    assert ledger[u2]["holds"] is True

    db.record_spec_unit_feeds(blocks[3].block_hash, 3, [{
        "unit_text": "always ( o28[t]:bv[24] = { 1 }:bv[24] ).",
        "tx_hash": "33" * 32, "account": ALICE,
        "spec_text_after": s3}])
    ledger = {e["unit"]: e for e in
              db.get_survival_ledger(height=3, account=ALICE)}
    assert ledger[u1]["status"] == "partially_displaced"
    assert ledger[u1]["holds"] is False
    assert ledger[u1]["displacer_tx_hash"] == "33" * 32
    assert ledger[u1]["displacer_block_height"] == 3
    assert ledger[u2]["status"] == "in_force"
    assert ledger[u2]["holds"] is True


@pytest.mark.parametrize("parenthesized", [True, False])
@pytest.mark.parametrize("third_kind", ["verbatim", "entailed"])
@pytest.mark.parametrize("collapse_to", [7, 3])
def test_third_unchanged_unit_over_disjunction(
        temp_database, parenthesized, third_kind, collapse_to):
    """A third unit fed over an unchanged disjunction determines a
    fragment in BOTH written forms of that disjunction --
    parenthesized `( o26={7} || o26={3} ) && o27={9}` and
    unparenthesized `o26={7} || o26={3} && o27={9}` (scripted spec
    texts; the ledger splits top-level conjuncts). Keying the
    parenthesized fragment by its own text instead of its assigned
    output left the third unit determining nothing: vacuous
    no_change / holds=true even after a collapse to the other
    alternative. Readings pinned here, identical in both forms:
    a third unit present verbatim as the {7} alternative determines
    that alternative (no_change while the disjunction stands and
    after a collapse to plain {7}; displaced, collapse named as
    displacer, after a collapse to plain {3}); a third unit only
    entailed by the {7} alternative and not verbatim present
    (`o26 = {7}+{0}`) determines the whole disjunction (no_change
    while it stands; displaced after a collapse to EITHER plain
    alternative, including {7}, which still entails it -- `holds`
    reads the formula text, not evaluator behaviour)."""
    blocks = _linked_blocks(5)
    u1, u2 = step2.PROBE_UNIT_1, step2.PROBE_UNIT_2
    if parenthesized:
        s2 = ("always ( ( o26[t]:bv[24] = { 7 }:bv[24] || "
              "o26[t]:bv[24] = { 3 }:bv[24] ) && "
              "o27[t]:bv[24] = { 9 }:bv[24] ).")
    else:
        s2 = ("always ( o26[t]:bv[24] = { 7 }:bv[24] || "
              "o26[t]:bv[24] = { 3 }:bv[24] && "
              "o27[t]:bv[24] = { 9 }:bv[24] ).")
    if third_kind == "verbatim":
        u3 = "always ( o26[t]:bv[24] = { 7 }:bv[24] )."
    else:
        u3 = "always ( o26[t]:bv[24] = { 7 }:bv[24]+{ 0 }:bv[24] )."
    s4 = (f"always ( o26[t]:bv[24] = {{ {collapse_to} }}:bv[24] && "
          "o27[t]:bv[24] = { 9 }:bv[24] ).")
    feeds = [
        (1, u1, ALICE, u1),
        (2, u2, ALICE, s2),
        # Third unit: spec text unchanged by its step.
        (3, u3, BOB, s2),
        (4, "always ( o28[t]:bv[24] = { 1 }:bv[24] ).", ALICE, s4),
    ]
    for height, unit, account, text_after in feeds:
        db.record_spec_unit_feeds(blocks[height].block_hash, height, [{
            "unit_text": unit,
            "tx_hash": f"{height:02x}" * 32,
            "account": account,
            "spec_text_after": text_after}])

    def ledger_at(height):
        return {(e["unit"], e["account"]): e for e in
                db.get_survival_ledger(height=height)}

    at_third = ledger_at(3)
    assert at_third[(u1, ALICE)]["status"] == "in_force"
    assert at_third[(u2, ALICE)]["status"] == "in_force"
    assert at_third[(u3, BOB)]["status"] == "no_change"
    assert at_third[(u3, BOB)]["holds"] is True

    at_collapse = ledger_at(4)
    third = at_collapse[(u3, BOB)]
    if third_kind == "verbatim" and collapse_to == 7:
        assert third["status"] == "no_change"
        assert third["holds"] is True
    else:
        assert third["status"] == "displaced"
        assert third["holds"] is False
        assert third["displacer_tx_hash"] == "04" * 32
        assert third["displacer_block_height"] == 4
    first = at_collapse[(u1, ALICE)]
    second = at_collapse[(u2, ALICE)]
    if collapse_to == 7:
        assert first["status"] == "in_force"
        assert first["holds"] is True
        assert second["status"] == "displaced"
        assert second["displacer_tx_hash"] == "04" * 32
    else:
        assert first["status"] == "partially_displaced"
        assert first["holds"] is False
        assert first["displacer_tx_hash"] == "04" * 32
        assert second["status"] == "in_force"
        assert second["holds"] is True


def test_disjunction_introduced_then_removed_and_third_fragment_removed(
        temp_database):
    """Introduced-then-removed, both readings: a third unit that
    introduces its own fragment over a standing (parenthesized)
    disjunction reads in_force, then displaced with the removing
    step named when that fragment is removed while the disjunction
    still stands; the disjunction itself, introduced at height 2
    and removed by a later collapse to plain o26={3}, then
    partially displaces the first unit with the collapse named,
    while the second unit stays in force."""
    blocks = _linked_blocks(6)
    u1, u2 = step2.PROBE_UNIT_1, step2.PROBE_UNIT_2
    disjunction = ("( o26[t]:bv[24] = { 7 }:bv[24] || "
                   "o26[t]:bv[24] = { 3 }:bv[24] )")
    s2 = f"always ( {disjunction} && o27[t]:bv[24] = {{ 9 }}:bv[24] )."
    u3 = "always ( o28[t]:bv[24] = { 1 }:bv[24] )."
    s3 = (f"always ( {disjunction} && o27[t]:bv[24] = {{ 9 }}:bv[24] "
          "&& o28[t]:bv[24] = { 1 }:bv[24] ).")
    s5 = ("always ( o26[t]:bv[24] = { 3 }:bv[24] && "
          "o27[t]:bv[24] = { 9 }:bv[24] ).")
    feeds = [
        (1, u1, u1),
        (2, u2, s2),
        (3, u3, s3),
        # o28 fragment removed; disjunction still stands.
        (4, "always ( o29[t]:bv[24] = { 2 }:bv[24] ).", s2),
        # Disjunction removed (collapse to plain {3}).
        (5, "always ( o30[t]:bv[24] = { 4 }:bv[24] ).", s5),
    ]
    for height, unit, text_after in feeds:
        db.record_spec_unit_feeds(blocks[height].block_hash, height, [{
            "unit_text": unit,
            "tx_hash": f"{height:02x}" * 32,
            "account": ALICE,
            "spec_text_after": text_after}])

    def ledger_at(height):
        return {e["unit"]: e for e in db.get_survival_ledger(height=height)}

    assert ledger_at(3)[u3]["status"] == "in_force"
    at_removed = ledger_at(4)
    assert at_removed[u3]["status"] == "displaced"
    assert at_removed[u3]["holds"] is False
    assert at_removed[u3]["displacer_tx_hash"] == "04" * 32
    assert at_removed[u1]["holds"] is True
    assert at_removed[u2]["holds"] is True
    at_collapse = ledger_at(5)
    assert at_collapse[u1]["status"] == "partially_displaced"
    assert at_collapse[u1]["displacer_tx_hash"] == "05" * 32
    assert at_collapse[u1]["displacer_block_height"] == 5
    assert at_collapse[u2]["status"] == "in_force"
    assert at_collapse[u2]["holds"] is True


@pytest.mark.parametrize("third_kind", ["verbatim", "entailed"])
@pytest.mark.parametrize("collapse_to", [7, 3])
def test_third_unchanged_unit_over_always_wrapped_disjunction(
        temp_database, third_kind, collapse_to):
    """The third-unit readings over the always-wrapped form of
    the disjunction, ``always ( o26={7} ) || always ( o26={3} )``
    (scripted spec text; the native form for kept alternatives
    is not run). Normalized to ``( o26={7} ) || ( o26={3} )``
    keyed by o26, it reads exactly like the disjunction inside
    one wrapper: a third unit present verbatim as the {7}
    alternative determines that alternative (no_change while it
    stands and after a collapse to plain {7}; displaced, the
    collapse named, after a collapse to plain {3}); a third unit
    only entailed by {7} determines the whole disjunction
    (displaced by a collapse to either plain alternative --
    `holds` reads the formula text, not evaluator behaviour).
    Before the normalization the fragment text was mutilated
    (``o26={7} ) || always ( o26={3}``) with no alternatives, so
    the first unit read displaced instead of surviving as an
    alternative and the third unit determined the mutilated
    text. The first unit also carries o27={9}, which the
    always-wrapped spec text no longer carries as a conjunct,
    so it reads partially_displaced while that text stands and
    in_force again after a collapse back to {7} && o27={9}."""
    blocks = _linked_blocks(5)
    u1, u2 = step2.PROBE_UNIT_1, step2.PROBE_UNIT_2
    s2 = ("always ( o26[t]:bv[24] = { 7 }:bv[24] ) || "
          "always ( o26[t]:bv[24] = { 3 }:bv[24] ).")
    if third_kind == "verbatim":
        u3 = "always ( o26[t]:bv[24] = { 7 }:bv[24] )."
    else:
        u3 = "always ( o26[t]:bv[24] = { 7 }:bv[24]+{ 0 }:bv[24] )."
    s4 = (f"always ( o26[t]:bv[24] = {{ {collapse_to} }}:bv[24] && "
          "o27[t]:bv[24] = { 9 }:bv[24] ).")
    feeds = [
        (1, u1, ALICE, u1),
        (2, u2, ALICE, s2),
        # Third unit: spec text unchanged by its step.
        (3, u3, BOB, s2),
        (4, "always ( o28[t]:bv[24] = { 1 }:bv[24] ).", ALICE, s4),
    ]
    for height, unit, account, text_after in feeds:
        db.record_spec_unit_feeds(blocks[height].block_hash, height, [{
            "unit_text": unit,
            "tx_hash": f"{height:02x}" * 32,
            "account": account,
            "spec_text_after": text_after}])

    def ledger_at(height):
        return {(e["unit"], e["account"]): e for e in
                db.get_survival_ledger(height=height)}

    at_third = ledger_at(3)
    assert at_third[(u1, ALICE)]["status"] == "partially_displaced"
    assert at_third[(u1, ALICE)]["holds"] is False
    assert at_third[(u2, ALICE)]["status"] == "in_force"
    assert at_third[(u2, ALICE)]["holds"] is True
    assert at_third[(u3, BOB)]["status"] == "no_change"
    assert at_third[(u3, BOB)]["holds"] is True

    at_collapse = ledger_at(4)
    third = at_collapse[(u3, BOB)]
    if third_kind == "verbatim" and collapse_to == 7:
        assert third["status"] == "no_change"
        assert third["holds"] is True
    else:
        assert third["status"] == "displaced"
        assert third["holds"] is False
        assert third["displacer_tx_hash"] == "04" * 32
        assert third["displacer_block_height"] == 4
    first = at_collapse[(u1, ALICE)]
    second = at_collapse[(u2, ALICE)]
    if collapse_to == 7:
        assert first["status"] == "in_force"
        assert first["holds"] is True
        assert second["status"] == "displaced"
        assert second["displacer_tx_hash"] == "04" * 32
    else:
        assert first["status"] == "partially_displaced"
        assert first["holds"] is False
        assert first["displacer_tx_hash"] == "04" * 32
        assert second["status"] == "in_force"
        assert second["holds"] is True


def test_getaccountrules_is_in_the_expensive_rpc_tier():
    """The request bound on the view: `getaccountrules`
    recomputes the survival ledger over the recorded feed
    history, so it sits in server.py's expensive tier -- per
    connection the expensive bucket (burst 2, refill 0.5/s) on
    top of the general bucket (burst 10, refill 5/s), and
    globally at most _EXPENSIVE_RPC_CONCURRENCY (2) expensive
    calls inside handler.execute() at once, excess refused
    BUSY without running the handler. The constants are pinned
    as main ships them; the ledger read's own 5.0 s deadline
    bounds each admitted request."""
    import types as _types

    from server import (
        _EXPENSIVE_BURST, _EXPENSIVE_COMMANDS,
        _EXPENSIVE_REFILL_PER_SEC, _EXPENSIVE_RPC_CONCURRENCY,
        _RPC_BURST, _RPC_REFILL_PER_SEC, _RpcLimiter,
        _expensive_rpc_sema, process_command)

    assert "getaccountrules" in _EXPENSIVE_COMMANDS
    assert (_RPC_BURST, _RPC_REFILL_PER_SEC) == (10.0, 5.0)
    assert (_EXPENSIVE_BURST, _EXPENSIVE_REFILL_PER_SEC) == (2.0, 0.5)
    assert _EXPENSIVE_RPC_CONCURRENCY == 2
    limiter = _RpcLimiter(now=0.0)
    verdicts = [limiter.allow("getaccountrules", 0.0)
                for _ in range(4)]
    assert verdicts == [True, True, False, False]
    # One expensive token refills after 2 s at 0.5/s.
    assert limiter.allow("getaccountrules", 2.0) is True
    assert limiter.allow("getaccountrules", 2.0) is False

    calls = []
    handler = _types.SimpleNamespace(
        execute=lambda raw, container: calls.append(raw) or "{}")
    container = _types.SimpleNamespace(
        command_handlers={"getaccountrules": handler})
    held = 0
    try:
        for _ in range(_EXPENSIVE_RPC_CONCURRENCY):
            assert _expensive_rpc_sema.acquire(blocking=False)
            held += 1
        ok, resp = process_command(
            "getaccountrules someaccount", container, "1.2.3.4:5")
        assert ok is True
        assert json.loads(resp)["error"]["code"] == "BUSY"
        assert calls == []
    finally:
        for _ in range(held):
            _expensive_rpc_sema.release()


def test_view_during_shadow_rebuild_serves_persisted_snapshot(
        temp_database, shadow_driver, monkeypatch):
    """During an in-progress shadow rebuild the view answers the
    persisted snapshot from before the rebuild started -- the
    rebuilt shadow is installed only after its replay completes, it
    writes no rows, and getaccountrules never reads the in-memory
    shadow. Observed from inside the rebuild's own feed."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    step2._commit(chain, [b1])
    before = step2._view()
    assert before["snapshot"]["height"] == b1[0].header.block_number

    observed = {}
    inner = step2.ScriptedTauDriver()

    class ObservingDriver:
        def feed(self, unit):
            observed["during"] = step2._view()
            observed["installed_during"] = chain_state._shadow_spec
            return inner.feed(unit)

        def current_spec(self):
            return inner.current_spec()

        def spec_revision(self):
            return inner.spec_revision()

    chain_state.set_shadow_driver_factory(lambda: ObservingDriver())
    monkeypatch.setattr(chain_state, "_journal_groups_after", lambda cursor: [{
        "tip": b1[0].block_hash,
        "height": b1[0].header.block_number,
        "units": [step2.PROBE_UNIT_1],
        "reset_units": [],
        "expected_outcomes": [None],
        "last_seq": 1,
    }])
    rebuilt = chain_state.rebuild_shadow_from_journal()
    assert rebuilt is not None
    # Mid-rebuild: the same persisted answer, and the half-replayed
    # shadow was not yet installed as the node's.
    assert observed["during"]["snapshot"] == before["snapshot"]
    assert observed["during"]["shared_spec"]["normalized_text"] == \
        before["shared_spec"]["normalized_text"]
    assert observed["installed_during"] is not rebuilt
    # After: installed, and the view still serves the persisted rows.
    assert chain_state.get_shadow_spec() is rebuilt
    assert step2._view()["snapshot"] == before["snapshot"]


# --- read deadline + records after a fault (overnight standard) ---------

def _linked_blocks(count):
    """Canonical chain of empty blocks 0..count-1, head at the last."""
    from block import Block as _Block
    blocks = []
    prev = "00" * 32
    for number in range(count):
        block = _Block.create(
            block_number=number, previous_hash=prev, transactions=[],
            proposer_pubkey=ap.ALICE, timestamp=1_700_000_000 + number)
        db.add_block(block)
        blocks.append(block)
        prev = block.block_hash
    db.set_chain_state_value("canonical_head_hash", blocks[-1].block_hash)
    db.set_chain_state_value("canonical_head_number", str(count - 1))
    return blocks


def test_ledger_read_deadline_withholds_labelled(
        temp_database, shadow_driver, monkeypatch):
    """The read runs under one shared wall-clock budget: past it
    db raises and getaccountrules withholds the affected half,
    labelled deadline_exceeded -- the history-scaling phases are
    deadline-checked (an overrun is bounded by one uninterruptible
    query or loop interval, not by the history length), and no
    partial answer is presented as complete."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    step2._commit(chain, [b1])

    with pytest.raises(db.LedgerDeadlineExceeded):
        db.get_survival_ledger(deadline_seconds=0)
    # Inside the deadline the same read answers normally.
    assert db.get_survival_ledger(deadline_seconds=60)

    # A zero shared budget now expires in the first history-scaling
    # phase (the registry getter's canonicality walk): both halves
    # are withheld and labelled, nothing partial is served.
    monkeypatch.setattr(db, "LEDGER_READ_DEADLINE_SECONDS", 0)
    data = step2._view()
    assert data["status"] == "deadline_exceeded"
    assert data["snapshot"] is None
    assert data["shared_spec"] is None
    assert data["registry"]["registry_status"] == "deadline_exceeded"
    assert data["registry"]["accepted_clauses"] == []


def test_registry_recording_gap_is_not_recorded_not_stale(
        temp_database):
    """Records after a fault, registry half: snapshots are recorded
    per block, so a missing row at the asked height means that
    block's write failed. The read answers not_recorded with empty
    lists -- never the older registry relabelled as that height's
    (the state may have changed in the missing block). Heights
    with intact rows answer normally."""
    blocks = _linked_blocks(6)
    state3 = {"clauses": [{"acceptor_pubkey": ALICE.lower(),
                           "target_stream": step1.STREAM,
                           "clause_body": "body at three"}],
              "rule_change_requests": [], "rule_clauses_root": "aa" * 32}
    state5 = {"clauses": [{"acceptor_pubkey": ALICE.lower(),
                           "target_stream": step1.STREAM,
                           "clause_body": "body at five"}],
              "rule_change_requests": [], "rule_clauses_root": "bb" * 32}
    # Height 4's write "failed": rows at 3 and 5 only.
    assert db.record_registry_snapshot(blocks[3].block_hash, 3, state3)
    assert db.record_registry_snapshot(blocks[5].block_hash, 5, state5)

    gap = step2._view(height=4)["registry"]
    assert gap["registry_status"] == "not_recorded"
    assert gap["registry_at_requested_height"] is False
    assert gap["registry_height"] == 3  # last recorded, labelled
    assert gap["accepted_clauses"] == []

    intact = step2._view(height=3)["registry"]
    assert intact["registry_status"] == "recorded"
    assert intact["accepted_clauses"][0]["clause_body"] == "body at three"
    tip = step2._view()["registry"]
    assert tip["registry_height"] == 5
    assert tip["accepted_clauses"][0]["clause_body"] == "body at five"


def test_feed_recording_gap_withholds_ledger_labelled(
        temp_database, shadow_driver):
    """Records after a fault, ledger half: a canonical snapshot
    block with no recorded feed rows (feed write failed, or
    catch-up snapshot without local feeds) makes the ledger
    incomplete. unit_status is withheld (null, labelled
    incomplete, gap height named); the snapshot text is still
    served. Without the label the missing block's units would
    silently read as absent while the text reflects them."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    step2._commit(chain, [b1])
    h1 = b1[0].header.block_number
    data, status = _unit_status()
    assert data["shared_spec"]["unit_status_status"] == "recorded"
    assert status[step2.PROBE_UNIT_1]["status"] == "in_force"

    # Next block: snapshot persisted, feed write failed (no rows).
    from block import Block as _Block
    b2 = _Block.create(
        block_number=h1 + 1, previous_hash=b1[0].block_hash,
        transactions=[], proposer_pubkey=ap.ALICE,
        timestamp=1234567892)
    assert db.record_spec_snapshot(
        b2.block_hash, h1 + 1, 3,
        "always ( o26[t]:bv[24] = { 3 }:bv[24] ).", "cc" * 32)
    db.add_block(b2)
    db.set_chain_state_value("canonical_head_hash", b2.block_hash)
    db.set_chain_state_value("canonical_head_number", str(h1 + 1))

    assert db.ledger_feed_gaps() == [h1 + 1]
    data = step2._view()
    assert "{ 3 }" in data["shared_spec"]["normalized_text"]
    assert data["shared_spec"]["unit_status"] is None
    assert data["shared_spec"]["unit_status_status"] == "incomplete"
    assert data["shared_spec"]["unit_status_gap_heights"] == [h1 + 1]
    assert data["shared_spec"]["unit_status_gap_count"] == 1
    # The intact height still answers its complete ledger.
    data, status = _unit_status(height=h1)
    assert data["shared_spec"]["unit_status_status"] == "recorded"
    assert status[step2.PROBE_UNIT_1]["status"] == "in_force"


def test_step_less_snapshot_records_marker_not_gap(
        temp_database):
    """An empty reset snapshots with no persist steps; the recorder
    writes a marker feed row so the block is distinguishable from
    a failed feed write (no false incomplete label), and the
    ledger replay ignores the marker."""
    blocks = _linked_blocks(2)
    fake_shadow = types.SimpleNamespace(
        last_steps=[], normalized_text="always ( o26[t]:bv[24] ).")
    chain_state._record_survival_feeds(
        blocks[1], types.SimpleNamespace(metadata={}), fake_shadow,
        False, "")
    assert db.record_spec_snapshot(
        blocks[1].block_hash, 1, 0, fake_shadow.normalized_text,
        "dd" * 32)
    assert db.ledger_feed_gaps() == []
    assert db.get_survival_ledger() == []


def test_outcome_write_fault_absent_then_rebuild_rerecords(
        temp_database, shadow_driver, monkeypatch):
    """Records after a fault, outcomes: the outcome is written
    twice -- once by _record_rule_outcomes, then re-recorded with
    its shadow_revision by the survival-feed attribution -- so a
    single failed write is healed by the second. When both writes
    fail, gettxstatus answers confirmed with NO rule_outcome
    field -- the same absence as a non-rule or pre-feature
    transaction, never a fabricated outcome. The state rebuild
    replay re-runs the same recorder per block, so a rebuild
    re-records the outcome (INSERT OR REPLACE) and the field
    returns."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    # Both outcome writes fail (the fault); everything else commits.
    real_record = db.record_rule_outcomes
    monkeypatch.setattr(db, "record_rule_outcomes",
                        lambda *a, **k: None)
    genesis = step2._genesis_block()
    db.add_block(genesis)
    chain_state._record_rule_outcomes(b1[0], b1[1].next_snapshot)
    chain_state._record_registry_snapshot(b1[0], b1[1].next_snapshot)
    chain_state._record_shadow_snapshot(b1[0], b1[1].next_snapshot)
    monkeypatch.setattr(db, "record_rule_outcomes", real_record)
    db.add_block(b1[0])
    db.set_chain_state_value("canonical_head_hash", b1[0].block_hash)
    db.set_chain_state_value(
        "canonical_head_number", str(b1[0].header.block_number))

    container = types.SimpleNamespace(db=db)
    resp = json.loads(gettxstatus.execute(
        f"gettxstatus {b1[0].tx_ids[0]}", container))
    assert resp["data"]["status"] == "confirmed"
    assert "rule_outcome" not in resp["data"]

    # Rebuild replay calls the same recorder for the block.
    chain_state._record_rule_outcomes(b1[0], b1[1].next_snapshot)
    resp = json.loads(gettxstatus.execute(
        f"gettxstatus {b1[0].tx_ids[0]}", container))
    assert resp["data"]["rule_outcome"]["outcome"] == "ACCEPTED_CHANGED"


def test_partial_feed_write_rolls_back(temp_database):
    """A feed write that fails mid-batch leaves no partial rows:
    the recorder rolls back, so a later unrelated commit cannot
    flush half a block's steps as if complete."""
    good = {"unit_text": step2.PROBE_UNIT_1, "tx_hash": "tx-a",
            "account": ALICE, "spec_text_after": "always ( )."}
    bad = {"unit_text": step2.PROBE_UNIT_2, "tx_hash": "tx-b",
           "account": ALICE, "spec_text_after": {"not": "bindable"}}
    assert db.record_spec_unit_feeds("hash-x", 7, [good, bad]) is False
    # An unrelated successful write commits on the same connection.
    assert db.record_spec_unit_feeds("hash-y", 8, [good]) is True
    with db._db_lock:
        rows = db._db_conn.execute(
            "SELECT block_hash FROM spec_unit_feeds "
            "ORDER BY block_hash").fetchall()
    assert rows == [("hash-y",)]


def test_gap_scan_inside_deadline_single_query(temp_database):
    """Pass 6: the feed-gap scan runs inside the same budget (it
    used to scan every snapshot plus one query per snapshot,
    outside the deadline, holding _db_lock) and as ONE combined
    query. Past the deadline it raises instead of scanning on."""
    blocks = _linked_blocks(4)
    for block in blocks[1:]:
        assert db.record_spec_snapshot(
            block.block_hash, block.header.block_number, 0,
            "always ( o26[t]:bv[24] ).", "ee" * 32)
    # Block 2 has feed rows; blocks 1 and 3 are gaps.
    assert db.record_spec_unit_feeds(
        blocks[2].block_hash, 2,
        [{"unit_text": None, "tx_hash": None, "account": None,
          "spec_text_after": ""}])
    statements = []
    db._db_conn.set_trace_callback(statements.append)
    try:
        assert db.ledger_feed_gaps() == [1, 3]
    finally:
        db._db_conn.set_trace_callback(None)
    feed_queries = [q for q in statements
                    if "spec_unit_feeds" in q]
    assert len(feed_queries) == 1, feed_queries
    with pytest.raises(db.LedgerDeadlineExceeded):
        db.ledger_feed_gaps(deadline_seconds=0)


def test_canonicality_walk_deadline_checked(temp_database):
    """Pass 6: the canonicality walk behind both snapshot getters
    is deadline-checked, not an unbounded lock-holding loop; the
    candidate-metadata fetchall before it is one query, checked
    immediately after via the walk's opening check."""
    blocks = _linked_blocks(3)
    assert db.record_spec_snapshot(
        blocks[2].block_hash, 2, 0,
        "always ( o26[t]:bv[24] ).", "ff" * 32)
    state = {"clauses": [], "rule_change_requests": [],
             "rule_clauses_root": None}
    assert db.record_registry_snapshot(blocks[2].block_hash, 2, state)
    past = time.monotonic() - 1
    with pytest.raises(db.LedgerDeadlineExceeded):
        db.get_spec_snapshot_at(deadline=past)
    with pytest.raises(db.LedgerDeadlineExceeded):
        db.get_registry_snapshot_at(deadline=past)
    # Inside the budget both answer normally.
    assert db.get_spec_snapshot_at()["height"] == 2
    assert db.get_registry_snapshot_at()["height"] == 2


def test_gap_scan_expiry_serves_snapshot_text(
        temp_database, shadow_driver, monkeypatch):
    """Pass 6: when the shared budget expires in the gap scan
    (after the snapshot was resolved), unit_status is withheld
    labelled deadline_exceeded and the snapshot text is still
    served -- the expiry phase decides what is withheld."""
    chain = step2.Chain()
    chain.receipt = step1._receipt("ACCEPTED_CHANGED", 1, 2)
    b1 = chain.apply([step1._rule_tx(step2.PROBE_UNIT_1, seq=0)])
    step2._commit(chain, [b1])

    def _expired(height=None, deadline=None):
        raise db.LedgerDeadlineExceeded("gap scan")
    monkeypatch.setattr(db, "ledger_feed_gaps", _expired)
    data = step2._view()
    assert data["status"] == "recorded"
    assert data["shared_spec"]["normalized_text"]
    assert data["shared_spec"]["unit_status"] is None
    assert data["shared_spec"]["unit_status_status"] == \
        "deadline_exceeded"
