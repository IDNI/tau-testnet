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
