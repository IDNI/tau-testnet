"""Authority chain at admission, apply and release: preconditions, screens,
escape by target level, sibling failure, registry readers and persistence."""
import copy
from unittest.mock import patch

import pytest

import db
import tau_defs
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, sign_tx
from consensus import sender_policy
from consensus.admission import TipAdmissionView
from consensus.approvals import (
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_OPEN,
    ApprovalRequestLifecycleManager,
    TransferVote,
)
from consensus.clause_registry import clause_corpus_label
from consensus.governance import ConsensusLifecycleManager
from consensus.policy_mock import MockPolicyEvaluator
from consensus.rule_offers import (
    RuleOfferDecision,
    RuleOfferShapeError,
    clause_body_v1,
)

from test_rule_change_release import (  # noqa: F401  (helpers)
    Chain,
    D,
    LATE,
    _reload,
    _seed_state,
    _vote,
)
from test_rule_change_requests import (
    ALICE,
    BAD_GUARD_TEXT,
    BOB,
    CAROL,
    HEIGHT,
    KIND_ACCEPT,
    KIND_SET,
    MALLORY,
    OFFER_ID,
    OFFER_TEXT,
    POLICY_KEY,
    _OFF,
    _ON,
    _admit,
    _apply,
    _lm,
    _logs,
    _request,
    _tx,
)

SLOT = {1: 18, 2: 19, 3: 20, 4: 21}
SIGNER = {1: (SK_BOB, BOB), 2: (SK_CAROL, CAROL), 3: (SK_MALLORY, MALLORY)}
SET = {level: tau_defs.authority_kind("set", level) for level in range(1, 5)}
REVOKE = {level: tau_defs.authority_kind("revoke", level) for level in range(1, 5)}


def _text(level, rev=0):
    return (
        "always ( (i%d[t]:bv[384] = { #x%s }:bv[384]) ? %s : %s )."
        % (SLOT[level], f"{level}{rev}" * 48, _ON, _OFF)
    )


def _body(level, rev=0):
    return clause_body_v1(_text(level, rev))


def _key(level):
    return (ALICE, tau_defs.authority_index(level))


class Wired:
    """Per-body verdicts: every authority body allows once its own slot is filled."""

    def __init__(self):
        self.evs = {}
        for pool in ("apply", "admission"):
            ev = MockPolicyEvaluator(pool=pool)
            for level in SLOT:
                for rev in range(4):
                    self.gate(ev, _body(level, rev), SLOT[level])
            sender_policy.set_evaluator(pool, ev)
            self.evs[pool] = ev

    @staticmethod
    def gate(ev, body, slot):
        ev.set_verdict(
            body, lambda inputs, s=slot: "0" if inputs.get(f"i{s}", "0") == "0" else "1")

    def allow(self, body):
        for ev in self.evs.values():
            ev.set_verdict(body, "1")

    def allow_all(self, levels, revs=range(4)):
        for level in levels:
            for rev in revs:
                self.allow(_body(level, rev))


@pytest.fixture(autouse=True)
def wired():
    w = Wired()
    yield w
    for pool in w.evs:
        sender_policy.set_evaluator(pool, None)


def _lm_levels(levels, **kw):
    lm = _lm(**kw)
    for level in range(1, levels + 1):
        lm.rule_offers.accepted_clauses[_key(level)] = _body(level)
    return lm


def _chain(levels, **kw):
    return Chain(_lm_levels(levels, **kw))


def _req(kind, level, rev=1, *, approvers=None, seq=0, expire=LATE):
    text = _text(level, rev) if kind in tuple(SET.values()) else ""
    return _request(kind, text=text, approvers=approvers if approvers is not None else {},
                    seq=seq, expire=expire)


def _signed_vote(req, level):
    sk, pk = SIGNER[level]
    return _vote(req.request_id, sk=sk, voter=pk)


def _ready(chain, *reqs):
    for r in reqs:
        assert chain.book.submit_rule_change(r, HEIGHT)
        assert chain.book.mark_rule_change_ready(r.request_id)


def _pair(make_a, make_b, a_first):
    for n in range(1, 400):
        a, b = make_a(n), make_b(n)
        if (a.request_id < b.request_id) == a_first:
            return a, b
    raise AssertionError("no id ordering found")


# --- recovery and escape --------------------------------------------------------

def test_r2_keys_replace_r1_without_r1s_approvers():
    chain = _chain(2)
    req = _req(SET[1], 1, approvers={SLOT[2]: CAROL})
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_OPEN
    chain.block(_signed_vote(req, 2))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(_key(1)) == _body(1, 1)
    assert chain.clause(_key(2)) == _body(2)


def test_r1_approvers_alone_cannot_release_an_r1_replacement_until_the_escape():
    chain = _chain(2)
    req = _req(SET[1], 1, approvers={SLOT[1]: BOB, SLOT[2]: CAROL})
    chain.block(_tx(req))
    chain.block(_signed_vote(req, 1))
    assert chain.entry(req).voted == {SLOT[1]: BOB}
    assert chain.entry(req).status == STATUS_OPEN and not chain.entry(req).ready
    chain.block(height=HEIGHT + D - 1)
    assert chain.entry(req).status == STATUS_OPEN
    assert chain.clause(_key(1)) == _body(1)
    chain.block(height=HEIGHT + D)
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(_key(1)) == _body(1, 1)


def test_an_r2_replacement_above_the_cutoff_never_escapes_and_releases_on_r3s_approvals():
    chain = _chain(3)
    req = _req(SET[2], 2, approvers={SLOT[2]: CAROL, SLOT[3]: MALLORY})
    chain.block(_tx(req))
    for height in (HEIGHT + D - 1, HEIGHT + D, HEIGHT + D + 500):
        chain.block(height=height)
        assert chain.entry(req).status == STATUS_OPEN and not chain.entry(req).ready
    assert chain.clause(_key(2)) == _body(2)
    chain.block(_signed_vote(req, 3))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(_key(2)) == _body(2, 1)


def test_creating_r2_is_judged_by_r1_and_never_escapes():
    chain = _chain(1)
    req = _req(SET[2], 2, approvers={SLOT[1]: BOB})
    chain.block(_tx(req))
    chain.block(height=HEIGHT + D + 5)
    assert chain.entry(req).status == STATUS_OPEN
    assert chain.clause(_key(2)) is None
    chain.block(_signed_vote(req, 1))
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(_key(2)) == _body(2, 1)


@pytest.mark.parametrize("kind,level,levels", [(SET[2], 2, 1), (SET[3], 3, 2), (SET[2], 2, 3)])
def test_a_request_whose_judge_allows_empty_slots_executes_in_its_own_block(
        wired, kind, level, levels):
    wired.allow_all(range(1, levels + 1))
    chain = _chain(levels)
    req = _req(kind, level)
    result = chain.block(_tx(req))
    assert _tx(req)["tx_id"] in result.accepted_tx_ids
    assert chain.entry(req).status == STATUS_EXECUTED
    assert chain.clause(_key(level)) == _body(level, 1)


def test_escape_follows_the_target_level_only():
    book = ApprovalRequestLifecycleManager()
    low, high = _req(REVOKE[1], 1), _req(REVOKE[2], 2)
    book.submit_rule_change(low, HEIGHT)
    book.submit_rule_change(high, HEIGHT)
    def default_delay(entry):
        return tau_defs.default_escape_delay(tau_defs.kind_target(entry.kind)[0])

    assert book.mark_escape_due_ready(HEIGHT + D - 1, default_delay) == []
    assert book.mark_escape_due_ready(HEIGHT + D, default_delay) == [low.request_id]
    assert not book.get_rule_change(high.request_id).ready


# --- structure: gaps, depth, kinds ----------------------------------------------

BAD_STRUCTURE = {
    "gap": (SET[3], 3, 1, "R3 needs R2 first"),
    "revoke_non_top": (REVOKE[1], 1, 2, "only the top rule R2"),
    "revoke_absent": (REVOKE[4], 4, 3, "no registered R4"),
}


@pytest.mark.parametrize("name", list(BAD_STRUCTURE))
def test_structurally_invalid_requests_are_refused_at_admission_and_ignored_at_apply(name):
    kind, level, levels, expected = BAD_STRUCTURE[name]
    lm = _lm_levels(levels)
    tx = _tx(_req(kind, level))
    admitted = _admit(tx, lm)
    assert not admitted.is_valid and expected in admitted.error
    result, post, meta = _apply(tx, lm)
    assert tx["tx_id"] not in result.accepted_tx_ids
    assert post.approval_requests.rule_change_requests == {}
    assert expected in _logs(result)
    assert meta["sequence_numbers"].get(ALICE, 0) == 0
    assert dict(post.rule_offers.accepted_clauses.items()) == dict(
        lm.rule_offers.accepted_clauses.items())


def test_a_ninth_level_and_kind_twenty_are_refused():
    lm = _lm_levels(4)
    tx = sign_tx(dict(_tx(_request(SET[1], text=_text(1))), kind=20), SK_ALICE)
    assert not _admit(tx, lm).is_valid
    result, post, _ = _apply(tx, lm)
    assert tx["tx_id"] not in result.accepted_tx_ids
    assert post.approval_requests.rule_change_requests == {}


def test_r4_can_be_created_replaced_and_revoked(wired):
    wired.allow_all(range(1, 5))
    chain = _chain(3)
    create = _req(SET[4], 4, 1, seq=0)
    replace = _req(SET[4], 4, 2, seq=1)
    revoke = _req(REVOKE[4], 4, seq=2)
    chain.block(_tx(create))
    assert chain.clause(_key(4)) == _body(4, 1)
    chain.block(_tx(replace))
    assert chain.clause(_key(4)) == _body(4, 2)
    chain.block(_tx(revoke))
    assert chain.clause(_key(4)) is None
    for r in (create, replace, revoke):
        assert chain.entry(r).status == STATUS_EXECUTED
    assert [chain.clause(_key(n)) for n in (1, 2, 3)] == [_body(n) for n in (1, 2, 3)]


@pytest.mark.parametrize("kind,levels", [(4, 1), (6, 1), (8, 2), (10, 3)])
def test_an_authority_body_reading_a_custom_input_is_refused_at_admission_and_apply(kind, levels):
    lm = _lm_levels(levels)
    tx = _tx(_request(kind, text=BAD_GUARD_TEXT, approvers={}, expire=LATE))
    admitted = _admit(tx, lm)
    assert not admitted.is_valid and "i13" in admitted.error
    result, post, _ = _apply(tx, lm)
    assert tx["tx_id"] not in result.accepted_tx_ids
    assert post.approval_requests.rule_change_requests == {}


@pytest.mark.parametrize("level,levels", [(1, 1), (2, 1), (3, 2)])
def test_every_authority_set_kind_builds_its_body_in_the_apply_pool(wired, level, levels):
    wired.allow_all(range(1, 4))
    chain = _chain(levels)
    wired.evs["apply"].fail_build(_body(level, 1))
    req = _req(SET[level], level)
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_FAILED
    assert chain.clause(_key(level)) == (_body(level) if level <= levels else None)


# --- release: re-check, screen, siblings ----------------------------------------

def test_a_ready_request_whose_chain_changed_fails_at_release_and_fails_no_siblings():
    chain = _chain(2)
    gap = _req(SET[3], 3, 1, seq=1)
    other = _req(SET[2], 2, 1, seq=2)
    _ready(chain, gap)
    assert chain.book.submit_rule_change(other, HEIGHT)
    chain.lm.rule_offers.accepted_clauses.pop(_key(2))
    chain.block()
    assert chain.entry(gap).status == STATUS_FAILED
    assert chain.clause(_key(3)) is None
    assert chain.entry(other).status == STATUS_OPEN


def test_a_failed_authority_release_writes_nothing_and_fails_no_siblings():
    chain = _chain(1)
    bad = _req(SET[1], 1, 1, seq=1)
    other = _req(SET[2], 2, 1, seq=2)
    _ready(chain, bad)
    assert chain.book.submit_rule_change(other, HEIGHT)
    chain.entry(bad).body = clause_body_v1(BAD_GUARD_TEXT)
    chain.block()
    assert chain.entry(bad).status == STATUS_FAILED
    assert chain.clause(_key(1)) == _body(1)
    assert chain.entry(other).status == STATUS_OPEN


@pytest.mark.parametrize("first_is_a", [True, False])
@pytest.mark.parametrize("second_kind", ["set", "revoke"])
def test_two_ready_authority_changes_execute_only_the_first(first_is_a, second_kind):
    chain = _chain(1)

    def make_a(n):
        return _req(SET[1], 1, 1, seq=n)

    def make_b(n):
        return (_req(SET[1], 1, 2, seq=n) if second_kind == "set"
                else _req(REVOKE[1], 1, seq=n))

    a, b = _pair(make_a, make_b, first_is_a)
    _ready(chain, a, b)
    chain.block()
    first, second = (a, b) if first_is_a else (b, a)
    assert chain.entry(first).status == STATUS_EXECUTED
    assert chain.entry(second).status == STATUS_FAILED
    if first is a:
        assert chain.clause(_key(1)) == _body(1, 1)
    elif second_kind == "set":
        assert chain.clause(_key(1)) == _body(1, 2)
    else:
        assert chain.clause(_key(1)) is None


def test_an_authority_change_fails_a_ready_r0_request_queued_after_it():
    chain = _chain(1)
    auth, r0 = _pair(lambda n: _req(SET[1], 1, 1, seq=n),
                     lambda n: _request(KIND_SET, seq=n, expire=LATE), True)
    _ready(chain, auth, r0)
    chain.block()
    assert chain.entry(auth).status == STATUS_EXECUTED
    assert chain.entry(r0).status == STATUS_FAILED
    assert chain.clause(POLICY_KEY) is None


def test_an_r0_change_executed_first_does_not_fail_a_queued_authority_change():
    chain = _chain(1)
    r0, auth = _pair(lambda n: _request(KIND_SET, seq=n, expire=LATE),
                     lambda n: _req(SET[1], 1, 1, seq=n), True)
    _ready(chain, r0, auth)
    chain.block()
    assert chain.entry(r0).status == STATUS_EXECUTED
    assert chain.entry(auth).status == STATUS_EXECUTED


def test_an_r1_edit_fails_a_pending_r2_replacement():
    chain = _chain(3)
    edit = _req(SET[1], 1, 1, seq=1)
    pending = _req(SET[2], 2, 1, seq=2, approvers={SLOT[3]: MALLORY})
    _ready(chain, edit)
    assert chain.book.submit_rule_change(pending, HEIGHT)
    chain.block()
    assert chain.entry(edit).status == STATUS_EXECUTED
    assert chain.entry(pending).status == STATUS_FAILED
    assert chain.clause(_key(1)) == _body(1, 1)
    assert chain.clause(_key(2)) == _body(2)


def test_a_vote_whose_judge_verdict_is_invalid_fails_the_request():
    chain = _chain(1)
    req = _req(SET[2], 2, approvers={SLOT[1]: BOB})
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_OPEN
    chain.lm.rule_offers.accepted_clauses.pop(_key(1))
    chain.block(_signed_vote(req, 1))
    assert chain.entry(req).status == STATUS_FAILED
    assert chain.clause(_key(2)) is None


# --- registry readers --------------------------------------------------------------

@pytest.mark.parametrize("level", range(1, 5))
def test_offers_cannot_write_any_authority_index(level):
    lm = _lm(offer=True)
    decision = RuleOfferDecision(
        offer_id=bytes.fromhex(OFFER_ID), actor_pubkey=ALICE, accept=True,
        rule_text=OFFER_TEXT)
    with patch("consensus.rule_offers.normalize_offer_rule_text",
               return_value=("body", tau_defs.authority_index(level))):
        with pytest.raises(RuleOfferShapeError):
            lm.rule_offers.submit_decision(decision)
    assert lm.rule_offers.clause_for(*_key(level)) is None


def test_corpus_labels_name_authority_levels():
    assert clause_corpus_label("ab" * 48, 5) == "clause_" + "ab" * 5 + "_o5"
    for level in range(1, 5):
        label = clause_corpus_label("ab" * 48, tau_defs.authority_index(level))
        assert label == "authority_R%d_%s" % (level, "ab" * 5)


# --- persistence, restore and isolation ---------------------------------------------

def test_kind_three_releases_after_a_reload_without_node_local_payloads(
        isolated_chain_state, temp_database):
    chain = _chain(1, offer=True)
    req = _request(KIND_ACCEPT, approvers={SLOT[1]: BOB}, expire=LATE)
    chain.block(_tx(req))
    assert chain.entry(req).status == STATUS_OPEN
    _seed_state(chain.lm)
    reloaded = _reload()
    reloaded.rule_offers.offer_payloads.clear()
    after = Chain(reloaded, height=HEIGHT + 1)
    after.block(_signed_vote(req, 1))
    assert after.entry(req).status == STATUS_EXECUTED
    assert after.clause(POLICY_KEY) == clause_body_v1(OFFER_TEXT)


def test_several_levels_and_ready_requests_round_trip_through_a_reload(
        isolated_chain_state, temp_database):
    lm = _seed_state(_lm_levels(4))
    book = lm.approval_requests
    ready = _req(SET[2], 2, 1, seq=1, approvers={SLOT[3]: MALLORY})
    voted = _req(REVOKE[4], 4, seq=2, approvers={SLOT[3]: MALLORY})
    plain = _req(SET[3], 3, 1, seq=3)
    for r in (ready, voted, plain):
        book.submit_rule_change(r, 12)
    book.mark_rule_change_ready(ready.request_id)
    book.commit_rule_change_vote(TransferVote(voted.request_id, MALLORY, True))
    before_requests = copy.deepcopy(book.rule_change_requests)
    before_clauses = dict(lm.rule_offers.accepted_clauses.items())
    before_hash = lm.consensus_meta_hash()
    before_root = lm.rule_offers.clauses_root()

    reloaded = _reload()
    assert dict(reloaded.rule_offers.accepted_clauses.items()) == before_clauses
    assert reloaded.rule_offers.clauses_root() == before_root
    assert reloaded.approval_requests.rule_change_requests == before_requests
    assert reloaded.consensus_meta_hash() == before_hash
    assert {r["target_stream"] for r in db.load_rule_clauses()} == {
        tau_defs.authority_index(n) for n in range(1, 5)}
    tip = TipAdmissionView()
    for level in range(1, 5):
        assert tip.clause_for(ALICE, tau_defs.authority_index(level)) == _body(level)
    assert tip.get_rule_change_request(ready.request_id_hex)["ready"] is True
    assert tip.get_rule_change_request(voted.request_id_hex)["kind"] == REVOKE[4]


def test_a_fork_keeps_authority_writes_and_ready_flags_from_its_parent():
    parent = _lm_levels(3)
    ready = _req(SET[2], 2, 1, seq=1)
    parent.approval_requests.submit_rule_change(ready, HEIGHT)
    parent.approval_requests.mark_rule_change_ready(ready.request_id)
    clauses_root = parent.rule_offers.clauses_root()
    requests_root = parent.approval_requests.requests_root()

    fork = parent.fork()
    fork.rule_offers.accepted_clauses[_key(2)] = _body(2, 1)
    fork.rule_offers.accepted_clauses.pop(_key(3))
    fork.approval_requests.resolve_rule_change(ready.request_id, STATUS_EXECUTED)

    assert parent.rule_offers.clause_for(*_key(2)) == _body(2)
    assert parent.rule_offers.clause_for(*_key(3)) == _body(3)
    assert parent.approval_requests.get_rule_change(ready.request_id).status == STATUS_OPEN
    assert parent.rule_offers.clauses_root() == clauses_root
    assert parent.approval_requests.requests_root() == requests_root


def test_an_apply_with_ready_authority_requests_does_not_mutate_the_parent(wired):
    wired.allow_all(range(1, 4))
    parent = _lm_levels(3)
    ready = _req(SET[2], 2, 1, seq=1)
    parent.approval_requests.submit_rule_change(ready, HEIGHT)
    parent.approval_requests.mark_rule_change_ready(ready.request_id)
    root = parent.rule_offers.clauses_root()
    _, post, _ = _apply([], parent)
    assert post.approval_requests.get_rule_change(ready.request_id).status == STATUS_EXECUTED
    assert post.rule_offers.clause_for(*_key(2)) == _body(2, 1)
    assert parent.rule_offers.clause_for(*_key(2)) == _body(2)
    assert parent.rule_offers.clauses_root() == root
    assert parent.approval_requests.get_rule_change(ready.request_id).status == STATUS_OPEN


def test_the_registry_root_with_authority_entries_matches_a_recomputation():
    from consensus.serialization import compute_clause_registry_root

    empty = ConsensusLifecycleManager(active_validators=[MALLORY])
    lm = _lm_levels(4)
    assert lm.rule_offers.clauses_root() == compute_clause_registry_root(
        dict(lm.rule_offers.accepted_clauses.items()))
    assert lm.rule_offers.clauses_root() != empty.rule_offers.clauses_root()
