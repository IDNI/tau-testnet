"""A chain per policy part: separation between chains, the two judges, the wait,
invalidation, the account comparison limit, parsing, persistence and reorg."""
import copy
import itertools
from unittest.mock import MagicMock

import pytest

import chain_state
import tau_defs
from bls_keys import SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, sign_tx
from consensus import sender_policy
from consensus.admission import TipAdmissionView, validate_mempool_admission
from consensus.approvals import (
    STATUS_CANCELLED,
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_OPEN,
    RuleChangeRequest,
    parse_rule_change_request_checked,
)
from consensus.clause_registry import ClauseRegistry
from consensus.policy_mock import MockPolicyEvaluator
from consensus.rule_offers import (
    NEUTRAL_O5_CLAUSE_BODY,
    RuleOffer,
    clause_body_v1,
    clause_comparison_count,
)
from consensus.tx_signing import signing_message_bytes, verify_tx_signature

import test_clause_domain_apply_screen as doors
from test_reorg_deep_chain import FUNDED_ACCOUNT, quiet
from test_retractable_reorg import RetractableReorgTestCase
from test_rule_change_release import Chain, D, LATE, _reload, _seed_state, _vote
from test_rule_change_requests import (
    ALICE,
    BOB,
    CAROL,
    HEIGHT,
    MALLORY,
    _OFF,
    _admit,
    _apply,
    _cancel_tx,
    _lm,
    _logs,
    _request,
    _tx,
)

SIGNERS = {BOB: SK_BOB, CAROL: SK_CAROL, MALLORY: SK_MALLORY}
SLOTS = {BOB: 18, CAROL: 19, MALLORY: 20}
ACCOUNT = tau_defs.ACCOUNT_CHAIN

KIND_SET = tau_defs.RULE_CHANGE_KIND_SET_POLICY
KIND_REVOKE = tau_defs.RULE_CHANGE_KIND_REVOKE_POLICY
KIND_ACCEPT = tau_defs.RULE_CHANGE_KIND_ACCEPT_OFFER


def _set(level):
    return tau_defs.authority_kind("set", level)


def _revoke(level):
    return tau_defs.authority_kind("revoke", level)


def _text(key, rev=1):
    return (
        "always ( (i%d[t]:bv[384] = { #x%s }:bv[384]) ? "
        "(o5[t]:bv[24] = { #x%06x }:bv[24]) : (o5[t]:bv[24] = { #x000000 }:bv[24]) )."
        % (SLOTS[key], key, rev)
    )


def _body(key, rev=1):
    return clause_body_v1(_text(key, rev))


def _sized(comparisons, tag=1):
    """A policy rule holding exactly `comparisons` comparison operators."""
    conds = " || ".join(
        "(i1[t]:bv[24] = { #x%06x }:bv[24])" % (tag * 100 + n)
        for n in range(comparisons - 2))
    text = ("always ( (%s) ? (o5[t]:bv[24] = { #x000001 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) )." % conds)
    assert clause_comparison_count(clause_body_v1(text)) == comparisons
    return text


def _rule(chain, level):
    return (ALICE, tau_defs.authority_index(level, chain))


def _part(part):
    return (ALICE, tau_defs.policy_part_index(part))


@pytest.fixture(autouse=True)
def evaluators():
    """A body built by `_body(key, rev)` allows once `key` fills its slot."""
    evs = {}
    for pool in ("apply", "admission"):
        ev = MockPolicyEvaluator(pool=pool)
        for key, slot in SLOTS.items():
            for rev in range(1, 10):
                ev.set_verdict(
                    _body(key, rev),
                    lambda inputs, k=key, s=slot: "1" if k in str(inputs.get(f"i{s}", "0")) else "0")
        sender_policy.set_evaluator(pool, ev)
        evs[pool] = ev
    yield evs
    for pool in evs:
        sender_policy.set_evaluator(pool, None)


def _account(*rules, parts=(), **kw):
    """`rules` are (chain, level, approver key); `parts` are part numbers."""
    lm = _lm(**kw)
    for chain, level, key in rules:
        lm.rule_offers.accepted_clauses[_rule(chain, level)] = _body(key)
    for part in parts:
        lm.rule_offers.accepted_clauses[_part(part)] = _OFF
    return lm


class Run:
    """A Chain plus the sequence numbers its senders are at."""

    def __init__(self, lm):
        self.chain = Chain(lm)
        self.seq = itertools.count()
        self.votes = {key: itertools.count() for key in SIGNERS}

    def request(self, kind, part, *approvers, text=None, expire=LATE):
        if text is None and kind == KIND_SET:
            text = _sized(3)
        if text is None and tau_defs.is_authority_kind(kind) and kind % 2 == 0:
            text = _text(BOB, 2)
        return _request(kind, part=part, text=text, seq=next(self.seq), expire=expire,
                        approvers={SLOTS[key]: key for key in approvers})

    def park(self, req):
        self.chain.block(_tx(req))
        return self.chain.entry(req)

    def approve(self, req, *keys):
        for key in keys:
            self.chain.block(_vote(req.request_id, sk=SIGNERS[key], voter=key,
                                   seq=next(self.votes[key])))
        return self.chain.entry(req)


# --- 1, 2: chains are separate -----------------------------------------------------

@pytest.mark.parametrize("kind", [KIND_SET, _set(1), _set(2)])
def test_one_parts_approvers_cannot_release_a_change_to_another(kind):
    run = Run(_account((1, 1, BOB), (2, 1, CAROL), parts=(2,)))
    before = dict(run.chain.lm.rule_offers.accepted_clauses.items())
    req = run.request(kind, 2, BOB)
    run.park(req)
    assert run.approve(req, BOB).status == STATUS_OPEN
    assert dict(run.chain.lm.rule_offers.accepted_clauses.items()) == before


@pytest.mark.parametrize("kind", [KIND_SET, _set(1), _set(2)])
def test_the_parts_own_approver_releases_it(kind):
    run = Run(_account((1, 1, BOB), (2, 1, CAROL), parts=(2,)))
    req = run.request(kind, 2, CAROL)
    run.park(req)
    assert run.approve(req, CAROL).status == STATUS_EXECUTED


def test_replacing_part_one_r1_needs_part_one_r2_only():
    run = Run(_account((1, 1, BOB), (1, 2, CAROL), (2, 1, MALLORY)))
    req = run.request(_set(1), 1, CAROL, text=_text(BOB, 3))
    run.park(req)
    assert run.approve(req, CAROL).status == STATUS_EXECUTED
    assert run.chain.clause(_rule(1, 1)) == _body(BOB, 3)
    assert run.chain.clause(_rule(2, 1)) == _body(MALLORY)
    assert run.chain.clause(_rule(ACCOUNT, 1)) is None


# --- 3: depth ----------------------------------------------------------------------

def test_chains_of_one_and_four_levels_live_on_one_account():
    run = Run(_account((1, 1, BOB), *[(2, level, CAROL) for level in (1, 2, 3, 4)]))
    top = run.request(_set(4), 2, CAROL, text=_text(CAROL, 4))
    run.park(top)
    assert run.approve(top, CAROL).status == STATUS_EXECUTED
    one = run.request(_set(1), 1, BOB, text=_text(BOB, 4))
    run.park(one)
    assert run.approve(one, BOB).status == STATUS_EXECUTED
    assert [run.chain.clause(_rule(2, n)) is not None for n in range(1, 6)] == [
        True, True, True, True, False]
    assert run.chain.clause(_rule(1, 2)) is None


@pytest.mark.parametrize("chain", [ACCOUNT, 2])
def test_a_level_eight_rule_can_be_written(chain):
    run = Run(_account(*[(chain, level, BOB) for level in range(1, 8)]))
    req = run.request(_set(8), chain, BOB)
    run.park(req)
    assert run.approve(req, BOB).status == STATUS_EXECUTED
    assert run.chain.clause(_rule(chain, 8)) == _body(BOB, 2)


def test_a_level_nine_rule_is_refused():
    with pytest.raises(ValueError):
        tau_defs.authority_index(9, 2)
    lm = _account(*[(2, level, BOB) for level in range(1, 9)])
    tx = sign_tx(dict(_tx(_request(_set(1), part=2, text=_text(BOB))), kind=20), SK_ALICE)
    assert not _admit(tx, lm).is_valid
    result, post, _ = _apply(tx, lm)
    assert tx["tx_id"] not in result.accepted_tx_ids
    assert post.approval_requests.rule_change_requests == {}


# --- 4: the account-wide R1 judges beside the part's chain -------------------------

PART_ONE_CHANGES = {
    "set_policy": (KIND_SET, {}),
    "revoke_policy": (KIND_REVOKE, {"parts": (1,)}),
    "accept_offer": (KIND_ACCEPT, {"offer": True}),
    "set_r1": (_set(1), {}),
    "revoke_r1": (_revoke(1), {}),
    "set_r2": (_set(2), {}),
}


def _both(name):
    kind, setup = PART_ONE_CHANGES[name]
    run = Run(_account((1, 1, BOB), (ACCOUNT, 1, MALLORY), **setup))
    req = run.request(kind, 1, BOB, MALLORY)
    assert run.park(req).status == STATUS_OPEN
    return run, req


@pytest.mark.parametrize("name", PART_ONE_CHANGES)
@pytest.mark.parametrize("alone", [BOB, MALLORY])
def test_either_approval_alone_leaves_the_request_parked(name, alone):
    run, req = _both(name)
    before = dict(run.chain.lm.rule_offers.accepted_clauses.items())
    assert run.approve(req, alone).status == STATUS_OPEN
    assert dict(run.chain.lm.rule_offers.accepted_clauses.items()) == before


@pytest.mark.parametrize("name", PART_ONE_CHANGES)
def test_both_approvals_release_it(name):
    run, req = _both(name)
    assert run.approve(req, BOB, MALLORY).status == STATUS_EXECUTED


@pytest.mark.parametrize("kind", [_set(1), _set(2), _revoke(1)])
def test_an_account_wide_change_needs_the_account_wide_chain_only(kind):
    run = Run(_account((1, 1, BOB), (ACCOUNT, 1, MALLORY)))
    req = run.request(kind, ACCOUNT, MALLORY)
    run.park(req)
    assert run.approve(req, MALLORY).status == STATUS_EXECUTED


# --- 5: i2 -------------------------------------------------------------------------

@pytest.mark.parametrize("kind,part,i2", [
    (KIND_SET, 3, "3"), (_set(1), 3, "3"), (_set(2), 3, "3"), (_set(1), ACCOUNT, "0")])
def test_i2_names_the_part_of_the_change(evaluators, kind, part, i2):
    run = Run(_account((3, 1, BOB), (ACCOUNT, 1, MALLORY)))
    run.park(run.request(kind, part, BOB, MALLORY))
    calls = evaluators["apply"].verdict_calls
    assert calls and {inputs["i2"] for _body_, inputs in calls} == {i2}
    assert len({body for body, _ in calls}) <= 2


# --- 6: the wait -------------------------------------------------------------------

def _waiting():
    """Part 1 has a chain, part 2 has none, so nothing judges part 2."""
    run = Run(_account((1, 1, BOB)))
    req = run.request(KIND_SET, 2, BOB, expire=LATE)
    assert run.park(req).status == STATUS_OPEN
    return run, req


def test_an_unjudged_change_stays_parked_until_exactly_the_delay():
    run, req = _waiting()
    created = run.chain.entry(req).created_height
    assert run.approve(req, BOB).status == STATUS_OPEN
    run.chain.block(height=created + D - 1)
    assert run.chain.entry(req).status == STATUS_OPEN
    assert run.chain.clause(_part(2)) is None
    run.chain.block(height=created + D)
    assert run.chain.entry(req).status == STATUS_EXECUTED
    assert run.chain.clause(_part(2)) == req.body


UNJUDGED = {
    "first_r1_of_part_two": (_set(1), 2, _rule(2, 1)),
    "first_account_wide_r1": (_set(1), ACCOUNT, _rule(ACCOUNT, 1)),
    "revoke_part_two": (KIND_REVOKE, 2, _part(2)),
}


@pytest.mark.parametrize("name", UNJUDGED)
def test_what_a_stolen_key_would_try_waits_the_full_delay(name):
    kind, part, key = UNJUDGED[name]
    run = Run(_account((1, 1, BOB), parts=(2,) if kind == KIND_REVOKE else ()))
    before = run.chain.clause(key)
    req = run.request(kind, part, BOB, expire=LATE)
    assert run.park(req).status == STATUS_OPEN
    created = run.chain.entry(req).created_height
    run.chain.block(height=created + D - 1)
    assert run.chain.entry(req).status == STATUS_OPEN
    assert run.chain.clause(key) == before
    run.chain.block(height=created + D)
    assert run.chain.entry(req).status == STATUS_EXECUTED
    assert run.chain.clause(key) == (None if kind == KIND_REVOKE else req.body)


def test_an_unjudged_change_can_be_cancelled():
    run, req = _waiting()
    run.chain.block(_cancel_tx(req.request_id, seq=1))
    assert run.chain.entry(req).status == STATUS_CANCELLED


def test_the_same_change_runs_at_once_on_an_account_with_no_chain():
    run = Run(_account())
    req = run.request(KIND_SET, 2, BOB)
    assert run.park(req).status == STATUS_EXECUTED


DOOR_TEXT = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."


def _door(door, lm):
    """(admission result, apply result, post lifecycle, tx id) through one direct door."""
    view = MagicMock(spec=TipAdmissionView)
    view.active_validators = {doors.ALICE}
    view.next_block_height = 50
    view.next_block_timestamp = 1234567890
    view.eligibility_mode = ""
    view.approval_slots_active = True
    view.get_offer_lifecycle_state.return_value = None
    view.pending_offers_for_recipient.return_value = 0
    view.pending_offers_for_offerer.return_value = 0
    view.clause_for.side_effect = (
        lambda who, idx: lm.rule_offers.accepted_clauses.get((who, idx)))
    text = door[1]
    if door[0] == "accept":
        admitted = doors._admit("accept", text, view)
        tx = doors._accept_tx(text)
    else:
        admitted = validate_mempool_admission(doors._user_tx(text), view)
        tx = doors._rule_tx(text)
    result, post, _ = doors._apply(tx, lm)
    return admitted, result, post, tx["tx_id"]


def _door_lm(door, *rules, part_bodies=()):
    lm = doors._lifecycle(slots=True, open_offer=door[1] if door[0] == "accept" else None)
    for chain, level, key in rules:
        lm.rule_offers.accepted_clauses[_rule(chain, level)] = _body(key)
    for part, text in part_bodies:
        lm.rule_offers.accepted_clauses[_part(part)] = clause_body_v1(text)
    return lm


@pytest.mark.parametrize("name", ["rule", "accept"])
def test_both_direct_doors_refuse_an_unjudged_change(name):
    door = (name, DOOR_TEXT)
    admitted, result, post, tx_id = _door(door, _door_lm(door, (2, 1, BOB)))
    assert not admitted.is_valid and admitted.code == "RULE_CHANGE_NEEDS_APPROVAL"
    assert tx_id in result.invalid_tx_ids
    assert doors._outcome(result, tx_id).reason == "rule_change_needs_approval"
    assert post.rule_offers.clause_for(*_part(1)) is None


# --- 7: first rules of two parts in one block --------------------------------------

def test_the_first_r1_of_two_parts_land_in_one_block():
    run = Run(_account())
    one = run.request(_set(1), 1, text=_text(BOB))
    two = run.request(_set(1), 2, text=_text(CAROL))
    run.chain.block(_tx(one), _tx(two))
    assert run.chain.entry(one).status == STATUS_EXECUTED
    assert run.chain.entry(two).status == STATUS_EXECUTED
    assert run.chain.clause(_rule(1, 1)) == _body(BOB)
    assert run.chain.clause(_rule(2, 1)) == _body(CAROL)


# --- 8: invalidation ---------------------------------------------------------------

def _open_and_write(written_chain):
    lm = _account((1, 1, BOB), (2, 1, CAROL), (ACCOUNT, 1, MALLORY))
    parked = {
        "policy_1": _request(KIND_SET, part=1, seq=1, expire=LATE),
        "chain_1": _request(_set(2), part=1, seq=2, text=_text(BOB, 2), expire=LATE),
        "policy_2": _request(KIND_SET, part=2, seq=3, expire=LATE),
        "chain_2": _request(_set(2), part=2, seq=4, text=_text(CAROL, 2), expire=LATE),
        "account": _request(_set(2), part=ACCOUNT, seq=5, text=_text(MALLORY, 2),
                            expire=LATE),
    }
    for req in parked.values():
        assert lm.approval_requests.submit_rule_change(req, HEIGHT)
    writer = _request(_set(1), part=written_chain, seq=6, text=_text(BOB, 5), expire=LATE)
    assert lm.approval_requests.submit_rule_change(writer, HEIGHT)
    assert lm.approval_requests.mark_rule_change_ready(writer.request_id)
    chain = Chain(lm)
    chain.block()
    assert chain.entry(writer).status == STATUS_EXECUTED
    return {name: chain.entry(req).status for name, req in parked.items()}


def test_a_write_to_one_part_chain_fails_that_parts_requests_only():
    assert _open_and_write(1) == {
        "policy_1": STATUS_FAILED, "chain_1": STATUS_FAILED,
        "policy_2": STATUS_OPEN, "chain_2": STATUS_OPEN, "account": STATUS_OPEN}


def test_an_account_wide_write_fails_every_open_request():
    assert set(_open_and_write(ACCOUNT).values()) == {STATUS_FAILED}


# --- 9: the account comparison limit ------------------------------------------------

LIMIT_MESSAGE = ("the policy parts of an account may hold 128 comparisons in all; "
                 "with this change they would hold 129")
# 125 in parts 2..5, so 3 more reach the limit and 4 pass it.
HELD = [(2, _sized(32, 2)), (3, _sized(32, 3)), (4, _sized(32, 4)), (5, _sized(29, 5))]


def _held_lm(lm):
    for part, text in HELD:
        lm.rule_offers.accepted_clauses[_part(part)] = clause_body_v1(text)
    return lm


@pytest.mark.parametrize("kind", [KIND_SET, KIND_ACCEPT])
@pytest.mark.parametrize("size,fits", [(3, True), (4, False)])
def test_a_request_is_held_to_the_limit_at_admission_and_apply(kind, size, fits):
    text = _sized(size)
    lm = _held_lm(_lm())
    offer_id = ""
    if kind == KIND_ACCEPT:
        offer = RuleOffer(offerer_pubkey=MALLORY, recipient_pubkey=ALICE,
                          rule_text=text, expire_at_height=LATE)
        assert lm.rule_offers.submit_offer(offer)
        offer_id = offer.offer_id_hex
    req = _request(kind, text=text, offer_id=offer_id, approvers={}, expire=LATE)
    admitted = _admit(_tx(req), lm)
    result, post, _ = _apply(_tx(req), lm)
    landed = post.rule_offers.clause_for(*_part(1))
    if fits:
        assert admitted.is_valid
        assert landed == clause_body_v1(text)
    else:
        assert not admitted.is_valid and LIMIT_MESSAGE in admitted.error
        assert LIMIT_MESSAGE in _logs(result)
        assert landed is None
        assert post.approval_requests.rule_change_requests == {}


@pytest.mark.parametrize("name", ["rule", "accept"])
@pytest.mark.parametrize("size,fits", [(3, True), (4, False)])
def test_a_direct_door_is_held_to_the_limit_at_admission_and_apply(name, size, fits):
    door = (name, _sized(size))
    admitted, result, post, tx_id = _door(door, _door_lm(door, part_bodies=HELD))
    landed = post.rule_offers.clause_for(*_part(1))
    if fits:
        assert admitted.is_valid, admitted.error
        assert landed == clause_body_v1(door[1])
    else:
        assert not admitted.is_valid and LIMIT_MESSAGE in admitted.error
        assert LIMIT_MESSAGE in _logs(result)
        assert landed is None


def test_a_neutral_offer_counts_against_the_limit_and_a_revoke_does_not():
    neutral = "always " + NEUTRAL_O5_CLAUSE_BODY + "."
    held = [(part, _sized(32, part)) for part in (2, 3, 4, 5)]
    held.append((1, _sized(3)))

    door = ("accept", neutral)
    admitted, result, post, tx_id = _door(door, _door_lm(door, part_bodies=held))
    assert not admitted.is_valid and LIMIT_MESSAGE in admitted.error
    assert LIMIT_MESSAGE in _logs(result)
    assert post.rule_offers.clause_for(*_part(1)) == clause_body_v1(_sized(3))

    door = ("rule", neutral)
    admitted, result, post, tx_id = _door(door, _door_lm(door, part_bodies=held))
    assert admitted.is_valid, admitted.error
    assert tx_id in result.accepted_tx_ids
    assert post.rule_offers.clause_for(*_part(1)) is None


def test_replacing_a_part_counts_the_new_body_not_the_old():
    lm = _held_lm(_lm())
    lm.rule_offers.accepted_clauses[_part(1)] = clause_body_v1(_sized(3))
    req = _request(KIND_SET, part=2, text=_sized(32, 9), approvers={}, expire=LATE)
    assert _admit(_tx(req), lm).is_valid
    _, post, _ = _apply(_tx(req), lm)
    assert post.rule_offers.clause_for(*_part(2)) == req.body


def test_a_request_that_no_longer_fits_at_release_writes_nothing():
    run = Run(_account((1, 1, BOB), parts=()))
    req = run.request(KIND_SET, 1, BOB, text=_sized(32))
    assert run.park(req).status == STATUS_OPEN
    for part in (2, 3, 4):
        run.chain.lm.rule_offers.accepted_clauses[_part(part)] = clause_body_v1(
            _sized(32, part))
    run.chain.lm.rule_offers.accepted_clauses[_part(5)] = clause_body_v1(_sized(3, 5))
    assert run.approve(req, BOB).status == STATUS_FAILED
    assert run.chain.clause(_part(1)) is None


# --- 10: parsing and signing ---------------------------------------------------------

def _raw(kind, part):
    text = _text(BOB) if kind == _set(1) else None
    return _tx(_request(kind, part=part, text=text))


@pytest.mark.parametrize("value", [1, 2])
def test_an_authority_kind_refuses_a_part(value):
    request, why = parse_rule_change_request_checked(dict(_raw(_set(1), 0), part=value))
    assert request is None and why == "this kind carries no part"


def test_a_policy_kind_refuses_a_chain():
    for value in (0, 1):
        request, why = parse_rule_change_request_checked(
            dict(_raw(KIND_SET, 1), chain=value))
        assert request is None and why == "this kind carries no chain"


@pytest.mark.parametrize("value", [True, False, -1, 9, "1", 1.0, None, [1]])
def test_a_bad_chain_is_refused(value):
    request, why = parse_rule_change_request_checked(dict(_raw(_set(1), 0), chain=value))
    assert request is None and why == "chain must be an integer 0..8"


def test_the_signature_covers_the_chain():
    tx = _raw(_set(1), 2)
    assert tx["chain"] == 2 and verify_tx_signature(tx)[0]
    assert not verify_tx_signature(dict(tx, chain=3))[0]
    assert not verify_tx_signature({k: v for k, v in tx.items() if k != "chain"})[0]


# --- 11: restart and reorg ------------------------------------------------------------

def test_both_kinds_of_chain_survive_a_restart(isolated_chain_state, temp_database):
    lm = _seed_state(_account((ACCOUNT, 1, MALLORY), (2, 1, BOB), (2, 2, CAROL)))
    lm.approval_requests.submit_rule_change(
        _request(_set(2), part=2, seq=1, text=_text(CAROL, 2)), 12)
    lm.approval_requests.submit_rule_change(
        _request(_set(2), part=ACCOUNT, seq=2, text=_text(MALLORY, 2)), 12)
    lm.approval_requests.submit_rule_change(_request(KIND_SET, part=2, seq=3), 12)
    clauses = dict(lm.rule_offers.accepted_clauses.items())
    requests = copy.deepcopy(lm.approval_requests.rule_change_requests)
    roots = (lm.rule_offers.clauses_root(), lm.approval_requests.requests_root(),
             lm.consensus_meta_hash())

    reloaded = _reload()
    assert dict(reloaded.rule_offers.accepted_clauses.items()) == clauses
    assert reloaded.approval_requests.rule_change_requests == requests
    assert sorted(e.part for e in requests.values()) == [0, 2, 2]
    assert (reloaded.rule_offers.clauses_root(),
            reloaded.approval_requests.requests_root(),
            reloaded.consensus_meta_hash()) == roots


class TestPartChainReorg(RetractableReorgTestCase):
    def setUp(self):
        super().setUp()
        for pool in ("apply", "admission"):
            ev = MockPolicyEvaluator(pool=pool)
            for key, slot in SLOTS.items():
                for rev in range(1, 10):
                    ev.set_verdict(
                        _body(key, rev),
                        lambda inputs, k=key, s=slot:
                            "1" if k in str(inputs.get(f"i{s}", "0")) else "0")
            sender_policy.set_evaluator(pool, ev)
            self.addCleanup(sender_policy.set_evaluator, pool, None)
        self.enable_slots()

    @staticmethod
    def enable_slots():
        chain_state._genesis_approval_slots_active = True
        chain_state._lifecycle_manager.activate_approval_slots()

    def fresh_node(self):
        super().fresh_node()
        self.enable_slots()

    @staticmethod
    def state():
        lm = chain_state._lifecycle_manager
        return (dict(lm.rule_offers.accepted_clauses.items()),
                lm.rule_offers.clauses_root(),
                copy.deepcopy(lm.approval_requests.rule_change_requests),
                lm.approval_requests.requests_root(),
                lm.consensus_meta_hash())

    def test_a_reorg_keeps_each_chain_and_its_open_requests(self):
        def req(kind, part, key, seq, rev):
            return _request(kind, part=part, seq=seq, text=_text(key, rev),
                            approvers={SLOTS[BOB]: BOB}, expire=LATE)

        account_r1 = req(_set(1), ACCOUNT, BOB, 0, 1)
        part_r1 = req(_set(1), 2, BOB, 1, 2)
        common = self.blocks(self.genesis_hash, [
            (1, [_tx(account_r1)]),
            (2, [_tx(part_r1)]),
            (3, [_vote(part_r1.request_id, seq=0)]),
        ])
        part_r2 = req(_set(2), 2, CAROL, 2, 3)
        open_account = _request(_set(1), part=ACCOUNT, seq=3, text=_text(BOB, 4),
                                approvers={SLOTS[CAROL]: CAROL}, expire=LATE)
        fork_a = self.blocks(common[-1], [
            (4, [_tx(part_r2)]),
            (5, [_vote(part_r2.request_id, seq=1)]),
            (6, [_tx(open_account)]),
        ])
        fork_b = self.blocks(common[-1], [(10 + i, []) for i in range(5)])

        self.adopt(common + fork_a)
        written = self.state()
        self.assertEqual(written[0][_rule(2, 2)], part_r2.body)
        self.assertEqual(written[2][open_account.request_id].status, STATUS_OPEN)

        for blk in fork_b:
            self.assertIn(chain_state.ingest_block(blk).status, ("added", "known"))
        with quiet():
            assert chain_state.maybe_update_canonical_head()
        after = self.state()
        self.assertEqual(after[0], {_rule(ACCOUNT, 1): account_r1.body,
                                    _rule(2, 1): part_r1.body})
        self.assertNotIn(open_account.request_id, after[2])
        self.restart()
        chain_state._genesis_approval_slots_active = True
        self.assertEqual(self.state(), after)
        self.fresh_node()
        self.adopt(common + fork_b)
        self.assertEqual(self.state(), after)


# --- 12: pinned values and indices -----------------------------------------------------

def test_the_registry_root_of_part_one_and_the_account_wide_chain_is_unchanged():
    a = "ab" * 48
    registry = ClauseRegistry()
    for index, value in ((5, 1), (tau_defs.authority_index(1), 0xA1),
                         (tau_defs.authority_index(2), 0xA2)):
        registry[(a, index)] = "(o5[t]:bv[24] = { #x%06x }:bv[24])" % value
    assert registry.root().hex() == (
        "23f90421954742644f28e204679c8e30cb0e6e1cbd6d687808ca06300c9eb573")


def test_a_part_two_request_id_and_signing_bytes_are_unchanged():
    tx = {
        "tx_type": "rule_change_request", "sender_pubkey": "ab" * 48,
        "sequence_number": 3, "expiration_time": 1700000000, "fee_limit": "0",
        "expire_at_height": 500, "kind": 1, "part": 2,
        "rule_text": "always (o5[t]:bv[24] = { #x000002 }:bv[24]).", "offer_id": "",
        "approvers": {"18": "cd" * 48},
    }
    parsed, why = parse_rule_change_request_checked(tx)
    assert parsed is not None, why
    assert parsed.request_id_hex == (
        "b915daaa052abc3608f53cfbb1053c554fd7d2ec85489c1cf98778b4b40f1a5d")
    assert signing_message_bytes(tx).decode() == (
        '{"approvers":{"18":"' + "cd" * 48 + '"},"expiration_time":1700000000,'
        '"expire_at_height":500,"fee_limit":"0","kind":1,"offer_id":"","part":2,'
        '"rule_text":"always (o5[t]:bv[24] = { #x000002 }:bv[24]).",'
        '"sender_pubkey":"' + "ab" * 48 + '","sequence_number":3,'
        '"tx_type":"rule_change_request"}')


def test_every_chain_and_level_has_its_own_index():
    seen = {}
    for chain in range(0, tau_defs.MAX_POLICY_PARTS + 1):
        for level in range(1, tau_defs.MAX_AUTHORITY_LEVELS + 1):
            index = tau_defs.authority_index(level, chain)
            assert tau_defs.authority_slot(index) == (chain, level)
            assert index not in seen
            seen[index] = (chain, level)
    assert not set(seen) & set(tau_defs.policy_part_indices())
    assert len(seen) == 72
