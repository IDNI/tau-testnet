"""An escape delay per rule: release heights, the order check between a rule and
the rules above it, parsing, signing, persistence and the registry readers."""
import dataclasses
import json
import types
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_defs
from bls_keys import sign_tx
from commands import getapprovalrequests, getruleconflict, getruleoffers
from consensus import admission, sender_policy
from consensus.approvals import (
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_OPEN,
    parse_rule_change_request_checked,
)
from consensus.governance import ConsensusLifecycleManager
from consensus.policy_mock import MockPolicyEvaluator
from consensus.rule_offers import NEUTRAL_O5_CLAUSE_BODY, RuleOffer, clause_body_v1
from consensus.tx_signing import signing_message_bytes, verify_tx_signature
from scripts.audit_authority_cutover import inventory, part_chains
from tau_testnet_cli.tx import build_rule_change_request_tx

import test_part_chains as pc
from test_part_chains import (
    ACCOUNT,
    KIND_ACCEPT,
    KIND_REVOKE,
    KIND_SET,
    Run,
    _account,
    _body,
    _door,
    _door_lm,
    _part,
    _rule,
    _set,
    _sized,
    _text,
    _revoke,
    evaluators,  # noqa: F401 - autouse fixture
)
from test_reorg_deep_chain import quiet
from test_retractable_reorg import RetractableReorgTestCase
from test_rule_change_release import D, LATE, _reload, _seed_state, _vote
from test_rule_change_requests import (
    ALICE,
    BOB,
    CAROL,
    HEIGHT,
    MALLORY,
    _OFF,
    _admit,
    _apply,
    _logs,
    _request,
    _tx,
)
from test_web_wallet_preimage import ENVELOPE, _js_policy_preimage

NEVER = tau_defs.ESCAPE_NEVER
FAR = 9800


def _delay(chain, level):
    return (ALICE, tau_defs.escape_delay_index(chain, level))


def _with(delays, *rules, parts=(), **kw):
    """`_account` plus registered delays, as {(chain, level): value}."""
    lm = _account(*rules, parts=parts, **kw)
    for (chain, level), value in delays.items():
        lm.rule_offers.accepted_clauses[_delay(chain, level)] = value
    return lm


def _ask(run, kind, part, *approvers, escape="", **kw):
    return dataclasses.replace(
        run.request(kind, part, *approvers, **kw), escape=escape)


def _parked(run, kind, part, **kw):
    req = _ask(run, kind, part, BOB, **kw)
    assert run.park(req).status == STATUS_OPEN
    return req, run.chain.entry(req).created_height


def _releases_at(run, req, created, delay):
    if delay > 1:
        run.chain.block(height=created + delay - 1)
    assert run.chain.entry(req).status == STATUS_OPEN
    run.chain.block(height=created + delay)
    assert run.chain.entry(req).status == STATUS_EXECUTED


# --- release heights --------------------------------------------------------------

def test_one_part_can_be_on_never_while_another_keeps_the_default():
    run = Run(_with({(1, 0): NEVER, (1, 1): NEVER}, (1, 1, BOB), (2, 1, CAROL),
                    parts=(1, 2)))
    one, _ = _parked(run, KIND_SET, 1)
    two, created = _parked(run, KIND_SET, 2)
    _releases_at(run, two, created, D)
    assert run.chain.entry(one).status == STATUS_OPEN
    run.chain.block(height=LATE - 1)
    assert run.chain.entry(one).status == STATUS_OPEN
    run.chain.block(height=LATE)
    assert run.chain.entry(one).status not in (STATUS_OPEN, STATUS_EXECUTED)
    assert run.chain.clause(_part(1)) == _OFF


@pytest.mark.parametrize("delay", [1, 1500, 9000])
def test_the_change_is_written_exactly_at_the_delay(delay):
    run = Run(_with({(1, 0): str(delay), (1, 1): "9000"}, (1, 1, BOB), parts=(1,)))
    req, created = _parked(run, KIND_SET, 1, expire=FAR)
    _releases_at(run, req, created, delay)
    assert run.chain.clause(_part(1)) == req.body


@pytest.mark.parametrize("blocks_from", [None, 1000])
def test_a_rule_that_blocks_everything_on_never_survives_the_sweep(evaluators, blocks_from):
    lm = _with({(1, 1): NEVER}, (2, 1, CAROL), parts=(2,))
    body = _body(MALLORY, 9)
    for ev in evaluators.values():
        ev.set_verdict(
            body, "0" if blocks_from is None
            else lambda inputs: "0" if int(inputs["i5"]) >= blocks_from else "1")
    lm.rule_offers.accepted_clauses[_rule(1, 1)] = body
    run = Run(lm)
    stuck, _ = _parked(run, _set(1), 1, text=_text(BOB))
    other, created = _parked(run, KIND_SET, 2)
    _releases_at(run, other, created, D)
    run.chain.block(height=LATE - 1)
    assert run.chain.entry(stuck).status == STATUS_OPEN
    assert run.chain.clause(_rule(1, 1)) == body


@pytest.mark.parametrize("delays,delay", [({(0, 2): "50"}, 50), ({}, None)])
def test_a_rule_above_r1_escapes_only_with_a_delay_of_its_own(delays, delay):
    run = Run(_with(delays, (ACCOUNT, 1, BOB), (ACCOUNT, 2, CAROL)))
    req, created = _parked(run, _set(2), ACCOUNT, text=_text(BOB, 2))
    if delay:
        _releases_at(run, req, created, delay)
    else:
        run.chain.block(height=LATE - 1)
        assert run.chain.entry(req).status == STATUS_OPEN


@pytest.mark.parametrize("before,change,after", [("100", "900", 900), ("900", "100", 100)])
def test_the_delay_in_force_applies_to_an_open_request(before, change, after):
    run = Run(_with({(1, 0): before}, (1, 1, BOB), parts=(1,)))
    waiting, created = _parked(run, KIND_SET, 1, text=_sized(3, 7))
    changer = _ask(run, KIND_SET, 1, BOB, escape=change, text=_sized(3, 8))
    run.park(changer)
    assert run.approve(changer, BOB).status == STATUS_EXECUTED
    assert run.chain.clause(_delay(1, 0)) == change
    _releases_at(run, waiting, created, after)
    assert run.chain.clause(_part(1)) == waiting.body


def test_an_unjudged_change_waits_the_default_whatever_is_registered():
    run = Run(_with({(2, 0): NEVER}, (1, 1, BOB), parts=(2,)))
    req, created = _parked(run, KIND_SET, 2)
    _releases_at(run, req, created, D)


def test_a_resolved_request_gets_no_release_height_from_a_later_delay(temp_database):
    run = Run(_with({(1, 1): NEVER}, (1, 1, BOB), parts=(1,)))
    req, created = _parked(run, KIND_SET, 1)
    _releases_at(run, req, created, D)
    row = {"request_id": req.request_id_hex, "sender_pubkey": ALICE, "kind": KIND_SET,
           "part": 1, "status": STATUS_EXECUTED, "created_height": created}
    db.save_canonical_state_atomically(
        "head", 1, {}, {}, "", "", "", [], [], [], [], rule_offers=[],
        rule_clauses=[
            {"acceptor_pubkey": ALICE, "target_stream": key[1], "clause_body": body}
            for key, body in ((_rule(1, 1), _body(BOB)), (_delay(1, 0), "500"))])
    view = getapprovalrequests.request_view(row)
    assert view["escape_height"] is None and view["escape_eligible"] is False
    view = getapprovalrequests.request_view(dict(row, status=STATUS_OPEN))
    assert view["escape_height"] == created + 500 and view["escape_eligible"] is True


# --- the order check ----------------------------------------------------------------

def _state(delays, rules=(), parts=()):
    entries = {_part(p)[1]: _OFF for p in parts}
    entries.update({tau_defs.authority_index(level, chain): _OFF
                    for chain, level in rules})
    entries.update({tau_defs.escape_delay_index(*key): value
                    for key, value in delays.items()})
    return lambda who, index: entries.get(index)


def _problem(delays, rules, parts, kind, part, escape=""):
    return sender_policy.rule_change_state_error(
        _state(delays, rules, parts), ALICE, kind, part, _body(BOB), escape)


ORDER = {
    "part_longer_than_its_guard": (
        ({}, [(1, 1)], [1], KIND_SET, 1, "1500"),
        "the delay of part 1 R1 is shorter than the delay of policy part 1; "
        "raise part 1 R1 first"),
    "part_as_long_as_its_guard": (({}, [(1, 1)], [1], KIND_SET, 1, "1000"), None),
    "guard_longer_than_its_guard": (
        ({(0, 2): "20"}, [(0, 1), (0, 2)], [], _set(1), 0, "21"),
        "the delay of account-wide R2 is shorter than the delay of account-wide R1; "
        "raise account-wide R2 first"),
    "top_rule_always_holds": (({}, [(0, 1)], [], _set(1), 0, NEVER), None),
    "guard_lowered_below_its_rule": (
        ({(1, 0): "500"}, [(1, 1)], [1], _set(1), 1, "400"),
        "the delay of part 1 R1 is shorter than the delay of policy part 1; "
        "raise part 1 R1 in this request"),
    "part_under_the_account_chain": (
        ({(0, 1): NEVER}, [(0, 1)], [2], KIND_SET, 2, NEVER), None),
    "part_longer_than_the_account_chain": (
        ({}, [(0, 1)], [2], KIND_SET, 2, NEVER),
        "the delay of account-wide R1 is shorter than the delay of policy part 2; "
        "raise account-wide R1 first"),
    "account_guard_lowered_below_a_part": (
        ({(0, 1): NEVER, (2, 0): NEVER}, [(0, 1)], [2], _set(1), 0, "1000"),
        "the delay of account-wide R1 is shorter than the delay of policy part 2; "
        "raise account-wide R1 in this request"),
    "first_part_rule_under_never": (
        ({(0, 1): NEVER, (2, 0): NEVER}, [(0, 1)], [2], _set(1), 2, ""),
        "the delay of part 2 R1 is shorter than the delay of policy part 2; "
        "raise part 2 R1 in this request"),
    "first_part_rule_on_never": (
        ({(0, 1): NEVER, (2, 0): NEVER}, [(0, 1)], [2], _set(1), 2, NEVER), None),
    "bare_part_at_the_default": (({}, [], [1], KIND_SET, 1, "1000"), None),
    "bare_part_above_the_default": (
        ({}, [], [1], KIND_SET, 1, "1001"),
        "policy part 1 has no rule above it, so its delay may be at most 1000 blocks"),
    "bare_part_on_never": (
        ({}, [], [1], KIND_SET, 1, NEVER),
        "policy part 1 has no rule above it, so its delay may be at most 1000 blocks"),
    "old_delay_that_does_not_hold_ignores_a_part_write": (
        ({(2, 0): NEVER}, [], [2], _set(1), 2, ""), None),
    "old_delay_that_does_not_hold_ignores_an_account_write": (
        ({(2, 0): NEVER}, [], [2], _set(1), 0, ""), None),
    "new_top_rule_under_a_longer_one": (
        ({(0, 1): NEVER}, [(0, 1)], [], _set(2), 0, "5"),
        "the delay of account-wide R2 is shorter than the delay of account-wide R1; "
        "raise account-wide R2 in this request"),
}


@pytest.mark.parametrize("name", ORDER)
def test_a_rule_may_not_outlast_the_rules_above_it(name):
    args, expected = ORDER[name]
    assert _problem(*args) == expected


def test_admission_and_apply_refuse_with_the_same_text():
    lm = _account((1, 1, BOB), parts=(1,))
    req = _request(KIND_SET, text=_sized(3), expire=LATE, approvers={})
    req = dataclasses.replace(req, escape="1500")
    admitted = _admit(_tx(req), lm)
    result, post, _ = _apply(_tx(req), lm)
    expected = "raise part 1 R1 first"
    assert not admitted.is_valid and expected in admitted.error
    assert expected in _logs(result)
    assert post.approval_requests.rule_change_requests == {}


def test_a_request_that_no_longer_holds_at_release_writes_nothing():
    run = Run(_with({(1, 1): NEVER}, (1, 1, BOB), parts=(1,)))
    req, _ = _parked(run, KIND_SET, 1, escape="1500", expire=LATE)
    del run.chain.lm.rule_offers.accepted_clauses[_delay(1, 1)]
    entry = run.approve(req, BOB)
    assert entry.status == STATUS_FAILED and "raise part 1 R1 first" in entry.failure_reason
    assert run.chain.clause(_part(1)) == _OFF
    assert run.chain.clause(_delay(1, 0)) is None


@pytest.mark.parametrize("kind,part,judge", [(KIND_SET, 1, BOB), (_set(1), 1, MALLORY)])
def test_a_delay_change_needs_the_approvals_of_the_rule_it_is_on(kind, part, judge):
    run = Run(_account((1, 1, BOB), (1, 2, MALLORY), (2, 1, CAROL), parts=(1, 2)))
    text = _sized(3) if kind == KIND_SET else _text(BOB, 2)
    req = _ask(run, kind, part, BOB, CAROL, MALLORY, escape="500", text=text)
    assert run.park(req).status == STATUS_OPEN
    assert run.approve(req, CAROL).status == STATUS_OPEN
    assert run.approve(req, judge).status == STATUS_EXECUTED
    assert run.chain.clause(_delay(1, tau_defs.kind_target(kind)[0])) == "500"


# --- keeping and removing -----------------------------------------------------------

@pytest.mark.parametrize("kind", [KIND_SET, KIND_ACCEPT])
def test_a_change_that_names_no_delay_keeps_it(kind):
    lm = _with({(1, 0): "500"}, parts=(1,))
    text = _sized(3, 5)
    offer_id = ""
    if kind == KIND_ACCEPT:
        offer = RuleOffer(offerer_pubkey=MALLORY, recipient_pubkey=ALICE,
                          rule_text=text, expire_at_height=LATE)
        assert lm.rule_offers.submit_offer(offer)
        offer_id = offer.offer_id_hex
    run = Run(lm)
    req = _request(kind, text=text, offer_id=offer_id, approvers={}, expire=LATE)
    assert run.park(req).status == STATUS_EXECUTED
    assert run.chain.clause(_part(1)) == clause_body_v1(text)
    assert run.chain.clause(_delay(1, 0)) == "500"


@pytest.mark.parametrize("kind,key,delay_key", [
    (KIND_REVOKE, _part(2), _delay(2, 0)),
    (_revoke(1), _rule(2, 1), _delay(2, 1)),
])
def test_a_revoke_removes_the_delay(kind, key, delay_key):
    run = Run(_with({(2, 0): "500", (2, 1): "600"}, (2, 1, BOB), parts=(2,)))
    req = _ask(run, kind, 2, BOB)
    run.park(req)
    assert run.approve(req, BOB).status == STATUS_EXECUTED
    assert run.chain.clause(key) is None
    assert run.chain.clause(delay_key) is None


@pytest.mark.parametrize("name,text,kept", [
    ("rule", "always " + NEUTRAL_O5_CLAUSE_BODY + ".", None),
    ("rule", _sized(3, 6), "500"),
    ("accept", _sized(3, 6), "500"),
])
def test_the_direct_doors_drop_the_delay_only_with_the_policy(name, text, kept):
    door = (name, text)
    lm = _door_lm(door, part_bodies=[(1, _sized(3))])
    lm.rule_offers.accepted_clauses[_delay(1, 0)] = "500"
    admitted, result, post, tx_id = _door(door, lm)
    assert admitted.is_valid, admitted.error
    assert tx_id in result.accepted_tx_ids
    assert post.rule_offers.clause_for(*_delay(1, 0)) == kept


@pytest.mark.parametrize("level,default", [(1, "1000"), (2, NEVER)])
def test_naming_the_default_gives_the_same_registry_as_naming_nothing(level, default):
    roots = []
    for escape in ("", default):
        rules = [(ACCOUNT, n, BOB) for n in range(1, level + 1)]
        run = Run(_account(*rules))
        req = _ask(run, _set(level), ACCOUNT, BOB, escape=escape, text=_text(BOB, 2))
        run.park(req)
        assert run.approve(req, BOB).status == STATUS_EXECUTED
        roots.append(run.chain.lm.rule_offers.clauses_root())
    assert roots[0] == roots[1]


def test_an_account_that_names_no_delay_behaves_as_before():
    run = Run(_account((ACCOUNT, 1, BOB), (ACCOUNT, 2, CAROL), parts=(1,)))
    low, created = _parked(run, KIND_SET, 1)
    high, _ = _parked(run, _set(2), ACCOUNT, text=_text(BOB, 2))
    _releases_at(run, low, created, D)
    assert run.chain.entry(high).status == STATUS_OPEN
    assert not [key for key in run.chain.lm.rule_offers.accepted_clauses
                if tau_defs.is_setting_index(key[1])]


# --- parsing and signing ------------------------------------------------------------

def _raw(**over):
    tx = _tx(_request(KIND_SET, text=_sized(3)))
    tx.update(over)
    return tx


@pytest.mark.parametrize("value", [True, 0, 9001, -1, 1.5, "1000", "Never", "", None])
def test_a_bad_escape_is_refused(value):
    request, why = parse_rule_change_request_checked(_raw(escape_blocks=value))
    assert request is None and why.startswith("escape_blocks must be")


@pytest.mark.parametrize("value,stored", [(1, "1"), (9000, "9000"), (NEVER, NEVER)])
def test_a_good_escape_is_parsed(value, stored):
    request, why = parse_rule_change_request_checked(_raw(escape_blocks=value))
    assert request is not None, why
    assert request.escape == stored


@pytest.mark.parametrize("kind", [KIND_REVOKE, _revoke(1)])
def test_a_revoke_carries_no_escape(kind):
    tx = _tx(_request(kind))
    tx["escape_blocks"] = 5
    assert parse_rule_change_request_checked(tx) == (
        None, "this kind carries no escape_blocks")


def test_the_signature_and_the_id_cover_the_escape():
    base = parse_rule_change_request_checked(_raw())[0]
    tx = _tx(dataclasses.replace(_request(KIND_SET, text=_sized(3)), escape="500"))
    assert verify_tx_signature(tx)[0]
    assert not verify_tx_signature(dict(tx, escape_blocks=501))[0]
    assert not verify_tx_signature(
        {k: v for k, v in tx.items() if k != "escape_blocks"})[0]
    ids = {parse_rule_change_request_checked(_raw(**over))[0].request_id
           for over in ({"escape_blocks": 500}, {"escape_blocks": 501},
                        {"escape_blocks": NEVER})}
    assert len(ids) == 3 and base.request_id not in ids


@pytest.mark.parametrize("value", [1500, NEVER])
def test_the_wallet_preimage_covers_the_escape(value):
    draft = {"kind": 1, "rule_text": "always ( o5[t] = 1 ).", "approvers": {},
             "escape_blocks": value}
    wire = _js_policy_preimage("buildRuleChangeRequestBody", draft)
    body = json.loads(wire)
    assert body["escape_blocks"] == value
    payload = {**ENVELOPE, **{k: v for k, v in body.items() if k not in ENVELOPE}}
    assert wire == signing_message_bytes(payload)


def test_the_cli_builder_sends_the_escape_only_when_given():
    args = dict(sender_pubkey=ALICE, sequence_number=0, expiration_time=1,
                expire_at_height=5, kind=KIND_REVOKE)
    assert "escape_blocks" not in build_rule_change_request_tx(**args)
    assert build_rule_change_request_tx(**args, escape_blocks=7)["escape_blocks"] == 7


# --- persistence --------------------------------------------------------------------

def test_delays_and_open_requests_survive_a_restart(isolated_chain_state, temp_database):
    lm = _seed_state(_with({(2, 0): NEVER, (2, 1): "500"}, (2, 1, BOB), parts=(2,)))
    lm.approval_requests.submit_rule_change(dataclasses.replace(
        _request(KIND_SET, part=2, seq=1), escape="700"), 12)
    before = (dict(lm.rule_offers.accepted_clauses.items()),
              lm.rule_offers.clauses_root(), lm.approval_requests.requests_root(),
              lm.consensus_meta_hash())
    reloaded = _reload()
    (entry,) = reloaded.approval_requests.rule_change_requests.values()
    assert entry.escape == "700"
    assert before == (dict(reloaded.rule_offers.accepted_clauses.items()),
                      reloaded.rule_offers.clauses_root(),
                      reloaded.approval_requests.requests_root(),
                      reloaded.consensus_meta_hash())


def test_a_table_without_the_escape_column_gains_it(temp_database):
    with db._db_lock:
        db._db_conn.execute(
            'ALTER TABLE rule_change_requests_v1 DROP COLUMN "escape"')
        db._db_conn.execute(
            "INSERT INTO rule_change_requests_v1 (request_id, sender_pubkey, kind, "
            "expire_at_height) VALUES (?, ?, 1, 500)", ("ab" * 32, ALICE))
        db._db_conn.commit()
        db._db_conn.close()
    db._db_conn = None
    db.init_db()
    (row,) = db.load_rule_change_requests()
    assert row["escape"] == ""


class TestEscapeReorg(RetractableReorgTestCase):
    def setUp(self):
        super().setUp()
        for pool in ("apply", "admission"):
            ev = MockPolicyEvaluator(pool=pool)
            ev.set_verdict(
                _body(BOB),
                lambda inputs: "1" if BOB in str(inputs.get("i18", "0")) else "0")
            sender_policy.set_evaluator(pool, ev)
            self.addCleanup(sender_policy.set_evaluator, pool, None)
        pc.TestPartChainReorg.enable_slots()

    def fresh_node(self):
        super().fresh_node()
        pc.TestPartChainReorg.enable_slots()

    def test_a_reorg_keeps_the_delays_of_the_winning_branch(self):
        def req(kind, part, seq, escape):
            return dataclasses.replace(
                _request(kind, part=part, seq=seq, text=_text(BOB),
                         approvers={18: BOB}, expire=LATE), escape=escape)

        account_r1 = req(_set(1), ACCOUNT, 0, NEVER)
        part_r1 = req(_set(1), 2, 1, NEVER)
        open_change = req(_set(1), ACCOUNT, 2, "500")
        common = self.blocks(self.genesis_hash, [(1, [_tx(account_r1)])])
        fork_a = self.blocks(common[-1], [
            (2, [_tx(part_r1)]),
            (3, [_vote(part_r1.request_id, seq=0)]),
            (4, [_tx(open_change)]),
        ])
        fork_b = self.blocks(common[-1], [(10 + i, []) for i in range(5)])
        state = pc.TestPartChainReorg.state

        self.adopt(common + fork_a)
        written = state()
        self.assertEqual(written[0][_delay(2, 1)], NEVER)
        self.assertEqual(written[2][open_change.request_id].escape, "500")

        for blk in fork_b:
            self.assertIn(chain_state.ingest_block(blk).status, ("added", "known"))
        with quiet():
            assert chain_state.maybe_update_canonical_head()
        after = state()
        self.assertEqual(after[0], {_rule(ACCOUNT, 1): _body(BOB),
                                    _delay(ACCOUNT, 1): NEVER})
        self.restart()
        chain_state._genesis_approval_slots_active = True
        self.assertEqual(state(), after)
        self.fresh_node()
        self.adopt(common + fork_b)
        self.assertEqual(state(), after)


# --- setting entries are not Tau text -----------------------------------------------

def _settled():
    return _with({(1, 0): "77", (1, 1): NEVER}, (1, 1, BOB), parts=(1,))


def test_setting_entries_never_reach_the_evaluator_or_the_apply_audit(evaluators):
    seen = []

    def record(self, height, effective_spec_texts=None):
        seen.extend(effective_spec_texts())
        return []

    run = Run(_settled())
    req = _ask(run, KIND_SET, 1, BOB, text=_sized(3, 4))
    with patch.object(ConsensusLifecycleManager, "process_height_transitions", record):
        run.park(req)
        run.approve(req, BOB)
    assert seen and not [text for _, text in seen if text in ("77", NEVER)]
    bodies = {call[0] for ev in evaluators.values() for call in ev.verdict_calls}
    bodies |= {body for ev in evaluators.values() for body in ev.validate_calls}
    assert bodies and not bodies & {"77", NEVER}


def test_setting_entries_are_left_out_of_every_reader(temp_database):
    rows = [{"acceptor_pubkey": ALICE, "target_stream": index, "clause_body": body}
            for (_, index), body in _settled().rule_offers.accepted_clauses.items()]
    offer = {"offer_id": "ab" * 32, "offerer_pubkey": MALLORY,
             "recipient_pubkey": ALICE, "rule_text": _sized(3, 9),
             "expire_at_height": 500, "status": "offered"}
    def store(clauses):
        db.save_canonical_state_atomically(
            "head", 1, {}, {}, "", "", "", [], [], [], [],
            rule_offers=[offer], rule_clauses=clauses)

    def conflict():
        report = json.loads(getruleconflict.execute(
            "getruleconflict " + "ab" * 32, container))
        assert report["status"] == "ok"
        return report["data"]

    store(rows)
    container = types.SimpleNamespace(db=db)
    assert not {t for _, t in admission._tip_effective_spec_texts()} & {"77", NEVER}
    data = json.loads(getruleoffers.execute(
        "getruleoffers " + ALICE, container))["data"]
    assert [c["clause_body"] for c in data["accepted_clauses"]] == [_OFF]

    sender_policy.set_evaluator("conflict", MockPolicyEvaluator(pool="conflict"))
    getruleconflict._CACHE.clear()
    try:
        first = conflict()
        store([r for r in rows
               if not tau_defs.is_setting_index(r["target_stream"])])
        assert conflict() == first
        assert len(getruleconflict._CACHE) == 1
    finally:
        sender_policy.set_evaluator("conflict", None)
        getruleconflict._CACHE.clear()
    clauses = [((r["acceptor_pubkey"], r["target_stream"]), r["clause_body"])
               for r in rows]
    assert inventory(clauses) == {}
    assert part_chains(clauses) == {ALICE: [1]}


def test_the_delay_indices_round_trip_and_collide_with_nothing():
    other = set(tau_defs.policy_part_indices())
    delays = set()
    for chain in range(tau_defs.MAX_POLICY_PARTS + 1):
        for level in range(tau_defs.MAX_AUTHORITY_LEVELS + 1):
            if level:
                other.add(tau_defs.authority_index(level, chain))
            if chain == ACCOUNT and level == 0:
                with pytest.raises(ValueError):
                    tau_defs.escape_delay_index(chain, level)
                continue
            index = tau_defs.escape_delay_index(chain, level)
            assert tau_defs.escape_delay_slot(index) == (chain, level)
            assert tau_defs.is_setting_index(index)
            delays.add(index)
    assert len(delays) == 80 and not delays & other
    assert not any(tau_defs.is_setting_index(index) for index in other)
    assert not tau_defs.is_setting_index(tau_defs.ESCAPE_DELAY_INDEX_BASE)
    for bad in ((True, 1), (9, 1), (1, 9), (-1, 1)):
        with pytest.raises(ValueError):
            tau_defs.escape_delay_index(*bad)
