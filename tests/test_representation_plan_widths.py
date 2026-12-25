"""The representation plan carries the declared width of each interned stream."""
import json
from types import SimpleNamespace

import pytest

import db
import tau_admission
import tau_allocator as alloc
import tau_authority
import tau_journal as tj
import tau_proposal as tp
import tau_reconstruction as tr
import tau_shrink as ts

KEY = "a1" * 48
WIDE = ("always ( i13[t]:bv[384] = { #x" + KEY + " }:bv[384]"
        " -> o5[t]:bv[24] = { #x000001 }:bv[24] ).")
WIDE_256 = ("always ( i13[t]:bv[256] = { #x" + "b2" * 32 + " }:bv[256]"
            " -> o5[t]:bv[24] = { #x000001 }:bv[24] ).")


def _old_json(plan):
    """A plan stored before the plan had declared widths."""
    return json.dumps({"width": plan.width, "interned": sorted(plan.interned),
                       "plain": sorted(plan.plain)}, sort_keys=True)


def _revisions(*rules):
    return [SimpleNamespace(kind=tj.REVISION, rule_text=r) for r in rules]


def test_the_plan_gives_the_declared_width_of_each_interned_stream(temp_database):
    plan = tr.plan_representation(candidate_rules=[WIDE])
    assert 13 in plan.interned
    assert plan.declared_widths() == {13: 384}


def _fails(exc):
    def call(*_args, **_kwargs):
        raise exc
    return call


def test_a_plan_does_not_serve_a_rule_that_reads_a_stream_in_another_form(
        temp_database, monkeypatch):
    plan = tr.plan_representation(candidate_rules=[WIDE])

    def unserved(rule):
        return tr.unserved_streams(plan, tr.engine_text(rule), tr._scratch(plan.width, "test"))

    assert unserved(WIDE) == frozenset() and tr.serves(plan, [WIDE])
    assert unserved(WIDE_256) == {13} and not tr.serves(plan, [WIDE, WIDE_256])
    with monkeypatch.context() as patched:
        patched.setattr(ts, "prepare_rule", _fails(ValueError("no parse")))
        assert unserved(WIDE) == {13}
    # A failed intern leaves the rule at full width.
    monkeypatch.setattr(ts, "intern_value", _fails(ts.ShrinkUnavailable("no table")))
    assert unserved(WIDE) == {13}


def test_a_stream_that_only_the_preparation_shrinks_is_not_served(temp_database):
    prepared = ts.prepare_rule(WIDE)
    assert prepared.shrunk_streams == {13}
    plan = tr.RepresentationPlan.no_shrink(8)
    assert tr.unserved_streams(plan, tr.engine_text(WIDE), prepared=prepared) == {13}


def _wide_rules(count):
    """`count` rules on i13, each with a constant of its own."""
    return ["always ( i13[t]:bv[384] = { #x" + f"{n:02x}" * 48 + " }:bv[384]"
            f" -> o{40 + n}[t]:bv[24] = {{ 1 }}:bv[24] )." for n in range(1, count + 1)]


def test_a_plan_and_a_loan_check_read_the_id_table_one_time(temp_database, monkeypatch):
    rules, reads, epoch = _wide_rules(3), [], db.shrink_mapping_epoch
    monkeypatch.setattr(db, "shrink_mapping_epoch", lambda: reads.append(1) or epoch())
    plan = tr.plan_representation(history_rules=rules)
    assert plan.interned == {13} and len(reads) == 1
    reads.clear()
    assert tr.serves(plan, rules) and len(reads) == 1


def test_rules_that_overflow_only_together_overflow_in_the_loan_check(
        temp_database, monkeypatch):
    rules = _wide_rules(3)
    plan = tr.plan_representation(candidate_rules=rules)
    # The table leaves room for two more ids at 8 bits.
    monkeypatch.setattr(db, "get_max_shrink_id", lambda: alloc.usable_ceiling(8) - 2)
    assert all(tr.serves(plan, [rule]) for rule in rules)
    with pytest.raises(ts.ShrinkWidthOverflow):
        tr.serves(plan, rules)


def test_two_declared_widths_of_one_stream_give_no_entry():
    plan = tr.RepresentationPlan(width=8, interned=frozenset({13}))
    assert plan.with_declared_widths([WIDE, WIDE_256]).declared_widths() == {}
    assert plan.with_declared_widths(["", WIDE]).declared_widths() == {13: 384}


def test_a_stream_with_two_declared_widths_is_plain(temp_database):
    plan = tr.plan_representation(history_rules=[WIDE], candidate_rules=[WIDE_256])
    assert 13 in plan.plain and 13 not in plan.interned
    assert plan.declared_widths() == {}


def test_the_widths_are_part_of_the_plan_id_and_of_its_json(temp_database):
    plan = tr.plan_representation(candidate_rules=[WIDE])
    without = tr.RepresentationPlan(width=plan.width, interned=plan.interned,
                                    plain=plan.plain)
    assert plan.plan_id != without.plan_id
    again = tr.RepresentationPlan.from_json(plan.to_json())
    assert again == plan and again.plan_id == plan.plan_id


def test_a_plan_stored_without_widths_keeps_its_stored_id():
    stored = tr.RepresentationPlan(width=8, interned=frozenset({13}),
                                   plain=frozenset({14}))
    read = tr.RepresentationPlan.from_json(_old_json(stored))
    assert read.widths is None
    assert read.plan_id == tj.fingerprint({"width": 8, "interned": [13], "plain": [14]})


def test_the_authority_adds_widths_to_a_plan_stored_without_them():
    stored = tr.RepresentationPlan(width=8, interned=frozenset({13}),
                                   plain=frozenset({14}))
    store = SimpleNamespace(latest_block_commit=lambda: {
        "plan_json": _old_json(stored), "plan_id": stored.plan_id})
    journal = SimpleNamespace(entries=lambda: _revisions(WIDE))
    plan = tau_authority.AuthoritativeTauOwner()._committed_plan(store, journal)
    assert (plan.interned, plan.plain) == (stored.interned, stored.plain)
    assert plan.declared_widths() == {13: 384}


def test_admission_adds_widths_to_a_plan_stored_without_them():
    stored = tr.RepresentationPlan(width=8, interned=frozenset({13}))
    anchor = {"plan_json": _old_json(stored), "plan_id": stored.plan_id}
    plan = tau_admission._plan_for(anchor, _revisions(WIDE), ())
    assert plan.interned == stored.interned
    assert plan.declared_widths() == {13: 384}


def test_a_replan_keeps_the_widths_of_the_streams_that_stay_interned():
    plan = tr.RepresentationPlan(width=8, interned=frozenset({12, 13}),
                                 widths=((12, 384), (13, 384)))
    ctx = tp.ProposalContext(
        session=None, journal=tj.Journal(authoritative=False),
        allocator=alloc.Allocator(alloc.MappingSnapshot(epoch="e0", committed={}),
                                  width=8, label="proposal"),
        plan=plan, rebuild=lambda j, p: None,
    )
    ctx.replan({12})
    assert ctx.plan.declared_widths() == {13: 384}
