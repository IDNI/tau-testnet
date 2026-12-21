"""Unit tests for the eval-only bitvector shrink layer (tau_shrink.py)."""
import pytest

import db
import tau_shrink as ts

HEX96 = "ab" * 48          # 96 hex chars == 384-bit address
HEX96_B = "cd" * 48
ZERO96 = "0" * 96


def _rule(body: str) -> str:
    return f"always ( {body} )."


# --- interning / canonicalisation --------------------------------------------

def test_intern_bijective_and_starts_at_one(temp_database):
    a = ts.intern_value(HEX96, 384)
    b = ts.intern_value(HEX96_B, 384)
    assert a == 1            # autoincrement begins at 1
    assert b == 2
    assert ts.intern_value(HEX96, 384) == a   # stable


def test_canonicalisation_padding_same_id(temp_database):
    short = ts.intern_value("01", 384)
    padded = ts.intern_value("0" * 94 + "01", 384)
    assert short == padded


def test_zero_is_reserved_id_zero(temp_database):
    assert ts.intern_value(ZERO96, 384) == ts.RESERVED_EMPTY_ID == 0


def test_width_for_count_boundaries():
    # The width always has room for the next id: 254 ids fill bv[8].
    assert [ts.width_for_count(n) for n in (0, 253, 254, 65533, 65534)] == [8, 8, 16, 16, 24]


def test_a_reexec_minimum_widens_the_process_width(monkeypatch):
    monkeypatch.setattr(ts, "_width_pinned", False)
    monkeypatch.setattr(ts, "_current_shrink_width", ts.DEFAULT_SHRINK_WIDTH)
    monkeypatch.setattr(db, "get_max_shrink_id", lambda: 10)
    monkeypatch.setenv(ts.MIN_WIDTH_ENV, "16")
    assert ts.set_shrink_width_from_db() == 16


@pytest.mark.parametrize("value", ["wide", "12", "0", "-16"])
def test_a_malformed_reexec_minimum_is_ignored(monkeypatch, caplog, value):
    monkeypatch.setattr(ts, "_width_pinned", False)
    monkeypatch.setattr(ts, "_current_shrink_width", ts.DEFAULT_SHRINK_WIDTH)
    monkeypatch.setattr(db, "get_max_shrink_id", lambda: 10)
    monkeypatch.setenv(ts.MIN_WIDTH_ENV, value)
    assert ts.set_shrink_width_from_db() == 8
    assert "not a positive multiple of 8" in caplog.text


def test_the_allocator_width_is_the_wider_of_plan_and_process(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(ts, "_current_shrink_width", 16)
    assert ts.allocator_width(SimpleNamespace(width=8)) == 16
    assert ts.allocator_width(SimpleNamespace(width=24)) == 24


def test_a_full_allocator_is_a_width_overflow(temp_database):
    # A capacity error must reach the re-exec, never a full-width fallback.
    import tau_allocator as alloc

    snapshot = alloc.MappingSnapshot(
        epoch="e0", committed={f"bv384:{i:096x}": i for i in range(1, 255)})
    with ts.speculative_allocation(allocator=alloc.Allocator(snapshot, width=8)):
        with pytest.raises(ts.ShrinkWidthOverflow) as info:
            ts.intern_value(HEX96, 384)
    assert info.value.required_id == 255
    assert isinstance(info.value.__cause__, alloc.AllocatorCapacityExceeded)


def test_another_allocator_error_stays_unavailable(temp_database):
    import tau_allocator as alloc

    parent = alloc.Allocator(alloc.MappingSnapshot(epoch="e0", committed={}), width=8)
    child = parent.child()
    parent.discard(child)
    with ts.speculative_allocation(allocator=child):
        with pytest.raises(ts.ShrinkUnavailable) as info:
            ts.intern_value(HEX96, 384)
    assert not isinstance(info.value.__cause__, alloc.AllocatorCapacityExceeded)


# --- the shrink id space is dense (block churn must not touch it) -------------

def _churn_consensus_yids(n: int) -> None:
    """Simulate n blocks' worth of TauConsensusEngine._encode_yid rows.

    Every block interns at least a fresh parent hash (unique per block), plus a
    proposer and a claims json.
    """
    for i in range(n):
        db.get_string_id(f"parent-hash-{i}")
        db.get_string_id(f"proposer-{i % 3}")
        db.get_string_id("{}")


def test_block_churn_does_not_advance_the_shrink_id_space(temp_database):
    """REGRESSION: shrink ids used to be drawn from the `tau_strings`
    autoincrement, which the per-block consensus yids also draw from. A node with
    a handful of addresses therefore drifted to bv[16] (and, past ~254 rows, every
    newly-seen address raised ShrinkWidthOverflow) purely from block churn."""
    _churn_consensus_yids(400)
    assert db.get_max_shrink_id() == 0          # churn contributed no shrink ids
    # ... so the first address interned after 400 blocks is still id 1, and the
    # width a fresh process picks is still the narrowest.
    assert ts.intern_value(HEX96, 384) == 1
    assert ts.width_for_count(db.get_max_shrink_id()) == 8


def test_ids_track_address_count_not_block_count(temp_database):
    """Ids stay dense when interning is interleaved with block churn."""
    addresses = [f"{i:02x}" * 48 for i in range(1, 8)]
    for i, addr in enumerate(addresses):
        _churn_consensus_yids(50)
        assert ts.intern_value(addr, 384) == i + 1
    assert db.get_max_shrink_id() == len(addresses) == 7


def test_no_width_overflow_from_block_churn(temp_database, monkeypatch):
    """The bv[8] usable range is [1, 254]. 300 blocks used to push a 7-address
    node past it; now only a 255th ADDRESS can."""
    monkeypatch.setattr(ts, "_current_shrink_width", 8)
    _churn_consensus_yids(300)
    for i in range(1, 8):
        ts.intern_value(f"{i:02x}" * 48, 384)   # no ShrinkWidthOverflow
    assert db.get_max_shrink_id() == 7


def test_width_is_pinned_after_the_first_pick(temp_database, monkeypatch):
    # The width is chosen ONCE per process. Recomputing it later widened a LIVE
    # node bv[8] -> bv[16], after which every prepared rule carried
    # `i12[t]:bv[16]` into an interpreter that had already typed i12 as bv[8] --
    # the engine then rejected the whole spec with "Incompatible type information
    # in i12:untyped, expected :bv[8]". The pin survives the dense id space: the
    # trigger is now a node crossing 254 distinct addresses rather than 254
    # blocks, but widening in place is just as fatal.
    monkeypatch.setattr(ts, "_width_pinned", False)
    monkeypatch.setattr(ts, "_current_shrink_width", ts.DEFAULT_SHRINK_WIDTH)
    monkeypatch.setattr(db, "get_max_shrink_id", lambda: 10)
    assert ts.set_shrink_width_from_db() == 8

    monkeypatch.setattr(db, "get_max_shrink_id", lambda: 300)   # 300 addresses later
    assert ts.set_shrink_width_from_db() == 8                   # refused, not applied
    assert ts.current_shrink_width() == 8
    # Growth is a re-exec: a fresh process unpins and picks the wider width.
    ts.reset_shrink_width()
    assert ts.set_shrink_width_from_db() == 16


def test_overflow_raises_widthoverflow(temp_database, monkeypatch):
    # An interned id beyond the current process width (default bv[8], usable<=254)
    # raises ShrinkWidthOverflow -> the node must re-exec to widen (not fail-closed).
    monkeypatch.setattr(db, "get_shrink_id", lambda key: 9999)
    with pytest.raises(ts.ShrinkWidthOverflow) as info:
        ts.intern_value(HEX96, 384)
    assert info.value.required_id == 9999


@pytest.mark.parametrize("width", [8, 16, 24])
def test_the_allocator_and_the_intern_check_share_one_ceiling(temp_database, monkeypatch, width):
    import tau_allocator as alloc

    ceiling = alloc.usable_ceiling(width)
    full = alloc.Allocator(
        alloc.MappingSnapshot(epoch="e0", committed={"bv384:last": ceiling - 1}), width=width)
    assert full.id_for("bv384:top") == ceiling
    with pytest.raises(alloc.AllocatorCapacityExceeded):
        full.id_for("bv384:over")

    monkeypatch.setattr(ts, "_current_shrink_width", width)
    monkeypatch.setattr(db, "get_shrink_id", lambda key: ceiling)
    assert ts.intern_value(HEX96, 384) == ceiling
    monkeypatch.setattr(db, "get_shrink_id", lambda key: ceiling + 1)
    with pytest.raises(ts.ShrinkWidthOverflow):
        ts.intern_value(HEX96, 384)


def test_the_planner_lets_a_width_overflow_reach_its_caller(temp_database, monkeypatch):
    # A committed id beyond this process width means a re-exec, not a plain stream.
    import tau_reconstruction

    monkeypatch.setattr(ts, "_current_shrink_width", ts.DEFAULT_SHRINK_WIDTH)
    monkeypatch.setattr(db, "lookup_shrink_id", lambda key: 9999)
    rule = _rule(f"i4[t]:bv[384] = {{ #x{HEX96} }}:bv[384]")
    with pytest.raises(ts.ShrinkWidthOverflow):
        tau_reconstruction.plan_representation(candidate_rules=[rule])


# --- classifier: positives ----------------------------------------------------

def test_eq_stream_then_literal(temp_database):
    p = ts.prepare_rule(_rule(f"i12[t]:bv[384] = {{ #x{HEX96} }}:bv[384]"))
    W = ts.current_shrink_width()
    assert p.shrink_enabled and p.shrunk_streams == frozenset({12})
    assert "bv[384]" not in p.runtime_text
    assert f"i12[t]:bv[{W}]" in p.runtime_text  # dynamic smallest width (bv[8] for a tiny table)


def test_eq_literal_then_stream(temp_database):
    p = ts.prepare_rule(_rule(f"{{ #x{HEX96} }}:bv[384] = i12[t]:bv[384]"))
    assert p.shrunk_streams == frozenset({12})


def test_emptiness_hex_and_decimal_zero(temp_database):
    for body in (
        f"i12[t]:bv[384] != {{ #x{ZERO96} }}:bv[384]",
        "i12[t]:bv[384] != { 0 }:bv[384]",
        "i12[t]:bv[384] != 0",
    ):
        p = ts.prepare_rule(_rule(body))
        assert p.shrink_enabled, body
        assert f"{{ 0 }}:bv[{ts.current_shrink_width()}]" in p.runtime_text, body


def test_stream_equals_stream_both_shrunk(temp_database):
    p = ts.prepare_rule(_rule("i3[t]:bv[384] = i4[t]:bv[384]"))
    assert p.shrunk_streams == frozenset({3, 4})


# --- classifier: negatives (fail closed) -------------------------------------

@pytest.mark.parametrize("body", [
    f"i12[t]:bv[384] > {{ #x{HEX96} }}:bv[384]",          # ordering
    f"i12[t]:bv[384] + i1[t]:bv[64] = {{ #x{HEX96} }}:bv[384]",  # arithmetic steal
    f"foo(i12[t]:bv[384]) = {{ #x{HEX96} }}:bv[384]",     # function wrap
    f"not(i12[t]:bv[384] = {{ #x{HEX96} }}:bv[384])",     # negation wrap
])
def test_non_equality_contexts_not_shrunk(temp_database, body):
    p = ts.prepare_rule(_rule(body))
    assert not p.shrink_enabled
    assert p.runtime_text == p.canonical_text
    assert f"#x{HEX96}" in p.runtime_text


def test_stream_disqualified_if_any_arithmetic_use(temp_database):
    body = (
        f"(i12[t]:bv[384] = {{ #x{HEX96} }}:bv[384]) && "
        "(i12[t]:bv[384] + i1[t]:bv[64] = i2[t]:bv[64])"
    )
    p = ts.prepare_rule(_rule(body))
    assert not p.shrink_enabled


def test_unannotated_stream_not_shrunk(temp_database):
    # i13 has no canonical width, and nothing else gives one -> refuse.
    p = ts.prepare_rule(_rule("i13[t] != 0"))
    assert 13 not in p.shrunk_streams


def test_bare_zero_in_arithmetic_untouched(temp_database):
    p = ts.prepare_rule(_rule("i1[t]:bv[64] + 0 = i2[t]:bv[64]"))
    assert not p.shrink_enabled
    assert "+ 0" in p.runtime_text


# --- literal/stream consistency ----------------------------------------------

def test_literal_and_stream_value_same_id(temp_database):
    p = ts.prepare_rule(_rule(f"i12[t]:bv[384] = {{ #x{HEX96} }}:bv[384]"))
    # the runtime literal id ...
    import re
    m = re.search(rf"\{{ (\d+) \}}:bv\[{ts.current_shrink_width()}\]", p.runtime_text)
    literal_id = m.group(1)
    # ... must equal the id the stream value interns to (emitted BARE for the
    # native input parser, which rejects the { .. }:bv[N] wrapper on inputs).
    sv = ts.shrink_stream_value(f"{{ #x{HEX96} }}:bv[384]", 12, frozenset({12}))
    assert sv == literal_id


def test_stream_value_shrinks_to_bare_id(temp_database):
    # The native input parser rejects { .. }:bv[N] on inputs -> emit bare id.
    sv = ts.shrink_stream_value(f"{{ #x{HEX96} }}:bv[384]", 12, frozenset({12}))
    assert sv == str(ts.intern_value(HEX96, 384))
    assert "{" not in sv and "bv" not in sv
    # zero -> bare "0"
    assert ts.shrink_stream_value("{ #x" + ZERO96 + " }:bv[384]", 12, frozenset({12})) == "0"


def test_stream_value_reencoding_needs_an_explicit_marker(temp_database):
    """W4 changed this contract deliberately.

    A bare decimal used to be assumed to be an internal id and passed through, so
    an externally supplied canonical "1" compared equal to whichever address held
    interned id 1 -- a wrong verdict with no mixed widths anywhere. Apply forwards
    user custom inputs through this path, so a bare decimal is untrusted input and
    is now interned BY VALUE like any other canonical constant. Re-encoding an
    already-encoded value is an explicit, typed operation.
    """
    # untrusted decimal -> interned as the VALUE 5, not read as id 5
    assert ts.shrink_stream_value("5", 12, frozenset({12})) == str(ts.intern_value("5", 384))
    # the collision the old contract allowed is gone: feeding the DECIMAL that
    # happens to be an address's id now encodes the value, not that address
    addr_id = ts.intern_value(HEX96, 384)
    assert ts.shrink_stream_value(str(addr_id), 12, frozenset({12})) != str(addr_id)
    # an already-encoded value passes through only when it says so
    assert ts.shrink_stream_value(ts.RuntimeEncoded("5"), 12, frozenset({12})) == "5"
    # not in the shrink set -> untouched
    assert ts.shrink_stream_value(f"{{ #x{HEX96} }}:bv[384]", 12, frozenset()) == f"{{ #x{HEX96} }}:bv[384]"


def test_stream_value_shrink_raises_on_db_error(temp_database, monkeypatch):
    monkeypatch.setattr(db, "get_shrink_id", lambda key: (_ for _ in ()).throw(RuntimeError("db down")))
    with pytest.raises(ts.ShrinkUnavailable):
        ts.shrink_stream_value(f"{{ #x{HEX96} }}:bv[384]", 12, frozenset({12}))


def test_a_custom_value_is_interned_at_the_declared_width(temp_database):
    shrunk, declared = frozenset({13}), {13: 384}
    one = str(ts.intern_value("1", 384))
    assert ts.shrink_stream_value("1", 13, shrunk, declared) == one
    assert ts.shrink_stream_value("#x01", 13, shrunk, declared) == one
    assert ts.shrink_stream_value("#b1", 13, shrunk, declared) == one
    wide = str(ts.intern_value("01ff", 384))
    assert ts.shrink_stream_value("{ #x01ff }:bv[16]", 13, shrunk, declared) == wide
    assert ts.shrink_stream_value("{ #x01ff }:bv[256]", 13, shrunk, declared) == wide
    assert ts.shrink_stream_value("511", 13, shrunk, declared) == wide
    key = str(ts.intern_value(HEX96, 384))
    assert ts.shrink_stream_value("#x00" + HEX96, 13, shrunk, declared) == key
    assert ts.shrink_stream_value("{ #x00" + HEX96 + " }:bv[384]", 13, shrunk, declared) == key


def test_a_narrow_typed_value_on_a_canonical_stream_is_interned_at_384(temp_database):
    assert (ts.shrink_stream_value("{ #x01ff }:bv[16]", 12, frozenset({12}))
            == str(ts.intern_value("1ff", 384)))


def test_a_custom_value_wider_than_the_declared_width_stays_as_it_is(temp_database):
    too_wide = "#x1" + "0" * 96
    assert ts.shrink_stream_value(too_wide, 13, frozenset({13}), {13: 384}) == too_wide
    assert ts.shrink_stream_value(too_wide, 12, frozenset({12})) == too_wide


def test_a_custom_value_with_no_declared_width_stays_as_it_is(temp_database):
    assert ts.shrink_stream_value("300", 13, frozenset({13})) == "300"
    assert ts.shrink_stream_value("{ #x01ff }:bv[16]", 13, frozenset({13})) == "{ #x01ff }:bv[16]"


def test_the_encoder_reads_a_number_as_the_engine_does(temp_database):
    wide = str(ts.intern_value("1ff", 384))
    assert ts.shrink_stream_value("0x1ff", 13, frozenset({13}), {13: 384}) == wide
    # The engine refuses these two, so they stay as they are.
    for text in ("#X1ff", "\u0668"):
        assert ts.shrink_stream_value(text, 13, frozenset({13}), {13: 384}) == text


@pytest.mark.parametrize("text, number", [
    ("16", 16), ("016", 16), ("0X1f", 31), ("0B11", 3), ("#x1F", 31), ("#b11", 3),
    ("{ 0x8 }", 8), ("{ 8 }.", 8), ("{ 8 }:bv", 8), ("{ 8 }: b v [ 2 4 ]\v.", 8),
    ("0" * 300 + "8", 8), (str(2 ** 24 - 1), 2 ** 24 - 1),
    (str(2 ** 24), None), ("9" * 5000, None), ("#X10", None), ("#B11", None), ("1_0", None),
    ("+5", None), ("\u0668", None), ("", None), ("abc", None), ("{ 8", None), ("{ 8 } x", None),
    ("{ 8 }: bv[024]", None), ("{ 8 }: bv[8]", None), ("{ 8 }: bv[24]..", None),
], ids=lambda value: ascii(value)[:20])
def test_stream_number(text, number):
    assert ts.stream_number(text, 24) == number


def test_declared_input_widths_skips_a_stream_with_two_widths():
    text = _rule("i13[t]:bv[384] = i14[t]:bv[384] && i13[t-1]:bv[256] = { #x01 }:bv[256]")
    assert ts.declared_input_widths(text) == {14: 384}


def test_declared_input_widths_of_a_text_it_cannot_scan_is_empty(monkeypatch):
    monkeypatch.setattr(ts, "_tokenize", lambda text: 1 / 0)
    assert ts.declared_input_widths(_rule("i13[t]:bv[384] = i14[t]:bv[384]")) == {}


# --- prepare_rule fail-closed / all-or-nothing -------------------------------

def test_prepare_rule_db_error_disables_whole_spec(temp_database, monkeypatch):
    monkeypatch.setattr(db, "get_shrink_id", lambda key: (_ for _ in ()).throw(RuntimeError("db down")))
    p = ts.prepare_rule(_rule(f"i12[t]:bv[384] = {{ #x{HEX96} }}:bv[384]"))
    assert not p.shrink_enabled
    assert p.runtime_text == p.canonical_text   # no partial mix


def test_exclude_streams_overrides_classifier(temp_database):
    p = ts.prepare_rule(
        _rule(f"i12[t]:bv[384] = {{ #x{HEX96} }}:bv[384]"),
        exclude_streams=frozenset({12}),
    )
    assert 12 not in p.shrunk_streams


def test_type_consistency_no_half_typed_stream(temp_database):
    p = ts.prepare_rule(_rule(f"i12[t]:bv[384] = {{ #x{HEX96} }}:bv[384]"))
    # never a shrunk literal compared against an un-rewritten bv[384] stream
    assert "bv[384]" not in p.runtime_text


# --- output expansion guard ---------------------------------------------------

def test_expand_output_value_identity_on_verdict(temp_database):
    assert ts.expand_output_value("1", 1) == "1"
    assert ts.expand_output_value("0", 6) == "0"


def test_output_expansion_does_not_guess_from_numeric_overlap(temp_database, caplog):
    """W4 replaced the heuristic with a restriction.

    The guard used to flag any numeric output that happened to exist in the
    intern table -- so an ordinary fee whose amount coincided with an allocated
    id was reported as a node-local leak. Numeric overlap is not provenance.
    Instead the optimizer refuses components that could put an encoded value on
    an output at all (see the classifier test below), and expansion is identity.
    """
    leaked = ts.intern_value(HEX96_B, 384)
    with caplog.at_level("ERROR"):
        out = ts.expand_output_value(str(leaked), output_index=9)
    assert out == str(leaked)
    assert not caplog.records


def test_classifier_refuses_to_put_an_encoded_value_on_an_output(temp_database):
    """The restriction that makes the guard above unnecessary: an equality whose
    opposite operand is an OUTPUT stream disqualifies the component, so a shrunk
    input value can never be copied out."""
    p = ts.prepare_rule(_rule("o5[t]:bv[384] = i12[t]:bv[384]"))
    assert not p.shrink_enabled
    assert 12 not in p.shrunk_streams


def test_expand_output_guard_ignores_consensus_yids(temp_database, caplog):
    """The guard reverses ids through the SHRINK space only. A consensus yid with
    the same numeric value is a different table's row and must not be flagged."""
    _churn_consensus_yids(20)                      # tau_strings ids 2, 3, 4, ...
    assert db.get_max_shrink_id() == 0             # nothing interned for shrink
    with caplog.at_level("ERROR"):
        ts.expand_output_value("5", output_index=9)
    assert not caplog.records
