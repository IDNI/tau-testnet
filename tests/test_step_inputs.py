"""The stream table of tau_defs and the input builder of consensus/step_inputs."""
import pytest

import tau_defs
from consensus import step_inputs

SENDER = "1a" * 48
RECIPIENT = "2b" * 48


def lit(pubkey):
    return "{ #x" + pubkey + " }:bv[384]"


def items(values):
    return list(values.items())


# --- the table --------------------------------------------------------------

def test_the_table_gives_the_old_constants():
    assert tau_defs.TAU_INPUT_STREAM_RULES == "i0"
    assert tau_defs.TAU_INPUT_STREAM_AMOUNT == "i1"
    assert tau_defs.TAU_INPUT_STREAM_BALANCE == "i2"
    assert tau_defs.TAU_INPUT_STREAM_FROM_ID == "i3"
    assert tau_defs.TAU_INPUT_STREAM_TO_ID == "i4"
    assert tau_defs.TAU_INPUT_STREAM_TIMESTAMP == "i5"
    assert tau_defs.TAU_INPUT_STREAM_HEIGHT == "i6"
    assert tau_defs.TAU_INPUT_STREAM_CONSENSUS_TS == "i7"
    assert tau_defs.TAU_INPUT_STREAM_PROPOSER == "i8"
    assert tau_defs.TAU_INPUT_STREAM_PARENT_HASH == "i9"
    assert tau_defs.TAU_INPUT_STREAM_PROOF_OK == "i10"
    assert tau_defs.TAU_INPUT_STREAM_CLAIMS == "i11"
    assert tau_defs.TAU_INPUT_STREAM_PROPOSER_PUBKEY == "i13"
    assert tau_defs.TAU_INPUT_STREAM_PROPOSER_STAKE == "i14"
    assert tau_defs.TAU_INPUT_STREAM_ELIGIBILITY_MODE == "i15"
    assert tau_defs.TAU_INPUT_STREAM_SINCE_LAST_TRANSFER == "i16"
    assert tau_defs.TAU_OUTPUT_STREAM_RULES == "o0"
    assert tau_defs.TAU_OUTPUT_STREAM_VALIDATION_RESULT == "o1"
    assert tau_defs.TAU_OUTPUT_STREAM_BLOCK_VALID == "o6"
    assert tau_defs.TAU_OUTPUT_STREAM_ELIGIBLE == "o7"
    assert tau_defs.USER_POLICY_STREAM_INDEX == 5
    assert tau_defs.CUSTOM_FEE_STREAM_INDEX == 8
    assert tau_defs.CONSENSUS_FEE_STREAM_INDEX == 9
    assert tau_defs.COOLDOWN_STREAM_INDEX == 16
    assert tau_defs.APPROVAL_SLOT_BASE == 18
    assert tau_defs.APPROVAL_SLOT_COUNT == 8
    assert tau_defs.APPROVAL_SLOT_BV_WIDTH == 384
    assert tau_defs.TRANSFER_VALUE_BV_WIDTH == 24
    assert tau_defs.MAX_TRANSFER_VALUE == 16777215
    assert tau_defs.USER_POLICY_BV_WIDTH == 24
    assert tau_defs.CUSTOM_FEE_BV_WIDTH == 24
    assert tau_defs.CONSENSUS_FEE_BV_WIDTH == 24
    assert list(tau_defs.HOST_STREAM_WIDTHS.items()) == [
        ("i1", 24), ("i2", 24), ("o5", 24), ("o8", 24), ("o9", 24)]


def test_each_key_and_engine_name_is_unique():
    keys = [s.key for s in tau_defs.STREAMS]
    names = [s.engine_name for s in tau_defs.STREAMS]
    assert len(set(keys)) == len(keys)
    assert len(set(names)) == len(names)


def test_the_index_follows_the_engine_name():
    for s in tau_defs.STREAMS:
        assert s.direction in ("in", "out")
        if s.engine_name == "u":
            assert s.index is None
        else:
            assert s.engine_name == ("i" if s.direction == "in" else "o") + str(s.index)


def test_the_approval_slots_are_one_block():
    slots = [tau_defs.stream("approvals.slot%d" % n) for n in range(1, 9)]
    assert [s.index for s in slots] == list(tau_defs.approval_slot_indices())
    assert {s.width for s in slots} == {384}


def test_an_unknown_key_is_a_key_error():
    with pytest.raises(KeyError):
        tau_defs.stream("transfer.nothing")


# --- the builder ------------------------------------------------------------

def test_a_pubkey_literal():
    assert step_inputs.pubkey_literal("ab" * 48) == lit("ab" * 48)
    assert step_inputs.pubkey_literal(7) == "{ #x7 }:bv[384]"
    assert step_inputs.pubkey_literal("") == "{ #x }:bv[384]"
    assert step_inputs.pubkey_literal("ab", 8) == "{ #xab }:bv[8]"


def test_a_slot_literal_takes_the_width_of_the_slot_streams(monkeypatch):
    assert step_inputs.slot_literal("ab" * 48) == lit("ab" * 48)
    monkeypatch.setattr(step_inputs, "_SLOT_WIDTH", 8)
    assert step_inputs.slot_literal("ab") == "{ #xab }:bv[8]"
    assert step_inputs.pubkey_literal("ab") == "{ #xab }:bv[384]"


def test_the_index_is_set_at_construction():
    row = tau_defs.Stream("x", "i42", "in", 8)
    assert row.index == 42
    assert "index" in vars(row)
    assert tau_defs.Stream("x", "u", "out", None).index is None


def test_a_custom_time_key_keeps_its_place_and_gets_the_time():
    values = step_inputs.transfer_inputs(
        5, 9, SENDER, RECIPIENT, signer=SENDER,
        customs={5: "x", 16: "y", 26: "z"}, timestamp=77)
    assert items(values) == [
        (1, "5"), (2, "9"), (3, lit(SENDER)), (4, lit(RECIPIENT)),
        (12, lit(SENDER)), (5, "77"), (16, "y"), (26, "z")]


def test_the_transfer_map_order_with_every_part():
    values = step_inputs.transfer_inputs(
        5, 9, SENDER, RECIPIENT, signer=SENDER, cooldown=60,
        customs={26: ["x"]}, slots={18: "0"}, timestamp=77,
    )
    assert items(values) == [
        (1, "5"), (2, "9"), (16, "60"), (3, lit(SENDER)), (4, lit(RECIPIENT)),
        (12, lit(SENDER)), (26, ["x"]), (18, "0"), (5, "77"),
    ]


def test_the_transfer_map_leaves_out_the_parts_not_given():
    values = step_inputs.transfer_inputs(5, 9, SENDER, RECIPIENT)
    assert items(values) == [(1, "5"), (2, "9"), (3, lit(SENDER)), (4, lit(RECIPIENT))]


def test_a_custom_key_on_a_transfer_key_keeps_the_first_place():
    values = step_inputs.transfer_inputs(
        5, 9, SENDER, RECIPIENT, customs={2: "x"}, timestamp=77)
    assert items(values) == [(1, "5"), (2, "x"), (3, lit(SENDER)),
                             (4, lit(RECIPIENT)), (5, "77")]


def test_the_fee_query_map_order():
    values = step_inputs.fee_query_inputs(
        9, SENDER, 77, cooldown=60, customs={26: ["x"]})
    assert items(values) == [
        (1, "0"), (2, "9"), (3, "0"), (4, "0"), (16, "60"), (5, "77"),
        (12, lit(SENDER)), (26, ["x"]),
    ]


def test_the_fee_query_map_with_no_customs():
    values = step_inputs.fee_query_inputs("9", SENDER, "77")
    assert items(values) == [
        (1, "0"), (2, "9"), (3, "0"), (4, "0"), (5, "77"), (12, lit(SENDER))]
