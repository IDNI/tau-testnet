import pytest

from stream_text import bare, name, ref
from tau_defs import STREAMS


@pytest.mark.parametrize("row", STREAMS, ids=lambda s: s.key)
def test_each_key_gives_its_text(row):
    assert name(row.key) == row.engine_name
    assert bare(row.key) == f"{row.engine_name}[t]"
    assert bare(row.key, at="t-1") == f"{row.engine_name}[t-1]"
    assert ref(row.key, width=8) == f"{row.engine_name}[t]:bv[8]"
    if row.width is None:
        with pytest.raises(ValueError):
            ref(row.key)
    else:
        assert ref(row.key) == f"{row.engine_name}[t]:bv[{row.width}]"
        assert ref(row.key, at="t-1") == (
            f"{row.engine_name}[t-1]:bv[{row.width}]")


# The text form itself: these pins keep their fixed text.
@pytest.mark.parametrize("text, expected", [
    (ref("policy"), "o5[t]:bv[24]"),
    (ref("transfer.signer"), "i12[t]:bv[384]"),
    (ref("transfer.amount", at="t-1"), "i1[t-1]:bv[24]"),
    (ref("block_valid", width=64), "o6[t]:bv[64]"),
    (bare("rule_ack"), "o0[t]"),
    (bare("u"), "u[t]"),
])
def test_text_form(text, expected):
    assert text == expected


@pytest.mark.parametrize("helper", [name, bare, ref])
def test_unknown_key_raises(helper):
    with pytest.raises(KeyError):
        helper("no.such.stream")
