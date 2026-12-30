"""Stream references of rule text, written from the stream table of tau_defs.

Tests write `ref("policy")` and not `o5[t]:bv[24]`, so that a new engine
name in the table needs no change of the tests.
"""
from tau_defs import stream


def name(key: str) -> str:
    """The engine name of a key, for example `o5`."""
    return stream(key).engine_name


def bare(key: str, at: str = "t") -> str:
    """A reference with no type, for example `o5[t]`."""
    return f"{name(key)}[{at}]"


def ref(key: str, at: str = "t", width: int | None = None) -> str:
    """A typed reference, for example `o5[t]:bv[24]`.

    `width` gives another width than the table, for a test of a width clash.
    """
    if width is None:
        width = stream(key).width
    if width is None:
        raise ValueError(f"stream {key!r} has no width in the table")
    return f"{bare(key, at)}:bv[{width}]"
