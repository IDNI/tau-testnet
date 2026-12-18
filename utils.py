import re
from typing import Any

SHOWN_CHARS = 200


def shown_text(value: Any, limit: int = SHOWN_CHARS, mark: str = "...") -> str:
    """`str(value)` for one answer or log line: control characters escaped, then
    cut before the first character that does not fit, with `mark` after a cut.
    A peer or a client chooses the text, so it can be long and hold line ends."""
    pieces = (ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii") for ch in str(value))
    return _joined_up_to(pieces, limit, mark)


def _joined_up_to(pieces, limit: int, mark: str) -> str:
    kept, size = [], 0
    for piece in pieces:
        if size + len(piece) > limit:
            return "".join(kept) + mark
        kept.append(piece)
        size += len(piece)
    return "".join(kept)


def _shown_repr(text: str, limit: int) -> str:
    """`repr(text)` with the text inside the quotes cut as `shown_text` cuts it."""
    quote = '"' if "'" in text and '"' not in text else "'"
    pieces = ("\\" + ch if ch == quote else repr(ch)[1:-1] for ch in text)
    return quote + _joined_up_to(pieces, limit, "...") + quote


# Holds a sync request with a full locator and a transfer step with its slots.
SHOWN_PARTS = 100


def shown_parts(value: Any, limit: int = SHOWN_CHARS, max_parts: int = SHOWN_PARTS) -> str:
    """`shown_text` for each key and item of a dict, list or tuple, at most
    `max_parts` items in total. A normal message stays whole, and a long one
    still gives a short line."""
    budget = [max_parts]

    def show(item: Any) -> str:
        if isinstance(item, dict):
            entries, ends = item.items(), "{}"
        elif isinstance(item, (list, tuple)):
            entries, ends = ((None, child) for child in item), "[]" if isinstance(item, list) else "()"
        elif isinstance(item, str):
            return _shown_repr(item, limit)
        else:
            return shown_text(item, limit)
        parts = []
        for count, (key, child) in enumerate(entries):
            if budget[0] == 0:
                parts.append(f"... {len(item) - count} more")
                break
            budget[0] -= 1
            part = show(child)
            parts.append(part if key is None else f"{show(key)}: {part}")
        else:
            if isinstance(item, tuple) and len(item) == 1:
                parts[0] += ","
        return ends[0] + ", ".join(parts) + ends[1]

    return show(value)


def normalize_tau_atoms(tau_atom_string: str) -> str:
    """
    Normalizes a Tau atom string by sorting its components.
    Example: "x1 & x0'" becomes "x0' & x1".
    This is useful for consistent comparisons.
    """
    if not isinstance(tau_atom_string, str) or '&' not in tau_atom_string:
        return tau_atom_string
    
    parts = [part.strip() for part in tau_atom_string.split('&')]
    # Sort primarily by the numeric part of the variable
    parts.sort(key=lambda p: int(''.join(filter(str.isdigit, p))))
    return ' & '.join(parts)

def tau_output_heuristic_check(line, input_value, tau_defs):
    """
    A fallback heuristic to identify plausible Tau output lines.
    This is less critical now with the explicit `oN = <value>` parsing
    but can be kept for debugging or legacy reasons.
    """
    line = line.strip()
    # Simple check: Is it one of the known constant definitions?
    known_defs = [
        tau_defs.TAU_VALUE_ZERO, tau_defs.TAU_VALUE_ONE,
        getattr(tau_defs, 'ACK_RULE_PROCESSED', None)
    ]
    if line in known_defs:
        return True
    # Is it an echo of the input?
    if input_value and line == input_value.strip():
        return True
    return False


def bits_to_tau_literal(bit_pattern: str, length: int | None = None) -> str:
    """
    Converts a binary string (e.g. '1010') into a Tau bitvector literal ('1010').
    Optionally enforces/pads to a specific length.
    """
    cleaned = ''.join(ch for ch in bit_pattern if ch in ('0', '1'))
    if not cleaned:
        cleaned = "0"
    if length is not None:
        if len(cleaned) > length:
            cleaned = cleaned[-length:]
        else:
            cleaned = cleaned.rjust(length, '0')
    return f"#b{cleaned}"
