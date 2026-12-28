"""The consensus number rule and depth rule for block and transaction JSON.

Every number is an integer from -2**63 to 2**64 - 1. With integers only, the JSON
text of a number is its decimal digits, so every node counts the same block bytes.
Arrays and objects nest at most to a fixed depth, so every node can parse them.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterator, Optional

INT_MIN = -(1 << 63)
INT_MAX = (1 << 64) - 1

# A peer chooses the keys, so the path in a reason has a limit.
MAX_KEY_CHARS = 40
MAX_PATH_CHARS = 200

# Possessive: an unclosed string matches to the end, so the scan stays linear.
_STRING = re.compile(r'"(?:[^"\\]++|\\[\s\S])*+(?:"|\\?\Z)')
_NOT_BRACKET = re.compile(r"[^\[\]{}]++")


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _depth_reason(limit: int) -> str:
    return f"JSON nests deeper than {limit} levels"


def text_depth_error(text: str, limit: int) -> Optional[str]:
    """A reason when the arrays and objects of `text` nest deeper than `limit`, else None.

    It reads the text with no parse, so a deep text cannot exhaust the stack.
    """
    brackets = _NOT_BRACKET.sub("", _STRING.sub("", text))
    depth = 0
    for char in brackets:
        if char in "[{":
            depth += 1
            if depth > limit:
                return _depth_reason(limit)
        else:
            depth -= 1
    return None


def value_depth_error(value: Any, limit: int) -> Optional[str]:
    """A reason when the arrays and objects of a parsed `value` nest deeper than `limit`."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        if depth > limit:
            return _depth_reason(limit)
        stack.extend((child, depth + 1) for child in children)
    return None


def loads_strict(text: str | bytes, *, max_depth: Optional[int] = None) -> Any:
    """`json.loads` that refuses `NaN`, `Infinity`, `-Infinity` and, with `max_depth`, deep nesting."""
    if max_depth is not None:
        if isinstance(text, (bytes, bytearray)):
            text = text.decode(json.detect_encoding(text), "surrogatepass")
        reason = text_depth_error(text, max_depth)
        if reason:
            raise ValueError(reason)
    return json.loads(text, parse_constant=_refuse_constant)


def _all_numbers_valid(value: Any) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, (str, bool)) or item is None:
            continue
        if isinstance(item, int):
            if not INT_MIN <= item <= INT_MAX:
                return False
        elif isinstance(item, float):
            return False
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return True


def _children(item: dict | list | tuple) -> Iterator[tuple[str, Any]]:
    """The path part and the value of each child, the last child first."""
    if isinstance(item, dict):
        for key, child in reversed(item.items()):
            name = str(key)
            short = name if len(name) <= MAX_KEY_CHARS else name[:MAX_KEY_CHARS] + "..."
            yield f".{short}", child
    else:
        for index in range(len(item) - 1, -1, -1):
            yield f"[{index}]", item[index]


def _child_path(parent: str, part: str) -> str:
    """The path of a child. It stops to grow at `MAX_PATH_CHARS` plus the mark."""
    if len(parent) > MAX_PATH_CHARS:
        return parent
    path = parent + part
    return path if len(path) <= MAX_PATH_CHARS else path[:MAX_PATH_CHARS] + "..."


def number_error(value: Any) -> Optional[str]:
    """A reason when `value` holds a float or an integer outside the range, else None."""
    # A block can be 18 MiB, so build the path of the bad number only when one exists.
    if _all_numbers_valid(value):
        return None
    # One path for each level, not one for each child: an object can be wide.
    stack = [("", iter([("$", value)]))]
    while stack:
        parent, children = stack[-1]
        for part, item in children:
            if isinstance(item, int):
                if not INT_MIN <= item <= INT_MAX:
                    path = _child_path(parent, part)
                    return f"number at {path} is an integer outside {INT_MIN}..{INT_MAX}"
            elif isinstance(item, float):
                path = _child_path(parent, part)
                return f"number at {path} is not an integer: {item!r}"
            elif isinstance(item, (dict, list, tuple)):
                stack.append((_child_path(parent, part), _children(item)))
                break
        else:
            stack.pop()
    return None
