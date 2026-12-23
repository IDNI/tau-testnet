"""Which approver sits in which slot of an address's own policy clause.

ADVISORY and node-local. Policy and authority clause text is inspected only
here, and never consensus-binding: a shape the regex cannot read returns an
empty map and the client falls back to explicit flags. Without a flag the slots
are the o5 policy's; with --kind or --request-id they are those of every
authority rule that judges that change, as one union. --kind means part 1 or the
account-wide chain.

Why it exists: a client must declare exactly the approvers an amount requires,
because the declaration IS the inbox scoping. The wallet that generated the rule
knows them; a fresh CLI on another machine, or a recovered key, does not — and
guessing means over-declaring, which is the over-notification this feature exists
to avoid.

An account holds up to `MAX_POLICY_PARTS` policy parts. On the default path
`parts` lists each registered part with its own `clause_sha256`, `slots` and
`unreadable`; `slots` is their union, and a slot that two parts give to different
accounts is left out of it and listed in `slot_conflicts`.

`clause_sha256` (default path, no `--kind`/`--request-id`) is the lowercase
64-hex SHA-256 of the UTF-8 bytes of the part bodies in ascending part order,
joined by a newline (one part: just its body). Each body is the exact `o5` clause
string stored in the registry — the `clause_body_v1` output that `validate_o5_clause_routing`
returns as `o5_clause_body` and block apply registers verbatim without
re-parsing — or `null` when `has_clause` is false (including after revocation
with the neutral clause). `clause_body_v1` normalises a submitted unit by:
- stripping `#` comments to end-of-line while preserving `#b`/`#x` literals;
- dropping `tau ` / `#tau ` directive lines;
- joining non-empty lines and collapsing every whitespace run (`\\s+`) to one
  ASCII space;
- stripping trailing `.` characters and unwrapping the single outer
  `always ( <body> )`, then trimming outer whitespace from `<body>`;
- preserving inner parentheses, operators, literal casing and typing
  annotations (such as `:bv[24]` and `:bv[384]`) verbatim.
"""
import hashlib
import re
from typing import Optional

import api_response
import tau_defs
from consensus.approvals import ApprovalShapeError, _normalize_pubkey

_CMD = "getapprovalslots"

# Deliberately narrow: an approval slot compared for equality against a literal
# 96-hex pubkey, at the frozen width. Anything else is not something this can
# claim to understand.
_SLOT_PAIR_RE = re.compile(
    r"\bi(\d+)\s*\[\s*t\s*\]\s*:\s*bv\s*\[\s*%d\s*\]\s*=\s*\{\s*#x([0-9a-fA-F]{96})\s*\}"
    % tau_defs.APPROVAL_SLOT_BV_WIDTH
)


def _clause_sha256(clause_body: Optional[str]) -> Optional[str]:
    """Lowercase hex SHA-256 of the stored UTF-8 clause body, or None."""
    if clause_body is None:
        return None
    return hashlib.sha256(clause_body.encode("utf-8")).hexdigest()


def extract_slot_approvers(clause_body: str) -> dict:
    """slot index -> approver pubkey, for the pairs this can read confidently."""
    from consensus.rule_offers import strip_clause_comments

    slots = set(tau_defs.approval_slot_indices())
    found = {}
    for match in _SLOT_PAIR_RE.finditer(strip_clause_comments(clause_body or "")):
        idx = int(match.group(1))
        if idx in slots:
            found.setdefault(idx, match.group(2).lower())
    return dict(sorted(found.items()))


def _authority_rules(tip, address: str) -> list:
    rules = []
    for level in range(1, tau_defs.MAX_AUTHORITY_LEVELS + 1):
        body = tip.clause_for(address, tau_defs.authority_index(level))
        if not body:
            break
        rules.append({"level": level, "body": body})
    return rules


def _kind_slots(tip, address: str, kind: int, part: int):
    """Union of the slots of every rule that judges the change. A slot two judges
    give to different keys is left out: one request cannot satisfy both."""
    from consensus import sender_policy

    choice = sender_policy.rule_change_judges(tip.clause_for, address, kind, part)
    if choice.status == sender_policy.JUDGE_INVALID:
        return api_response.error_response(_CMD, choice.reason, "INVALID_PARAMS")
    given: dict = {}
    unreadable = False
    for judge in choice.judges:
        judge_slots = extract_slot_approvers(judge.body)
        unreadable = unreadable or not judge_slots
        for slot, pubkey in judge_slots.items():
            given.setdefault(slot, set()).add(pubkey)
    slots = {s: next(iter(keys)) for s, keys in sorted(given.items()) if len(keys) == 1}
    return api_response.success_response(_CMD, {
        "address": address,
        "advisory": True,
        "kind": kind,
        "judge_status": choice.status,
        "judge_level": choice.judges[0].level if choice.judges else None,
        "slots": {str(k): v for k, v in slots.items()},
        "unreadable": unreadable,
        "note": (
            "Advisory: slots of the rules that judge this change, read by "
            "pattern, never consensus-binding."
        ),
    })


def execute(raw_command: str, container):
    parts = raw_command.split()
    usage = f"Usage: {_CMD} <address> [--kind K | --request-id R]"
    if len(parts) < 2:
        return api_response.error_response(_CMD, usage, "INVALID_PARAMS")
    try:
        address = _normalize_pubkey(parts[1])
    except ApprovalShapeError as exc:
        return api_response.error_response(_CMD, str(exc), "INVALID_PARAMS")

    flag = parts[2] if len(parts) > 2 else None
    value = parts[3] if len(parts) > 3 else None
    if flag is not None and (flag not in ("--kind", "--request-id")
                             or value is None or len(parts) > 4):
        return api_response.error_response(_CMD, usage, "INVALID_PARAMS")

    from consensus.facade import TipAdmissionView

    tip = TipAdmissionView()
    if not tip.approval_slots_active:
        return api_response.error_response(
            _CMD, "Co-signature approvals are not active on this chain.",
            "FEATURE_INACTIVE",
        )

    if flag == "--kind":
        try:
            kind = int(value)
        except ValueError:
            return api_response.error_response(
                _CMD, "kind must be an integer.", "INVALID_PARAMS")
        if not tau_defs.RULE_CHANGE_KIND_SET_POLICY <= kind <= tau_defs.RULE_CHANGE_KIND_MAX:
            return api_response.error_response(
                _CMD, f"kind must be 1 to {tau_defs.RULE_CHANGE_KIND_MAX}.",
                "INVALID_PARAMS")
        part = (tau_defs.DEFAULT_POLICY_PART if tau_defs.kind_target(kind)[0] == 0
                else tau_defs.ACCOUNT_CHAIN)
        return _kind_slots(tip, address, kind, part)

    if flag == "--request-id":
        row = tip.get_rule_change_request(value)
        if not row:
            return api_response.error_response(
                _CMD, f"Unknown rule-change request {value}.", "INVALID_PARAMS")
        if str(row["sender_pubkey"]).lower() != address:
            return api_response.error_response(
                _CMD, "The request belongs to a different sender.", "INVALID_PARAMS")
        return _kind_slots(tip, address, int(row["kind"]), int(row["part"]))

    from consensus import sender_policy

    registered = sender_policy.policy_parts(tip.clause_for, address)
    parts_data = []
    given = {}
    for part, body in registered:
        part_slots = extract_slot_approvers(body)
        parts_data.append({
            "part": part,
            "clause_sha256": _clause_sha256(body),
            "slots": {str(k): v for k, v in part_slots.items()},
            "unreadable": not part_slots,
        })
        for slot, pubkey in part_slots.items():
            given.setdefault(slot, {})[str(part)] = pubkey
    slots = {s: next(iter(by.values())) for s, by in sorted(given.items())
             if len(set(by.values())) == 1}
    slot_conflicts = [
        {"slot": s, "approvers": by} for s, by in sorted(given.items())
        if len(set(by.values())) > 1
    ]
    has_clause = bool(registered)

    return api_response.success_response(_CMD, {
        "address": address,
        "advisory": True,
        "has_clause": has_clause,
        "clause_sha256": _clause_sha256("\n".join(b for _, b in registered))
        if has_clause else None,
        "parts": parts_data,
        "slots": {str(k): v for k, v in slots.items()},
        "slot_conflicts": slot_conflicts,
        "unreadable": has_clause and not given,
        "authority_rules": _authority_rules(tip, address),
        "note": (
            "Advisory: read from the clause text by pattern, never "
            "consensus-binding. An empty map means the clause shape could not be "
            "read confidently; declare approvers explicitly. "
            "clause_sha256 is the lowercase hex SHA-256 of the UTF-8 bytes of "
            "the stored clause_body_v1 string (comments and tau directives "
            "stripped, whitespace collapsed to single spaces, outer "
            "`always ( ... ).` wrapper and trailing period removed, typing "
            "annotations and inner tokens preserved verbatim), or null when "
            "has_clause is false. With several policy parts it is the SHA-256 "
            "of the part bodies in ascending part order, joined by a newline. "
            "slot_conflicts lists slots that two parts give to different "
            "accounts; they are left out of slots, so declare their approvers "
            "explicitly."
        ),
    })
