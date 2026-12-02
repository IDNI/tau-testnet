"""Which approver sits in which slot of an address's own policy clause.

ADVISORY and node-local. Policy and authority clause text is inspected only
here, and never consensus-binding: a shape the regex cannot read returns an
empty map and the client falls back to explicit flags. Without a flag the slots
are the o5 policy's; with --kind or --request-id they are those of the single
authority rule that judges that change.

Why it exists: a client must declare exactly the approvers an amount requires,
because the declaration IS the inbox scoping. The wallet that generated the rule
knows them; a fresh CLI on another machine, or a recovered key, does not — and
guessing means over-declaring, which is the over-notification this feature exists
to avoid.
"""
import re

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


def _kind_slots(tip, address: str, kind: int):
    """Slots of the one authority rule that judges `kind`; never merged across levels."""
    from consensus import sender_policy

    choice = sender_policy.rule_change_judge(tip.clause_for, address, kind)
    if choice.status == sender_policy.JUDGE_INVALID:
        return api_response.error_response(_CMD, choice.reason, "INVALID_PARAMS")
    slots = extract_slot_approvers(choice.body) if choice.body else {}
    return api_response.success_response(_CMD, {
        "address": address,
        "advisory": True,
        "kind": kind,
        "judge_status": choice.status,
        "judge_level": choice.level if choice.status == sender_policy.JUDGE_PRESENT else None,
        "slots": {str(k): v for k, v in slots.items()},
        "unreadable": choice.status == sender_policy.JUDGE_PRESENT and not slots,
        "note": (
            "Advisory: slots of the rule that judges this change, read by "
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
        return _kind_slots(tip, address, kind)

    if flag == "--request-id":
        row = tip.get_rule_change_request(value)
        if not row:
            return api_response.error_response(
                _CMD, f"Unknown rule-change request {value}.", "INVALID_PARAMS")
        if str(row["sender_pubkey"]).lower() != address:
            return api_response.error_response(
                _CMD, "The request belongs to a different sender.", "INVALID_PARAMS")
        return _kind_slots(tip, address, int(row["kind"]))

    clause = tip.clause_for(address, tau_defs.USER_POLICY_STREAM_INDEX)
    slots = extract_slot_approvers(clause) if clause else {}

    return api_response.success_response(_CMD, {
        "address": address,
        "advisory": True,
        "has_clause": clause is not None,
        "slots": {str(k): v for k, v in slots.items()},
        "unreadable": clause is not None and not slots,
        "authority_rules": _authority_rules(tip, address),
        "note": (
            "Advisory: read from the clause text by pattern, never "
            "consensus-binding. An empty map means the clause shape could not be "
            "read confidently; declare approvers explicitly."
        ),
    })
