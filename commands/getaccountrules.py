"""Account clauses and effective shared rules at a committed block."""

import hashlib

import api_response
import tau_defs
from consensus import rule_effects
from consensus.rule_offers import RuleOfferShapeError, normalize_acceptor_pubkey


_CMD = "getaccountrules"
_USAGE = "Usage: getaccountrules <address> [--at-block <block_hash>] [--rule-tx <tx_hash>]"
_ERRORS = {
    "BLOCK_UNKNOWN": "Unknown block hash.",
    "BLOCK_NOT_CANONICAL": "The block is outside the selected chain.",
    "VIEW_UNAVAILABLE": "Rule history is unavailable at this block.",
}


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) not in (2, 4, 6):
        return api_response.error_response(_CMD, _USAGE, "INVALID_PARAMS")
    try:
        address = normalize_acceptor_pubkey(parts[1])
    except RuleOfferShapeError as exc:
        return api_response.error_response(_CMD, str(exc), "INVALID_PARAMS")

    flags = {}
    for flag, value in zip(parts[2::2], parts[3::2]):
        if flag not in ("--at-block", "--rule-tx") or flag in flags:
            return api_response.error_response(_CMD, _USAGE, "INVALID_PARAMS")
        value = value.lower()
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            return api_response.error_response(_CMD, f"{flag} requires a 64-digit hex hash.", "INVALID_PARAMS")
        flags[flag] = value

    rule_tx = flags.get("--rule-tx")
    data = container.db.get_account_rule_view(address, flags.get("--at-block"), rule_tx)
    if "error" in data:
        code = data["error"]
        return api_response.error_response(_CMD, _ERRORS[code], code)

    clauses = data["clauses"]
    data["policy"] = next((clause for clause in clauses
                           if clause["stream"] == tau_defs.USER_POLICY_STREAM_INDEX), None)
    data["authority_rules"] = [
        {"level": tau_defs.authority_level(clause["stream"]), **clause}
        for clause in clauses if tau_defs.is_authority_index(clause["stream"])
    ]
    submission = data.pop("submission")
    if rule_tx:
        data["rule"] = _rule_result(rule_tx, submission, data)
        if not container.db.get_canonical_confirmation(data["block_hash"], data["block_number"])[0]:
            code = "BLOCK_NOT_CANONICAL"
            return api_response.error_response(_CMD, _ERRORS[code], code)
    return api_response.success_response(_CMD, data)


def _rule_result(tx_hash, submission, view):
    if submission is None:
        return {"tx_hash": tx_hash, "effect": {"status": "unavailable"}}
    outcome = submission["outcome"]
    spec = view["shared_spec"]
    comparable = (
        submission["effective_spec"] and spec["text"]
        and submission["native_build"] and submission["native_build"] == spec["native_build"]
        and submission["plan_id"] and submission["plan_id"] == spec["representation_plan"]
    )
    if outcome["status"] in ("rejected", "skipped"):
        effect = {"status": outcome["status"]}
    elif outcome.get("kind") == "account_policy":
        policy = view["policy"]
        if policy is None:
            status = "revoked" if outcome.get("effect") == "revoked" else "no_current_policy"
        elif hashlib.sha256(policy["body"].encode("utf-8")).hexdigest() == outcome.get("clause_sha256"):
            status = "matches_current_policy"
        else:
            status = "replaced"
        effect = {"status": status}
    elif outcome.get("kind") == "shared_revision" and comparable:
        effect = rule_effects.classify(submission["rule"], submission["effective_spec"], spec["text"])
    else:
        effect = {"status": "unresolved"}
    return {"tx_hash": tx_hash, "applied_at": submission["block_hash"],
            "position": submission["position"], "outcome": outcome, "effect": effect}
