"""Which approvers does THIS transfer actually need? Advisory, node-local.

Takes a COMPLETE request draft, not just an amount: a policy clause may
legitimately depend on i2 (balance), i4 (recipient), i5 (the clock) and the
sender's custom inputs, so an amount-only probe would answer a different question
than the one asked at execution.

Enumerates the subsets of the candidate slots and returns the smallest that makes
o5 allow. NOT a greedy probe: greedy is only minimal for a clause that is
monotone in approvals, and "the all-slots probe blocks, therefore no subset
works" is simply false for one that is not. Subsets are capped, and above the cap
this reports `unavailable` rather than a wrong answer.
"""
import itertools
import json

import api_response
import tau_admission
import tau_defs
import tau_manager
from consensus.approvals import (
    MAX_PREVIEW_SLOTS,
    ApprovalShapeError,
    _normalize_index_map,
    _normalize_pubkey,
    normalize_request_custom_inputs,
    request_custom_inputs_error,
)
from consensus import sender_policy, step_inputs

_CMD = "getapprovalpreview"


def _o5_allows(outputs):
    o5 = outputs.get(tau_defs.USER_POLICY_STREAM_INDEX)
    # Same semantics as the transfer path: absent allows, BLOCK blocks,
    # unparseable fails closed.
    return not (o5 is not None
                and tau_manager.parse_tau_output(o5) == tau_defs.USER_POLICY_BLOCK_VALUE)


def _own_clause_allows(parts, inputs):
    """False when any of the sender's registered policy parts blocks these inputs."""
    from tau_speculation import SpeculationError, WorkerLost, WorkerTimeout

    try:
        blocked, _detail = sender_policy.policy_blocks(
            parts, inputs, pool="admission",
            timeout=tau_admission.default_budget(),
        )
    except WorkerTimeout as exc:
        raise tau_admission.AdmissionTimeout(str(exc)) from exc
    except (WorkerLost, SpeculationError) as exc:
        raise tau_admission.AdmissionUnavailable(str(exc)) from exc
    return not blocked


def _step(inputs, parts=None):
    # The in-process interpreter holds no user rules under worker-backed authority.
    if tau_admission.enabled():
        raise RuntimeError("the in-process interpreter cannot answer under authority")
    return _o5_allows(tau_manager.communicate_with_tau_multi(
        input_stream_values=inputs, apply_rules_update=False,
    )) and _own_clause_allows(parts or [], inputs)


def _enumerate(slots, inputs_for, candidates, step):
    """Probe subsets by increasing size until one allows; `step` -> allows.

    `inputs_for` builds the whole step map from the slot values of one subset.
    """
    results = []
    for size in range(0, len(slots) + 1):
        for subset in itertools.combinations(slots, size):
            slot_values = {idx: "0" for idx in tau_defs.approval_slot_indices()}
            for idx in subset:
                # WRAPPED, exactly as i3/i4/i12. tau_shrink interns the
                # bv[384] pubkey literals in a clause down to bv[8] ids and
                # recognises a value to intern by this shape; bare hex skips
                # interning and overflows the interned slot stream
                # ("bit-vector size 8 too small to hold value ...").
                slot_values[idx] = step_inputs.slot_literal(candidates[idx])
            results.append((list(subset), step(inputs_for(slot_values))))
        if any(allows for _s, allows in results):
            # Smallest cardinality that works; ties break on lowest slot
            # index because `combinations` yields them in that order.
            break
    return results


def _change_blocked(clause_for, sender, kind, timestamp, part, voted):
    """True when the judging rule blocks; worker failures map to the admission errors."""
    from tau_speculation import SpeculationError, WorkerLost, WorkerTimeout

    try:
        blocked, _detail = sender_policy.rule_change_blocked(
            clause_for, sender, kind, timestamp, part=part,
            pool="admission", timeout=tau_admission.default_budget(), voted=voted,
        )
    except WorkerTimeout as exc:
        raise tau_admission.AdmissionTimeout(str(exc)) from exc
    except (WorkerLost, SpeculationError) as exc:
        raise tau_admission.AdmissionUnavailable(str(exc)) from exc
    return blocked


def _rule_change_screen(request, tip, error=None):
    from consensus import admission
    from consensus.rule_offers import clause_body_v1

    if not error:
        if request.kind == tau_defs.RULE_CHANGE_KIND_SET_POLICY:
            error = admission._screen_clause_domains(request.body)
        elif tau_defs.is_authority_set_kind(request.kind):
            error = admission._screen_guard_domains(request.body)
        elif request.kind == tau_defs.RULE_CHANGE_KIND_ACCEPT_OFFER:
            error = admission._screen_clause_domains(clause_body_v1(request.rule_text))
    return {"ok": not error, "error": error or None}


def _new_body_conflicts(tip, request, level) -> list:
    """Conflicts between a new authority rule and the rules that will judge with it."""
    from commands.getapprovalslots import extract_slot_approvers, pair_conflicts

    if request.part != tau_defs.ACCOUNT_CHAIN:
        others = [(tau_defs.ACCOUNT_CHAIN, 1)]
    elif level == 1:
        others = [(chain, above)
                  for chain in range(1, tau_defs.MAX_POLICY_PARTS + 1)
                  for above in range(1, sender_policy.authority_top(
                      tip.clause_for, request.sender_pubkey, chain) + 1)]
    else:
        others = []
    mine = extract_slot_approvers(request.body)
    conflicts = []
    for chain, above in others:
        body = tip.clause_for(
            request.sender_pubkey, tau_defs.authority_index(above, chain))
        if body:
            conflicts += pair_conflicts(
                sender_policy.rule_name(request.part, level), mine,
                sender_policy.rule_name(chain, above), extract_slot_approvers(body))
    return conflicts


def _conflict_warning(conflict: dict) -> str:
    if "slot" in conflict:
        first, second = conflict["approvers"]
        what = f"Slot i{conflict['slot']} holds one key in {first} and another in {second}"
    else:
        (first, mine), (second, theirs) = conflict["slots"].items()
        what = (f"Key {conflict['approver'][:16]}... sits in slot i{mine} of {first} "
                f"and slot i{theirs} of {second}")
    return f"{what}: approvals may never be able to release such a change."


def _warnings(tip, request, level, conflicts) -> list:
    out = []
    if request.escape == tau_defs.ESCAPE_NEVER:
        rule = sender_policy.rule_name(request.part, level)
        out.append(
            f"This request sets the delay of {rule} to never: if the approvers "
            "needed to change it are lost, nobody can change it.")
    out += [_conflict_warning(c) for c in conflicts]
    sender = request.sender_pubkey
    if (tau_defs.is_authority_set_kind(request.kind)
            and request.part != tau_defs.ACCOUNT_CHAIN
            and not tip.clause_for(sender, tau_defs.authority_index(1))
            and len(sender_policy.policy_parts(tip.clause_for, sender))
            < tau_defs.MAX_POLICY_PARTS):
        out.append(
            "No account-wide R1 guards this account and some policy parts are "
            "empty: whoever holds your key can fill an empty part after "
            f"{tau_defs.RULE_CHANGE_DELAY_BLOCKS} blocks unless you cancel the request.")
    return out


def _execute_rule_change(draft):
    from commands.getapprovalrequests import KIND_NAMES, delay_value
    from consensus.approvals import (
        TX_TYPE_RULE_CHANGE_REQUEST,
        parse_rule_change_request_checked,
    )
    from consensus.facade import TipAdmissionView

    tx = {
        "tx_type": TX_TYPE_RULE_CHANGE_REQUEST,
        "sender_pubkey": draft.get("sender_pubkey") or draft.get("sender"),
        "sequence_number": 0,
        "expire_at_height": 0,
        "kind": draft.get("kind"),
        "rule_text": draft.get("rule_text", ""),
        "offer_id": draft.get("offer_id", ""),
        "approvers": draft.get("approvers") or {},
    }
    for name in ("part", "chain", "escape_blocks"):
        if name in draft:
            tx[name] = draft[name]
    probe = draft.get("probe", True)
    if not isinstance(probe, bool):
        return api_response.error_response(
            _CMD, "probe must be true or false.", "INVALID_PARAMS")
    request, why = parse_rule_change_request_checked(tx)
    if request is None:
        return api_response.error_response(_CMD, why, "INVALID_PARAMS")

    tip = TipAdmissionView()
    if request.approvers and not tip.approval_slots_active:
        return api_response.error_response(
            _CMD, "Co-signature approvals are not active on this chain.",
            "FEATURE_INACTIVE",
        )

    candidates = dict(request.approvers)
    if probe and len(candidates) > MAX_PREVIEW_SLOTS:
        return api_response.success_response(_CMD, {
            "advisory": True,
            "available": False,
            "reason": (
                f"{len(candidates)} candidate slots exceeds the {MAX_PREVIEW_SLOTS} "
                f"this can enumerate ({2 ** MAX_PREVIEW_SLOTS} subsets); declare "
                f"approvers explicitly rather than trusting a partial search."
            ),
        })
    bad_slot = next((s for s in sorted(candidates)
                     if s not in tau_defs.approval_slot_indices()), None)
    if bad_slot is not None:
        return api_response.error_response(
            _CMD, f"i{bad_slot} is not an approval slot.", "INVALID_PARAMS"
        )

    from commands.getapprovalslots import extract_slot_approvers, judge_views
    from consensus import admission

    choice = sender_policy.rule_change_judges(
        tip.clause_for, request.sender_pubkey, request.kind, request.part)
    target_level = tau_defs.kind_target(request.kind)[0]
    delay = sender_policy.escape_delay(
        tip.clause_for, request.sender_pubkey, request.kind, request.part)
    eligible = delay is not None
    precondition = admission._rule_change_precondition_error(request, tip)
    judges, slots, conflicts = judge_views(choice.judges)
    new_conflicts = (_new_body_conflicts(tip, request, target_level)
                     if tau_defs.is_authority_set_kind(request.kind) else [])
    data = {
        "request_type": "rule_change",
        "advisory": True,
        "available": True,
        "kind": request.kind,
        "kind_name": KIND_NAMES.get(request.kind, "unknown"),
        "part": request.part if target_level == 0 else None,
        "chain": request.part if target_level else None,
        "target_level": target_level,
        "judge_status": choice.status,
        "judges": judges,
        "slots": slots,
        "slot_conflicts": conflicts,
        "new_body_slot_conflicts": new_conflicts,
        "warnings": _warnings(tip, request, target_level, conflicts + new_conflicts),
        "escape_blocks": delay_value(request.escape),
        "escape_eligible": eligible,
        "escape_delay_blocks": delay,
        "escape_height": tip.next_block_height + delay if eligible else None,
        "screen": _rule_change_screen(request, tip, precondition),
    }
    if tau_defs.is_authority_set_kind(request.kind):
        # Requirements for FUTURE changes at that level, not this request's approvers.
        data["new_body_slots"] = {
            str(k): v for k, v in extract_slot_approvers(request.body).items()}
        data["new_body_slots_note"] = (
            f"Slots the new R{target_level} body reads: the approvals future "
            f"changes at that level will need."
        )
    if not probe:
        data.update(dict.fromkeys(
            ("executes_immediately", "required_slots", "required_approvers",
             "allowing_subsets", "satisfiable")), probes=0)
        return api_response.success_response(_CMD, data)
    if precondition:
        data.update({
            "executes_immediately": False,
            "required_slots": None,
            "required_approvers": None,
            "allowing_subsets": [],
            "satisfiable": False,
            "probes": 0,
        })
        return api_response.success_response(_CMD, data)
    if choice.status == sender_policy.JUDGE_WAIT:
        data.update({
            "executes_immediately": False,
            "required_slots": None,
            "required_approvers": None,
            "allowing_subsets": [],
            "satisfiable": False,
            "probes": 0,
        })
        return api_response.success_response(_CMD, data)
    if choice.status == sender_policy.JUDGE_NONE:
        data.update({
            "executes_immediately": True,
            "required_slots": [],
            "required_approvers": {},
            "allowing_subsets": [[]],
            "satisfiable": True,
            "probes": 0,
        })
        return api_response.success_response(_CMD, data)

    timestamp = tip.next_block_timestamp
    slots = sorted(candidates)
    probes = 0
    allowing = []
    try:
        for size in range(0, len(slots) + 1):
            for subset in itertools.combinations(slots, size):
                probes += 1
                voted = {idx: candidates[idx] for idx in subset}
                if not _change_blocked(tip.clause_for, request.sender_pubkey,
                                       request.kind, timestamp, request.part, voted):
                    allowing.append(list(subset))
            if allowing:
                break
    except tau_admission.AdmissionUnavailable as exc:
        return api_response.success_response(_CMD, {
            "advisory": True,
            "available": False,
            "reason": f"the approval preview could not be evaluated: {exc}",
        })
    except Exception as exc:
        return api_response.error_response(
            _CMD, f"Evaluation failed: {exc}", "TAU_ERROR"
        )

    minimal = allowing[0] if allowing else None
    data.update({
        "executes_immediately": minimal == [],
        "required_slots": minimal,
        "required_approvers": ({str(i): candidates[i] for i in minimal}
                              if minimal is not None else None),
        "allowing_subsets": allowing,
        "satisfiable": minimal is not None,
        "probes": probes,
    })
    return api_response.success_response(_CMD, data)


def execute(raw_command: str, container):
    parts = raw_command.split(None, 1)
    if len(parts) < 2:
        return api_response.error_response(
            _CMD, f"Usage: {_CMD} <json_draft>", "INVALID_PARAMS"
        )
    text = parts[1].strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1]
    try:
        draft = json.loads(text)
    except Exception as exc:
        return api_response.error_response(_CMD, f"Invalid JSON: {exc}", "PARSE_ERROR")
    if not isinstance(draft, dict):
        return api_response.error_response(
            _CMD, "Draft must be a JSON object.", "INVALID_PARAMS"
        )

    if draft.get("request_type") == "rule_change" or "kind" in draft:
        return _execute_rule_change(draft)

    try:
        sender = _normalize_pubkey(draft.get("sender_pubkey"))
        recipient = _normalize_pubkey(draft.get("recipient_pubkey"))
        amount = int(draft.get("amount"))
        candidates = {idx: _normalize_pubkey(pk) for idx, pk in
                      _normalize_index_map(draft.get("approvers"), "approvers").items()}
        customs = normalize_request_custom_inputs(draft.get("custom_inputs"))
    except (ApprovalShapeError, TypeError, ValueError) as exc:
        return api_response.error_response(_CMD, str(exc), "INVALID_PARAMS")

    from consensus.facade import TipAdmissionView

    tip = TipAdmissionView()
    if not tip.approval_slots_active:
        return api_response.error_response(
            _CMD, "Co-signature approvals are not active on this chain.",
            "FEATURE_INACTIVE",
        )

    customs_error = request_custom_inputs_error(customs)
    if customs_error:
        return api_response.error_response(_CMD, customs_error, "INVALID_PARAMS")

    if len(candidates) > MAX_PREVIEW_SLOTS:
        return api_response.success_response(_CMD, {
            "advisory": True,
            "available": False,
            "reason": (
                f"{len(candidates)} candidate slots exceeds the {MAX_PREVIEW_SLOTS} "
                f"this can enumerate ({2 ** MAX_PREVIEW_SLOTS} subsets); declare "
                f"approvers explicitly rather than trusting a partial search."
            ),
        })

    if not tau_manager.tau_ready.is_set():
        return api_response.error_response(
            _CMD, "Tau engine is not ready.", "TAU_UNAVAILABLE"
        )

    # The same input map an ordinary transfer would be judged on.
    import time as _time
    from commands.sendtx import _admission_i2

    # i5 is advisory here exactly as it is at admission: this is a preview, and
    # apply is authoritative. One clock read, so each subset gets the same i5.
    balance = _admission_i2(sender)
    timestamp = int(_time.time())

    def inputs_for(slot_values):
        return step_inputs.transfer_inputs(
            amount, balance, sender, recipient, signer=sender, customs=customs,
            slots=slot_values, timestamp=timestamp,
        )

    slots = sorted(candidates)
    parts = sender_policy.policy_parts(tip.clause_for, sender)
    if tau_admission.enabled():
        # The in-process interpreter holds consensus rules only; the user's o5
        # policy lives in the authority, so the probe runs in a context of its own.
        try:
            with tau_admission.open_context(label="approval_preview") as ctx:
                results = _enumerate(
                    slots, inputs_for, candidates,
                    lambda inputs: (_o5_allows(ctx.step(inputs))
                                    and _own_clause_allows(parts, inputs)),
                )
        except (tau_admission.AdmissionUnavailable, tau_admission.StepRefused) as exc:
            return api_response.success_response(_CMD, {
                "advisory": True,
                "available": False,
                "reason": f"the approval preview could not be evaluated: {exc}",
            })
        except Exception as exc:
            return api_response.error_response(
                _CMD, f"Evaluation failed: {exc}", "TAU_ERROR"
            )
    else:
        # Hold the engine lock for the WHOLE probe so no other evaluation
        # interleaves and re-types a stream between subsets.
        try:
            with tau_manager.tau_comm_lock:
                results = _enumerate(
                    slots, inputs_for, candidates, lambda inputs: _step(inputs, parts)
                )
        except Exception as exc:
            return api_response.error_response(
                _CMD, f"Evaluation failed: {exc}", "TAU_ERROR"
            )

    minimal = next((s for s, allows in results if allows), None)
    all_slots_allows = any(allows for s, allows in results if len(s) == len(slots))

    return api_response.success_response(_CMD, {
        "advisory": True,
        "available": True,
        "required_slots": minimal,
        "required_approvers": ({str(i): candidates[i] for i in minimal}
                              if minimal is not None else None),
        "needs_no_approval": minimal == [],
        "satisfiable": minimal is not None,
        "probes": len(results),
        "note": (
            "Advisory. Subsets are enumerated, not searched greedily, so this is "
            "minimal even for a clause that is not monotone in approvals. "
            "`satisfiable: false` means no subset of the candidates you offered "
            "makes your own policy allow this transfer."
        ) if minimal is not None or not all_slots_allows else None,
    })
