import hashlib
import json
import logging
import os
import time


import config
import chain_state
import db
import tau_admission
import tau_defs
import tau_manager
from tau_manager import parse_tau_output
import utils
from errors import TauCommunicationError
from consensus import fees, recipient_policy, sender_policy
from consensus.fees import FeeRuleError
from consensus.lanes import classify_lane
from consensus.tx_checks import check_transfer, validate_bls_pubkey
from consensus.tx_signing import signing_message_bytes, verify_tx_signature
from consensus.rule_offers import (
    TX_TYPE_RULE_OFFER,
    TX_TYPE_RULE_OFFER_ACCEPT,
    TX_TYPE_RULE_OFFER_REJECT,
    RULE_OFFER_TX_TYPES,
)
from consensus.retractable import TX_TYPE_RETRACT_TRANSFER, TX_TYPE_RETRACTABLE_TRANSFER, RETRACTABLE_TX_TYPES
from consensus.retractable import (
    KIND_TIME, MAX_RELEASE_WINDOW_BLOCKS, MAX_RELEASE_WINDOW_SECONDS,
)
from consensus.approvals import (
    APPROVAL_TX_TYPES,
    approval_slots_active,
    RULE_CHANGE_TX_TYPES,
    TX_TYPE_APPROVAL_REQUEST,
    TX_TYPE_RULE_CHANGE_REQUEST,
    TX_TYPE_TRANSFER_VOTE,
)

# Every transaction type the node will admit. Governance types are fee-exempt
# so validators never need funds to govern; the rule-sharing types are
# user-initiated and expensive, so they pay like a user_tx does.
KNOWN_TX_TYPES = frozenset(
    {"user_tx", "consensus_rule_update", "consensus_rule_vote"}
    | set(RULE_OFFER_TX_TYPES)
    | set(APPROVAL_TX_TYPES)
    | set(RULE_CHANGE_TX_TYPES)
    | set(RETRACTABLE_TX_TYPES)
)
# `approval_request` pays: it parks a transfer and is the ONLY charge for it, so
# execution later is free and there is no second fee to drift. `transfer_vote` is
# exempt like a governance vote -- approver bots would otherwise all need funding
# and a fee strategy, and the vote is bounded by the request's declared approver
# set instead.
FEE_BEARING_TX_TYPES = frozenset(
    {"user_tx", TX_TYPE_APPROVAL_REQUEST, TX_TYPE_RETRACTABLE_TRANSFER,
     TX_TYPE_RULE_CHANGE_REQUEST}
    | set(RULE_OFFER_TX_TYPES)
)
from db import add_mempool_tx
from network import bus as network_bus
import api_response
from rate_limit import KeyedBuckets


logger = logging.getLogger(__name__)

# The connection limiter does not stop one key that opens a new connection for
# each estimate. The bucket holds seconds of slot time, so one key holds the
# estimate slot for at most about a quarter of the time on any chain length.
_ESTIMATE_SLOT_SECONDS_PER_SEC = 0.25
_ESTIMATE_SLOT_SECONDS_BURST = 0.5
_ESTIMATE_MAX_KEYS = 4096
_estimate_buckets = KeyedBuckets(_ESTIMATE_SLOT_SECONDS_BURST,
                                 _ESTIMATE_SLOT_SECONDS_PER_SEC, _ESTIMATE_MAX_KEYS)


def reset_estimate_limits() -> None:
    _estimate_buckets.clear()


def _qt_ok(tx_hash: str, message: str = "Transaction queued.", **extra) -> dict:
    out = {"ok": True, "tx_hash": tx_hash, "message": message}
    out.update(extra)
    return out


_PUBLIC_OK_KEYS = frozenset({"ok", "tx_hash", "message", "update_id"})
_PUBLIC_ERROR_KEYS = frozenset({"ok", "code", "message", "details"})


def public_result(result):
    """The keys of a queue_transaction result that leave this node.

    An allowlist, never dict(result): an internal key must not reach a client
    or a peer.
    """
    if not isinstance(result, dict):
        return result
    keys = _PUBLIC_OK_KEYS if result.get("ok") else _PUBLIC_ERROR_KEYS
    return {k: v for k, v in result.items() if k in keys}


def _qt_err(code: str, message: str, **details) -> dict:
    out = {"ok": False, "code": code, "message": message}
    if details:
        out["details"] = details
    return out

# Matches the width the shipped rules actually declare for i1/i2 (bv[24]), not
# the 64 the host used to check against — a value in between was accepted here
# and then truncated mod 2^24 inside Tau. See tau_defs.TRANSFER_VALUE_BV_WIDTH.
_MAX_TAU_BV_VALUE = tau_defs.MAX_TRANSFER_VALUE


def _estimate_busy(message: str = "Another fee estimate is running on this node; please retry.") -> dict:
    return _qt_err("ESTIMATE_BUSY", message)


def _admission_i2(address: str) -> str:
    """i2 (sender balance) for the admission-time Tau steps.

    The head balance, clamped to the width the rules declare. Mirrors
    consensus.engine's parent-snapshot `_parent_bal` so admission and apply feed
    the same shape; admission's value is an estimate (the tx may be included
    several blocks later), exactly like the advisory i5 timestamp.
    """
    try:
        value = int(chain_state.get_balance(address))
    except (TypeError, ValueError):
        value = 0
    return str(max(0, min(value, tau_defs.MAX_TRANSFER_VALUE)))


def _validate_tau_bv_range(value: int, name: str) -> None:
    if value < 0 or value > _MAX_TAU_BV_VALUE:
        raise ValueError(
            f"{name} exceeds Tau bitvector width {tau_defs.TRANSFER_VALUE_BV_WIDTH} "
            f"(max {_MAX_TAU_BV_VALUE})."
        )


def _canonicalize_transaction(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _compute_transaction_message_id(payload: dict) -> tuple[str, str]:
    # Keep mempool tx_hash aligned with block hashing (see block.compute_tx_hash).
    import block as block_module

    canonical = _canonicalize_transaction(payload)
    tx_hash = block_module.compute_tx_hash(payload)
    return tx_hash, canonical


def _parse_bitvector_string(bv_str: str) -> int:
    """Helper to parse a bitvector string from Tau's output (#b, #x, or decimal)."""
    bv_str = bv_str.strip()
    if bv_str.startswith('#b'):
        return int(bv_str[2:], 2)
    elif bv_str.startswith('#x'):
        return int(bv_str[2:], 16)
    else:
        return int(bv_str)


def _prepare_transfer_inputs(transfer_entry, sender_pubkey, sender_balance: int) -> dict:
    """Tau inputs for one transfer. Raises ValueError for a transfer that block apply refuses."""
    transfer_error = check_transfer(transfer_entry, sender_pubkey)
    if transfer_error:
        raise ValueError(transfer_error)
    from_addr_key, to_addr_key, amount_value = transfer_entry

    # i3/i4 now carry the FULL 384-bit pubkey (lowercase hex). The bv-shrink layer
    # interns equality-only address streams to a small bv automatically -- no
    # hand-rolled id interning here. (Rule 02 declares i3/i4 as bv[384].)
    from_addr_hex = from_addr_key.lower()
    to_addr_hex = to_addr_key.lower()

    amount = int(amount_value)
    _validate_tau_bv_range(amount, "Amount")

    if not isinstance(sender_balance, int) or sender_balance < 0:
        raise ValueError(f"Invalid sender balance: {sender_balance}")
    _validate_tau_bv_range(sender_balance, "Sender balance")

    return {
        'amount': amount,
        'balance': sender_balance,
        'from_addr': from_addr_hex,
        'to_addr': to_addr_hex,
    }


def _decode_single_transfer_output(output_bv_str: str, expected_amount_int: int) -> bool:
    """
    Tau emits the original transfer amount on success and 0 on failure.
    Uses unified parsing helper.
    """
    try:
        output_val = parse_tau_output(output_bv_str)
    except Exception as e:
        logger.warning("Error parsing Tau output '%s': %s", output_bv_str, e)
        return False

    if output_val == 0:
        logger.debug("Tau rejected transfer (output was 0).")
        return False

    # Accept either explicit amount echo OR generic success flag (1)
    if output_val == expected_amount_int or output_val == 1:
        logger.debug("Tau accepted transfer (output=%s).", output_val)
        return True

    logger.warning(
        "Unexpected Tau output value: '%s' (parsed as %s), expected %s or 1",
        output_bv_str,
        output_val,
        expected_amount_int,
    )
    return False


def _approval_slot_feed(tip_view) -> tuple:
    """Approval slot indices to feed, or empty while the feature is inactive.

    Feeding them only when active keeps a pre-activation node byte-identical:
    nothing references the slots, so nothing is fed, so no evaluation changes.
    """
    if not approval_slots_active(tip_view):
        return ()
    return tau_defs.approval_slot_indices()


def _parked_transfer_inputs(sender_pubkey: str, request: dict, tip_view,
                            admission_ts: int) -> dict:
    """Tau inputs of the step that prices an approval_request.

    Apply prices a parked transfer with its real transfer inputs, so admission
    feeds the same keys in the same order as the per-transfer step.
    """
    values = {
        1: str(request["amount"]),
        2: _admission_i2(sender_pubkey),
        3: "{ #x" + sender_pubkey + " }:bv[384]",
        4: "{ #x" + request["recipient_pubkey"] + " }:bv[384]",
        12: "{ #x" + sender_pubkey + " }:bv[384]",
    }
    for k, v in (request.get("custom_inputs") or {}).items():
        values[int(k)] = str(v)
    for slot in _approval_slot_feed(tip_view):
        values[slot] = "0"
    values[5] = str(admission_ts)
    return values


def _get_signing_message_bytes(payload: dict) -> bytes:
    """Canonical signing preimage. Kept as a module-level name because wallets,
    the CLI and a dozen tests import it from here; the implementation is
    `consensus.tx_signing.signing_message_bytes`, shared with block apply so the
    two paths cannot drift.
    """
    return signing_message_bytes(payload)


def _process_transfers_operation(transfers, sender_pubkey):
    """
    Process and validate transfers (operation "1").
    Returns (success, result_data, error_message).
    result_data contains the validated transfers and their prepared Tau inputs.
    """
    if not isinstance(transfers, list):
        return False, None, "Transfers (key '1') must be a list."
    
    if not transfers:
        return True, {"transfers": [], "tau_inputs": []}, None
    
    validated_transfers = []
    tau_inputs = []
    remaining_balances: dict[str, int] = {}
    
    logger.info("Processing %s transfers...", len(transfers))
    for i, transfer_entry in enumerate(transfers):
        logger.debug("Processing transfer #%s: %s", i + 1, transfer_entry)
        if sender_pubkey not in remaining_balances:
            remaining_balances[sender_pubkey] = chain_state.get_balance(sender_pubkey)
        available_balance = remaining_balances[sender_pubkey]
        logger.debug("Available balance for %s: %s", sender_pubkey, available_balance)
        try:
            transfer_input_dict = _prepare_transfer_inputs(
                transfer_entry, sender_pubkey, available_balance)
            logger.debug("Transfer input dictionary: %s", transfer_input_dict)
            # Store the full integer amount for post-validation balance updates
            amount_int = transfer_input_dict['amount']
            validated_transfers.append((sender_pubkey, transfer_entry[1], amount_int))
            tau_inputs.append(transfer_input_dict)
            remaining_balances[sender_pubkey] = max(available_balance - amount_int, 0)
        except ValueError as e:
            return False, None, f"Error processing transfer #{i+1}: {e}"
        except Exception as e:
            return False, None, f"Unexpected error during transfer #{i+1} processing: {e}"

    return True, {"transfers": validated_transfers, "tau_inputs": tau_inputs}, None




def _test_mode_was_requested() -> bool:
    """True only when test/mock mode was asked for, not when it was fallen back to.

    `tau_manager` flips `tau_test_mode` on when the native interface fails to
    build, so reading that flag alone would turn a broken production node into a
    node that silently stops validating.
    """
    import os as _os
    if str(_os.environ.get("TAU_FORCE_TEST", "")).strip() in ("1", "true", "True"):
        return True
    if str(_os.environ.get("TAU_ENV", "")).strip() == "test":
        return True
    try:
        import config as _config
        env = getattr(getattr(_config, "settings", None), "env", None)
        if env == "test":
            return True
    except Exception:
        pass
    return False


def _genesis_baseline():
    """The context a FIRST rule is validated against, when nothing has accumulated.

    An empty baseline used to skip the check entirely, which is precisely the
    wrapper regression of validating nothing when there is nothing to validate
    against: the first rule on a fresh chain is the one least likely to have been
    seen before.
    """
    import os as _os
    try:
        import chain_state
        prior = chain_state.get_rules_state()
        if prior and str(prior).strip():
            return str(prior)
    except Exception:
        pass
    try:
        here = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
        with open(_os.path.join(here, "genesis.tau")) as fh:
            router = fh.read().strip()
        return f"always ( {router} )." if router else None
    except Exception:
        return None


def _preflight_prepared_rule(rule_text: str):
    """Validate the PREPARED rule against the live runtime baseline.

    Returns an error envelope to return to the caller, or None to continue.

    Admission stays node-local policy here: this can only reject a transaction
    that apply would have refused anyway, turning "admitted, then silently never
    applied" into a reason at submit time. It never admits anything new, and an
    operational failure is never reported as a rule rejection.
    """
    try:
        import tau_manager
        import tau_preflight
    except Exception:  # pragma: no cover - import-time environment problem
        return None

    # Applicability is narrow on purpose. Only an EXPLICIT request for test mode
    # means "no native evaluator is expected here"; a production node that wanted
    # native and has none is operationally unavailable, not exempt. And an empty
    # baseline is not a reason to skip: the first rule on a fresh chain is exactly
    # the one nobody has validated yet. It is validated against the genesis
    # context instead.
    if _test_mode_was_requested():
        return None
    if getattr(tau_manager, "tau_direct_interface", None) is None:
        logger.warning("Rule preflight: native evaluator expected but unavailable")
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "Rule validation is temporarily unavailable; please resubmit.",
        )

    try:
        prepared = tau_manager._prepare_rule_for_tau(rule_text)
    except Exception as exc:
        # ShrinkTypeConflict and friends: this process cannot represent the rule.
        # Node-local, so reject with a distinct code rather than TX_REJECTED.
        logger.warning("Rule cannot be represented in this process: %s", exc)
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            f"This node cannot currently represent that rule: {exc}",
        )
    if prepared is None:
        return None

    # The interpreter's own composed spec -- deliberately the RUNTIME form, since
    # that is the representation the prepared rule has to be compatible with.
    baseline = tau_manager.last_known_tau_spec
    if not baseline:
        baseline = _genesis_baseline()
    if not baseline:
        logger.warning("Rule preflight: no baseline available to validate against")
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "Rule validation is temporarily unavailable; please resubmit.",
        )

    result = tau_preflight.preflight_rule(
        baseline,
        prepared.runtime_text,
        context=tau_preflight.capture_context(
            tau_manager.get_evaluator_state(), mapping_epoch=None
        ),
    )
    if result.verdict == tau_preflight.REJECT:
        logger.warning("Rule preflight rejected the prepared text: %s", result.detail)
        return _qt_err(
            "TX_REJECTED",
            f"Transaction rejected by Tau (rule preflight). {result.detail}",
        )
    if result.verdict == tau_preflight.UNAVAILABLE:
        # "Could not validate" is not "validated". It is also not "invalid rule":
        # the caller gets a distinct operational code and can resubmit, and the
        # author is not blamed for a worker that would not spawn or a diagnostic
        # capture that could not be read. Returning the previous successful-looking
        # verdict instead would let an unvalidated rule into the mempool while
        # reporting that it passed.
        logger.warning("Rule preflight unavailable: %s", result.detail)
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "Rule validation is temporarily unavailable; please resubmit.",
        )
    return None


def _admission_timestamp() -> int:
    """Advisory block timestamp for i5 at admission.

    Apply re-checks against the AUTHORITATIVE block timestamp, so this is a soft
    pre-check only: a tx may pass admission yet be rejected at inclusion near a
    time threshold (and vice versa).
    """
    from consensus.facade import TipAdmissionView

    return TipAdmissionView().next_block_timestamp


class _TauFacts:
    """What one request really ran, as opposed to what its mode allowed."""

    def __init__(self):
        self.tau_steps = 0
        self.fee_estimated = False


class _AdmissionTau:
    """Where ONE request's Tau steps run.

    With worker-backed authority: a context of this request's own, rebuilt from
    the committed journal and disposed of when the request returns. Nothing one
    submission feeds can become the history another is judged against, and no
    address this request mentions is interned into the committed mapping.

    Otherwise -- mock and unit-test configurations, where no native evaluator
    holds a history worth protecting -- the in-process path, unchanged.

    The context is opened lazily: a request that never reaches a Tau step never
    pays for a replay.
    """

    def __init__(self, *, candidate_rules=(), estimate=False, facts=None):
        import tau_admission
        self.isolated = tau_admission.enabled()
        self.budget = tau_admission.default_budget()
        self._candidates = tuple(c for c in candidate_rules if c)
        self._estimate = estimate
        self._context = None
        self.facts = facts if facts is not None else _TauFacts()

    def _ctx(self):
        if self._context is None:
            import tau_admission
            self._context = tau_admission.open_context(
                candidate_rules=self._candidates, budget=self.budget,
                label="estimate" if self._estimate else "admission",
                estimate=self._estimate,
            )
        return self._context

    def revise(self, rule_text: str) -> dict:
        receipt = self._ctx().revise(rule_text)
        self.facts.tau_steps += 1
        return receipt

    def step_multi(self, inputs: dict, *, source: str) -> dict:
        if not self.isolated:
            outputs = tau_manager.communicate_with_tau_multi(
                input_stream_values=inputs, source=source, apply_rules_update=False,
            )
            self.facts.tau_steps += 1
            return outputs
        import tau_admission
        try:
            outputs = self._ctx().step(inputs)
        except tau_admission.StepRefused:
            # The engine evaluated the step and refused it: Tau did run.
            self.facts.tau_steps += 1
            raise
        self.facts.tau_steps += 1
        return outputs

    def close(self) -> None:
        context, self._context = self._context, None
        if context is not None:
            context.dispose()


def _policy_call(call):
    """Run a policy-evaluator call, mapping its operational failures to the
    admission exceptions the request handler turns into ADMISSION_* codes."""
    from tau_speculation import SpeculationError, WorkerLost, WorkerTimeout

    try:
        return call()
    except WorkerTimeout as exc:
        raise tau_admission.AdmissionTimeout(str(exc)) from exc
    except (WorkerLost, SpeculationError) as exc:
        raise tau_admission.AdmissionUnavailable(str(exc)) from exc


def _sender_clause_blocks(tip_view, sender_pubkey, values, budget):
    """(blocked, detail) for the sender's own o5 clause on one transfer's inputs."""
    body = tip_view.clause_for(sender_pubkey, tau_defs.USER_POLICY_STREAM_INDEX)
    return _policy_call(lambda: sender_policy.clause_blocks(
        body, values, pool="admission", timeout=budget
    ))


def _receive_record(tx_type, admission_data, admission_ts, next_height):
    """The record the recipient's clause reads for the transfers of this
    transaction.

    A park's hold is counted from the same advisory block timestamp admission
    feeds on i5 and uses to refuse a park that could be mined at or after its
    release, or from the height of the next block for a height-based one; apply
    counts from the block's own timestamp and height. Both only get shorter by
    the time the park is mined, so a park admitted under a cap stays under it.
    """
    if tx_type != TX_TYPE_RETRACTABLE_TRANSFER:
        return recipient_policy.FINAL
    if int(admission_data["release_kind"]) == KIND_TIME:
        return recipient_policy.park_record(
            recipient_policy.SECONDS,
            int(admission_data["release_at"]) - int(admission_ts),
        )
    return recipient_policy.park_record(
        recipient_policy.BLOCKS,
        int(admission_data["release_at"]) - int(next_height),
    )


class _CapSearchOver(Exception):
    """The search for the recipient's bound used up its time."""


# condition -> (how a payment with it is described, the same for "none of it")
_CONDITION_WORDS = {
    recipient_policy.HOLD: ("held for", "that is held"),
    recipient_policy.RECALL: ("open to a recall by the sender for",
                              "the sender can take back"),
}
_CONDITION_NOUNS = {
    recipient_policy.HOLD: "hold",
    recipient_policy.RECALL: "recall window",
}


def _bound_refusal_text(condition, bounds, record):
    """(what the recipient accepts, what was asked) for a payment refused for
    its hold or its recall window."""
    phrase, none_of = _CONDITION_WORDS[condition]
    unit = record.unit
    asked_length = int(record.hold if condition == recipient_policy.HOLD else record.recall)
    name = "max_%s_" % condition
    own = bounds.get(name + unit)
    seconds = bounds.get(name + recipient_policy.SECONDS)
    asked = f"this one would be {phrase} {asked_length} {unit}"
    if own:
        return (
            f"the recipient accepts a payment {phrase} at most {own} {unit} "
            f"({name}{unit}={own})",
            asked,
        )
    if unit == recipient_policy.BLOCKS and seconds:
        return (
            f"the recipient accepts a payment {phrase} at most {seconds} seconds "
            f"({name}seconds={seconds}) and none on a block-height clock "
            f"({name}blocks=0)",
            "this one releases at a block height; use release_at_time",
        )
    shown = ", ".join(f"{key}=0" for key in sorted(bounds))
    clock = "at all" if unit == recipient_policy.BLOCKS else "on block time"
    return (
        f"the recipient accepts no payment {none_of} {clock} ({shown}); one that "
        f"is final at once it accepts, so send an ordinary transfer",
        asked,
    )


def _recipient_refusal(tip_view, recipient, values, record, budget,
                       *, transfer_index, transfer_details):
    """The rejection envelope when the recipient's own clause refuses one
    incoming payment, or None.

    Asked after every check on the sender's side, and only when the recipient's
    clause reads the receive record. The verdict is one evaluation on the whole
    record. A refusal then names the condition that failed (the sender, the
    hold, the recall window, the limit, the refund terms, or their combination)
    and, for a hold or a recall window, the longest one the recipient accepts
    in the payment's own unit.

    Finding the condition and the bound asks the clause again, and all of that
    together gets one more admission budget and no more: a refusal costs the
    payer nothing, so what it may cost the node is bounded. If the time runs
    out the payment is refused as RECIPIENT_POLICY and the message says where
    to read the rest.
    """
    if not recipient_policy.recipient_policy_active(tip_view):
        return None
    body = recipient_policy.recipient_clause(tip_view.clause_for, recipient)
    if body is None:
        return None

    above = recipient_policy.record_ceiling_error(record)
    if above:
        return _qt_err(
            "RECIPIENT_LIMIT",
            f"Transaction rejected before the recipient's policy was asked: {above}.",
            transfer_index=transfer_index, recipient=recipient,
        )

    def verdict(asked, timeout=budget):
        return _policy_call(lambda: sender_policy.clause_blocks(
            body, recipient_policy.receive_inputs(values, asked),
            pool="admission", timeout=timeout,
        ))

    blocked, their_o5 = verdict(record)
    if not blocked:
        return None

    search_ends = time.monotonic() + float(budget)

    def allows(asked):
        left = search_ends - time.monotonic()
        if left <= 0:
            raise _CapSearchOver()
        try:
            return not verdict(asked, timeout=left)[0]
        except tau_admission.AdmissionTimeout as exc:
            raise _CapSearchOver() from exc

    details = {"transfer_index": transfer_index, "recipient": recipient}
    try:
        condition = recipient_policy.refused_condition(allows, record)
    except _CapSearchOver:
        return _qt_err(
            "RECIPIENT_POLICY",
            (
                f"Transaction rejected by recipient policy (o5) for transfer "
                f"#{transfer_index} ({transfer_details}): the recipient's own rule "
                f"does not accept this payment. Policy output: {their_o5}. Which "
                f"condition failed could not be worked out in time; "
                f"getrecipientpolicy reports it."
            ),
            **details,
        )
    code = recipient_policy.REFUSAL_CODES[condition]
    details["condition"] = condition

    if condition == recipient_policy.SENDER:
        # A sender the recipient does not accept learns that, and nothing of
        # the recipient's other terms.
        return _qt_err(
            code,
            (
                f"Transaction rejected by recipient policy (o5) for transfer "
                f"#{transfer_index} ({transfer_details}): the recipient's own rule "
                f"does not accept a payment from this sender. Policy output: {their_o5}"
            ),
            **details,
        )

    if condition in _CONDITION_WORDS:
        unit = record.unit
        asked_length = int(record.hold if condition == recipient_policy.HOLD
                           else record.recall)
        details[f"{condition}_{unit}"] = asked_length
        try:
            bounds = recipient_policy.accepted_instead(
                allows, record, condition,
                seconds_window=MAX_RELEASE_WINDOW_SECONDS,
                blocks_window=MAX_RELEASE_WINDOW_BLOCKS,
            )
        except _CapSearchOver:
            return _qt_err(
                code,
                (
                    f"Transaction rejected by recipient policy (o5): the recipient "
                    f"does not accept the {_CONDITION_NOUNS[condition]} of this "
                    f"payment ({asked_length} {unit}). The longest it accepts could "
                    f"not be worked out in time; getrecipientpolicy reports it."
                ),
                **details,
            )
        accepts, asked = _bound_refusal_text(condition, bounds, record)
        return _qt_err(
            code,
            f"Transaction rejected by recipient policy (o5): {accepts}; {asked}.",
            **details, **bounds,
        )

    what = {
        recipient_policy.LIMIT: "the spending limit on this payment",
        recipient_policy.REFUND: "the refund terms of this payment",
        recipient_policy.COMBINED: "this payment's conditions together",
    }[condition]
    return _qt_err(
        code,
        (
            f"Transaction rejected by recipient policy (o5) for transfer "
            f"#{transfer_index} ({transfer_details}): the recipient's own rule "
            f"does not accept {what}. Policy output: {their_o5}"
        ),
        **details,
    )


def _clause_build_refusal(body, budget):
    """The rejection envelope when `body` does not build as a clause, or None."""
    ok, error = _policy_call(lambda: sender_policy.clause_builds(
        body, pool="admission", timeout=budget
    ))
    if ok:
        return None
    from tau_native import strip_ansi
    return _qt_err(
        "TX_REJECTED",
        f"Transaction rejected by Tau (rule validation). {strip_ansi(str(error)).strip()}",
    )


def _revision_refusal(receipt: dict):
    """The rejection envelope for a revision the context did not accept, or None.

    Every non-accepted outcome refuses, because apply refuses every one of them:
    an unsatisfiable rule evaluated into the no-revision branch used to be
    admitted here and then rejected at inclusion -- `sendtx` and the block
    disagreeing is exactly the failure this path exists to remove.
    """
    if receipt.get("accepted"):
        return None
    outcome = receipt.get("outcome") or "NOT_ACCEPTED"
    detail = ""
    try:
        from tau_native import strip_ansi
    except Exception:  # pragma: no cover - the binding's helpers are optional here
        def strip_ansi(text):
            return text
    report_errors = (receipt.get("report") or {}).get("errors") or []
    if report_errors:
        detail = strip_ansi(str(report_errors[0])).strip()
    for key in ("diagnostics", "deferred_diagnostics"):
        if detail:
            break
        for line in str(receipt.get(key) or "").splitlines():
            if "rror" in line:
                # the engine colours its diagnostics; a client gets plain text
                detail = strip_ansi(line).strip()
                break
        if detail:
            break
    return _qt_err(
        "TX_REJECTED",
        f"Transaction rejected by Tau (rule validation). {detail or outcome}",
        outcome=outcome,
    )


def _check_tx_envelope(payload: dict) -> dict | None:
    """Shape, wall-clock expiry and BLS signature checks, in the order sendtx
    reports them. The `_qt_err` verdict, or None when the envelope is sound."""
    if 'sender_pubkey' not in payload:
        return _qt_err("INVALID_PARAMS", "Missing 'sender_pubkey' in transaction.")
    sender_pubkey = payload['sender_pubkey']
    err_sender = validate_bls_pubkey(sender_pubkey, "sender_pubkey")
    if err_sender:
        return _qt_err("TX_INVALID", f"Transaction invalid. {err_sender}")

    if 'sequence_number' not in payload:
        return _qt_err("INVALID_PARAMS", "Missing 'sequence_number' in transaction.")
    if not isinstance(payload.get('sequence_number'), int):
        return _qt_err("INVALID_PARAMS", "Missing or invalid 'sequence_number' in transaction.")
    sequence_number = payload['sequence_number']

    if 'expiration_time' not in payload or not isinstance(payload.get('expiration_time'), int):
        return _qt_err("INVALID_PARAMS", "Missing or invalid 'expiration_time' in transaction.")
    expiration_time = payload['expiration_time']
    current_time = int(time.time())
    if current_time > expiration_time:
        return _qt_err(
            "TX_EXPIRED",
            f"Transaction expired at {expiration_time}. Current time is {current_time}.",
            expires_at=expiration_time,
            current=current_time,
        )

    # The height deadline is checked in full against the tip by
    # consensus.admission.validate_expire_at_height; this is the structural
    # half, alongside the other shape checks, so a malformed field is refused
    # before any state is read.
    expire_at_height = payload.get('expire_at_height')
    if not isinstance(expire_at_height, int) or isinstance(expire_at_height, bool):
        return _qt_err(
            "INVALID_PARAMS",
            "Missing or invalid 'expire_at_height': every transaction must name "
            "the height at which it expires.",
        )
    if expire_at_height <= 0:
        return _qt_err("INVALID_PARAMS", "'expire_at_height' must be a positive block height.")

    if 'fee_limit' not in payload:
        return _qt_err("INVALID_PARAMS", "Missing 'fee_limit' in transaction.")
    # All tx types (governance included) must carry a syntactically valid
    # fee_limit; only user_tx is charged. The payload field itself is never
    # rewritten — the BLS signature covers the original representation.
    fee_limit_int = fees.parse_fee_limit(payload['fee_limit'])
    if fee_limit_int is None:
        return _qt_err(
            "INVALID_PARAMS",
            "Invalid 'fee_limit': must be a non-negative integer (int or decimal string) <= 2**63-1.",
            fee_limit=str(payload.get('fee_limit'))[:64],
        )

    tx_type = payload.get("tx_type", "user_tx")
    if tx_type not in KNOWN_TX_TYPES:
        return _qt_err(
            "TX_REJECTED",
            f"Unknown or legacy tx_type explicitly rejected natively: {tx_type}",
            tx_type=tx_type,
        )

    if tx_type == "user_tx":
        if 'operations' not in payload or not isinstance(payload['operations'], dict):
            return _qt_err("INVALID_PARAMS", "Missing or invalid 'operations' in user_tx.")

    if 'signature' not in payload:
        return _qt_err("INVALID_PARAMS", "Missing 'signature' in transaction.")
    if not isinstance(payload.get('signature'), str):
        return _qt_err("INVALID_PARAMS", "Missing or invalid 'signature' in transaction.")
    signature = payload['signature']

    # One verifier, shared with block apply (consensus/tx_signing.py).
    sig_ok, sig_reason = verify_tx_signature(payload)
    if not sig_ok:
        return _qt_err("INVALID_SIGNATURE", f"Invalid signature: {sig_reason}")
    return None


_RESTORE_EVICTED_CODES = frozenset({"RESTORE_LIMIT", "MEMPOOL_FULL"})


def readmit_orphaned_transactions(txs: list) -> dict:
    """Put an orphaned branch's transactions back in the mempool, but only the
    ones this node would still admit: block building never checks signatures, so
    whatever lands here can be mined as it stands.

    No Tau steps, no broadcast, no eviction of rows already queued. Returns
    {"restored": [tx_hash], "dropped": {tx_hash: code}}; every drop is also
    recorded for gettxstatus. Never raises.
    """
    restored: list = []
    dropped: dict = {}
    details: dict = {}

    def drop(tx_hash: str, code: str, message: str) -> None:
        dropped[tx_hash] = code
        details[tx_hash] = (code, message)

    try:
        from consensus.admission import validate_mempool_admission
        from consensus.facade import TipAdmissionView

        tip_view = TipAdmissionView()
        budget = int(config.REORG_RESTORE_MAX_VERIFY)
        verified = 0
        survivors = []
        for tx in txs:
            if not isinstance(tx, dict):
                continue
            try:
                tx_hash, blob = _compute_transaction_message_id(tx)
            except Exception:
                logger.warning("Orphaned transaction could not be hashed; skipped.", exc_info=True)
                continue
            if verified >= budget:
                drop(tx_hash, "RESTORE_LIMIT",
                     f"Reorg restore verifies at most {budget} transactions.")
                continue
            verified += 1
            try:
                verdict = _check_tx_envelope(tx)
                if verdict is None:
                    admission = validate_mempool_admission(tx, tip_view, compile_rules=False)
                    if not admission.is_valid:
                        verdict = _qt_err(admission.code or "TX_REJECTED", admission.error)
            except Exception as exc:
                logger.exception("Orphaned transaction %s could not be re-admitted: %s", tx_hash, exc)
                verdict = _qt_err("INTERNAL_ERROR", "An unexpected server error occurred.")
            if verdict is not None:
                drop(tx_hash, verdict["code"], verdict["message"])
                continue
            survivors.append((tx_hash, tx, blob))

        by_sender: dict = {}
        for entry in survivors:
            by_sender.setdefault(entry[1]["sender_pubkey"], []).append(entry)
        for sender, entries in by_sender.items():
            chain_seq = chain_state.get_sequence_number(sender)
            available = db.get_pending_sequences(sender)
            stalled = False
            for tx_hash, tx, blob in sorted(entries, key=lambda e: e[1]["sequence_number"]):
                seq = tx["sequence_number"]
                reach = chain_seq
                while reach in available:
                    reach += 1
                if seq < chain_seq:
                    drop(tx_hash, "INVALID_SEQUENCE",
                         f"Sequence {seq} was used on the winning branch (next is {chain_seq}).")
                    continue
                if seq > reach:
                    drop(tx_hash, "INVALID_SEQUENCE",
                         f"Sequence gap: {seq} would wait on {reach}, which is not queued.")
                    continue
                if db.get_mempool_entry(tx_hash) is not None:
                    restored.append(tx_hash)
                    continue
                lane = classify_lane(tx)
                if stalled or not db.mempool_has_room(lane):
                    stalled = True
                    drop(tx_hash, "MEMPOOL_FULL", "Mempool is full; restore never evicts.")
                    continue
                try:
                    db.add_mempool_tx(
                        blob, tx_hash, int(time.time() * 1000),
                        fee_limit=fees.parse_fee_limit(tx["fee_limit"]),
                        estimated_fee=0,
                        lane=lane,
                    )
                except Exception as exc:
                    logger.exception("Orphaned transaction %s could not be restored: %s", tx_hash, exc)
                    drop(tx_hash, "INTERNAL_ERROR", "An unexpected server error occurred.")
                    continue
                available.add(seq)
                restored.append(tx_hash)
    except Exception as exc:
        logger.exception("Mempool restore after a reorg failed part-way: %s", exc)

    try:
        by_reason: dict = {}
        for tx_hash, (code, _message) in details.items():
            if code == "TX_EXPIRED":
                reason = "expired"
            elif code in _RESTORE_EVICTED_CODES:
                reason = "evicted"
            else:
                reason = "rejected"
            by_reason.setdefault(reason, []).append(tx_hash)
        for reason, hashes in by_reason.items():
            db.record_dropped_txs(hashes, reason, details={h: details[h] for h in hashes})
    except Exception as exc:
        logger.exception("Could not record dropped orphaned transactions: %s", exc)

    if dropped:
        logger.warning("Reorg restore kept %d and dropped %d orphaned transactions.",
                       len(restored), len(dropped))
    return {"restored": restored, "dropped": dropped}


def queue_transaction(json_blob: str, propagate: bool = True, *,
                      dry_run: bool = False, skip_tau_eval: bool = False,
                      estimate: bool = False) -> dict:
    """Validate a transaction and (unless dry_run) queue it in the mempool.

    The flags give the forms of checktx (docs/developer_cli.md). Flags on this one
    function keep a dry-run verdict equal to the sendtx verdict by construction.
    `skip_tau_eval` exists because in-process Tau steps intern addresses and advance time.
    """
    facts = _TauFacts()
    verdict = _queue_transaction(
        json_blob, propagate, dry_run=dry_run, skip_tau_eval=skip_tau_eval,
        estimate=estimate, facts=facts,
    )
    if dry_run:
        verdict["tau_evaluated"] = facts.tau_steps > 0
        verdict["fee_checked"] = facts.fee_estimated
    return verdict


def _queue_transaction(json_blob: str, propagate: bool, *, dry_run: bool,
                       skip_tau_eval: bool, estimate: bool, facts: _TauFacts) -> dict:
    if estimate and (not dry_run or skip_tau_eval):
        raise ValueError("estimate is a dry run that evaluates Tau")
    blob = json_blob.strip()
    if len(blob) >= 2 and ((blob[0] == '"' and blob[-1] == '"') or (blob[0] == "'" and blob[-1] == "'")):
        blob = blob[1:-1]
    try:
        payload = json.loads(blob)
    except Exception as e:
        return _qt_err("PARSE_ERROR", f"Invalid JSON payload: {e}")
    if not isinstance(payload, dict):
        return _qt_err("INVALID_PARAMS", "Transaction must be a JSON object.")

    # --- Structural and Cryptographic Validation ---
    envelope_error = _check_tx_envelope(payload)
    if envelope_error is not None:
        return envelope_error
    sender_pubkey = payload['sender_pubkey']
    sequence_number = payload['sequence_number']
    fee_limit_int = fees.parse_fee_limit(payload['fee_limit'])
    tx_type = payload.get("tx_type", "user_tx")

    expected_seq = chain_state.get_committed_sequence_number(sender_pubkey)

    # Adjust expected sequence if the sender has pending transactions in the mempool
    pending_seq = db.get_pending_sequence(sender_pubkey)
    if pending_seq is not None and pending_seq >= expected_seq:
        expected_seq = pending_seq + 1

    if sequence_number != expected_seq:
        return _qt_err(
            "INVALID_SEQUENCE",
            f"Invalid sequence number: expected {expected_seq}, got {sequence_number}.",
            expected=expected_seq,
            received=sequence_number,
        )

    all_validated_transfers = []
    transfer_tau_inputs = []
    empty_transfer_list = False
    # Admission-time fee estimate: sum over Tau steps of (o9 consensus fee
    # + o8 user custom fee). Best-effort anti-spam — the engine re-derives
    # the fee authoritatively at block application.
    estimated_fee_total = 0
    
    # 1. Structural Dispatch & Thin Admission Validations
    from consensus.admission import validate_mempool_admission
    from consensus.facade import TipAdmissionView
    tip_view = TipAdmissionView()
    
    try:
        admission_eval = validate_mempool_admission(payload, tip_view)
    except tau_admission.AdmissionTimeout as e:
        logger.warning("Admission evaluation timed out: %s", e)
        return _qt_err("ADMISSION_TIMEOUT", "Transaction evaluation timed out and was rejected.")
    except tau_admission.AdmissionUnavailable as e:
        logger.warning("Admission evaluation unavailable: %s", e)
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "Transaction validation is temporarily unavailable; please resubmit.",
        )
    if not admission_eval.is_valid:
        # Forward the admission layer's own code/details when it set them;
        # everything else still collapses to TX_REJECTED as before (issue #23).
        return _qt_err(
            admission_eval.code or "TX_REJECTED",
            admission_eval.error,
            **admission_eval.details,
        )

    if tx_type == TX_TYPE_RETRACT_TRANSFER:
        # One pending retract per entry. Kept out of validate_mempool_admission:
        # readmission and checktx share it and must not see the mempool.
        own_hash, _ = _compute_transaction_message_id(payload)
        rivals = [
            h for h in db.pending_retract_tx_hashes(sender_pubkey, payload["retractable_id"])
            if h != own_hash
        ]
        if rivals:
            return _qt_err(
                "DUPLICATE_RETRACT",
                "A retract for this retractable transfer is already pending.",
                pending_tx_hash=rivals[0],
            )

    if tx_type == "user_tx":
        operations = payload.get("operations", {})
        has_transfers = "1" in operations
        has_rules = "0" in operations
    elif tx_type == TX_TYPE_RETRACTABLE_TRANSFER:
        # A park is judged as the one transfer leg it will become at apply; its
        # (unsigned) operations are never read.
        operations = {}
        has_transfers = True
        has_rules = False
        operations["1"] = [[
            sender_pubkey,
            admission_eval.data["recipient_pubkey"],
            str(admission_eval.data["amount"]),
        ]]
    else:
        has_transfers = False
        has_rules = False

    if has_transfers:
        transfers_list = operations["1"]
        if not transfers_list:
            empty_transfer_list = True
        else:
            success, transfer_result, err_msg = _process_transfers_operation(transfers_list, sender_pubkey)
            logger.debug("Transfer result: %s", transfer_result)
            if not success:
                return _qt_err("TX_INVALID", f"Transaction invalid. {err_msg}")
            all_validated_transfers = transfer_result["transfers"]
            transfer_tau_inputs = transfer_result["tau_inputs"]

    # --- Custom Input Parsing ---
    custom_tau_inputs: dict[int, list[str]] = {}
    if tx_type == "user_tx":
        for key, value in operations.items():
            if key.isdigit():
                idx = int(key)
                if idx in (0, 1):
                    continue
                # Reject ALL reserved streams uniformly: i2-i5 are transfer
                # context / clock, i6-i11 are consensus ABI inputs the node injects,
                # i12 is the sender pubkey the node sets at apply, i14/i15 are the
                # consensus stake/mode inputs fed at consensus evaluation, and i13
                # joins them only under tau_validator_set (the one mode that feeds
                # it). Matches the authoritative gate
                # (admission.validate_user_tx_reserved_domains) and the apply-time
                # check (consensus/engine.py). User custom inputs
                # start at i13. i12/i14/i15 are screened explicitly (not via
                # RESERVED_STREAMS, a consensus-shared constant the engine reads
                # elsewhere) so a crafted operations["12"] cannot spoof the
                # sender-pubkey stream i12-scoped o5/o8 policy rules rely on, and
                # operations["14"/"15"] cannot pin a conflicting bv width process-wide.
                # i18-i25 join under approval-slot activation: only the node may
                # write a co-signature slot, or a sender forges their own approval.
                if idx in tau_defs.RESERVED_STREAMS \
                        or idx in tau_defs.reserved_operation_keys(
                            tip_view.eligibility_mode,
                            approval_slots_active=approval_slots_active(tip_view),
                            recipient_policy_active=recipient_policy.recipient_policy_active(tip_view),
                        ):
                    return _qt_err(
                        "TX_INVALID",
                        f"Invalid operation key '{key}'. Stream {idx} is reserved.",
                        stream=idx,
                    )

                normalized_val = []
                if isinstance(value, (str, int)):
                    normalized_val.append(str(value))
                elif isinstance(value, (list, tuple)):
                    for v in value:
                        if isinstance(v, (str, int)):
                            normalized_val.append(str(v))
                        else:
                            return _qt_err(
                                "TX_INVALID",
                                f"Invalid value type for stream {idx}. List items must be str or int.",
                                stream=idx,
                            )
                else:
                    return _qt_err(
                        "TX_INVALID",
                        f"Invalid value type for stream {idx}. Must be str, int.",
                        stream=idx,
                    )

                custom_tau_inputs[idx] = normalized_val

    tau_force_test = tau_manager.is_force_test_enabled()

    # The revision this request would make, if any, known BEFORE its context is
    # built so the representation is planned for it (see tau_admission).
    admission_candidate = None
    try:
        if not tau_admission.enabled():
            pass
        elif tx_type == "user_tx" and has_rules:
            _rule_value = operations.get("0")
            if (isinstance(_rule_value, str) and _rule_value.strip()
                    and not (admission_eval.data or {}).get("o5_clause_action")):
                admission_candidate = _rule_value.strip()
    except Exception as e:
        logger.exception("Could not derive the admission candidate: %s", e)
        return _qt_err("INTERNAL_ERROR", "An unexpected server error occurred.")
    if estimate and not tau_admission.enabled():
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "This node has no isolated admission context, so it cannot estimate a fee.",
        )
    if estimate and tx_type in FEE_BEARING_TX_TYPES:
        # Refused before the one estimate slot is taken, so unfunded keys cannot hold it.
        # The floor assumes a fee of at least 1. On a network with no fee rule, give --fee 0.
        floor = sum(amt for _, _, amt in all_validated_transfers) + 1
        sender_balance = chain_state.get_balance(sender_pubkey)
        if sender_balance < floor:
            return _qt_err(
                "INSUFFICIENT_FUNDS",
                f"Sender balance {sender_balance} cannot cover transfers and a fee.",
                balance=sender_balance,
                required=floor,
            )
    estimate_started = None
    if estimate:
        if not _estimate_buckets.admit(sender_pubkey):
            return _estimate_busy("This sender used its share of fee estimates; please retry.")
        estimate_started = _estimate_buckets.clock()
    admission_tau = _AdmissionTau(
        candidate_rules=(admission_candidate,) if admission_candidate else (),
        estimate=estimate, facts=facts,
    )

    # Advisory block timestamp for i5 at admission (see _admission_timestamp).
    # Read once: every step of one request is judged at the same moment.
    admission_ts = _admission_timestamp()

    try:
        if tx_type in (TX_TYPE_RULE_OFFER, TX_TYPE_RULE_OFFER_ACCEPT):
            refusal = _clause_build_refusal(
                (admission_eval.data or {}).get("clause_body"), admission_tau.budget
            )
            if refusal is not None:
                return refusal

        elif tx_type == TX_TYPE_RULE_CHANGE_REQUEST:
            clause_body = (admission_eval.data or {}).get("clause_body")
            if clause_body:
                refusal = _clause_build_refusal(clause_body, admission_tau.budget)
                if refusal is not None:
                    return refusal

        elif tx_type in ("user_tx", TX_TYPE_RETRACTABLE_TRANSFER):
            # --- Tau Validation (Deterministic Two-Step) ---

            # Step 1: Rule Validation (if present)
            if has_rules:
                rule_value = operations.get("0", "")
                if not isinstance(rule_value, str):
                    return _qt_err(
                        "TX_INVALID",
                        (
                            f"Invalid operation '0' (rule). "
                            f"Must be a string, got {type(rule_value).__name__}."
                        ),
                    )
                rule_text = rule_value.strip()
                routed_action = (admission_eval.data or {}).get("o5_clause_action")
                if rule_text and routed_action:
                    if routed_action == "declare":
                        refusal = _clause_build_refusal(
                            (admission_eval.data or {}).get("o5_clause_body"),
                            admission_tau.budget,
                        )
                        if refusal is not None:
                            return refusal
                elif rule_text:
                    if tau_force_test:
                        logger.info("TAU_FORCE_TEST=1: skipping Tau rule validation.")
                    elif admission_tau.isolated and not skip_tau_eval:
                        # The rule apply will feed, offered to an
                        # evaluator rebuilt from the committed journal, so it
                        # meets every type commitment the chain has made,
                        # superseded rules' included. This replaces both the
                        # fresh-process compile, which has no such history, and
                        # the preflight against the in-process mirror, whose
                        # representation is not the one the authority runs.
                        refusal = _revision_refusal(
                            admission_tau.revise(rule_text)
                        )
                        if refusal is not None:
                            return refusal
                        logger.info("Tau rule validation successful (admission context).")
                    else:
                        # Deterministic gate: compile the rule against an
                        # isolated interpreter seeded from the current
                        # consensus rules. apply_block compiles the rule lazily
                        # at its activation height, so parse/overflow errors
                        # (e.g. a constant too wide for the target stream's
                        # bit-vector type) would otherwise not surface until
                        # then and the tx would slip into the mempool. The
                        # isolated compile surfaces them here without mutating
                        # live interpreter state.
                        if tau_manager.tau_ready.is_set() and not getattr(
                            tau_manager, "tau_test_mode", False
                        ):
                            import tau_native
                            try:
                                prior_spec = chain_state.get_rules_state()
                                # Compile the rule in a throwaway subprocess
                                # with a hard timeout. This killable subprocess
                                # is the SOLE op-"0" rule-validation path -- there
                                # is deliberately no in-process live fallback.
                                # The in-process compile can hang indefinitely
                                # inside native Tau with no status stamp for the
                                # watchdog to catch, and its state-restore is
                                # likewise unbounded and watchdog-blind: that was
                                # the indefinite-hang vector in issue #24.
                                # apply_block re-compiles every rule
                                # deterministically at its activation height, so
                                # a rare admission-time skip cannot let an invalid
                                # rule take effect.
                                # Shared bound with the consensus-revision path
                                # (consensus/admission.py), below the shipped
                                # client's socket timeout so the structured
                                # rejection below actually reaches the caller
                                # instead of the client giving up first.
                                compile_timeout = tau_native.admission_compile_timeout()
                                compile_err = tau_native.compile_revisions_isolated_subprocess(
                                    prior_spec,
                                    [rule_text],
                                    timeout=compile_timeout,
                                )
                            except tau_native.RuleCompileTimeout as compile_exc:
                                # Bounded rejection: the child overran the
                                # admission budget and was SIGKILLed. Return a
                                # distinct code instead of hanging sendtx.
                                logger.warning(
                                    "Rule compile timed out at admission: %s",
                                    compile_exc,
                                )
                                return _qt_err(
                                    "ADMISSION_TIMEOUT",
                                    (
                                        f"Rule validation timed out after "
                                        f"{compile_timeout}s and was rejected."
                                    ),
                                    timeout_seconds=compile_timeout,
                                )
                            except tau_native.NativeTauUnavailable as compile_exc:
                                # The isolated compile could not run (transient
                                # worker-spawn failure, e.g. EMFILE/ENOMEM). Do
                                # NOT fall back to the unbounded, watchdog-blind
                                # in-process live path; reject promptly so the
                                # client can resubmit. apply_block remains the
                                # correctness backstop.
                                logger.warning(
                                    "Isolated rule compile unavailable; rejecting: %s",
                                    compile_exc,
                                )
                                return _qt_err(
                                    "ADMISSION_UNAVAILABLE",
                                    "Rule validation is temporarily unavailable; please resubmit.",
                                )
                            # Any other (unexpected) exception propagates to the
                            # outer handler -> INTERNAL_ERROR.
                            if compile_err:
                                return _qt_err(
                                    "TX_REJECTED",
                                    f"Transaction rejected by Tau (rule validation). {compile_err}",
                                )
                            logger.info("Tau rule validation successful (isolated compile).")

                            # The canonical compile above runs in a FRESH process,
                            # which has no type commitments and does no shrinking,
                            # so it passes text the live process cannot type. Now
                            # validate what apply will actually feed: the PREPARED
                            # runtime rule against the runtime baseline.
                            # The preflight prepares the rule in this process,
                            # so a request that asks for no Tau run skips it.
                            if not skip_tau_eval:
                                preflight_err = _preflight_prepared_rule(rule_text)
                                if preflight_err is not None:
                                    return preflight_err

            # Step 2: Custom Input Validation (transfer-less user_tx only).
            # For txs WITH transfers the custom streams are merged into the
            # per-transfer step below (mirrors apply, where the custom-only
            # step runs only when there are no transfers), so o1/o5/o8/o9 see
            # i13+ together with the transfer fields. Keeping a separate custom
            # step for transfer txs would create an admission-only rejection
            # surface that apply never runs -> divergence and a wasted roundtrip.
            if admission_tau.isolated:
                # Apply's unified custom step, where apply runs it: after the
                # rule, before the fee query, whenever there are no transfers and
                # there is a rule or a custom input -- with i5, as apply feeds it.
                # A context replays apply's schedule, so a fee estimate that
                # depends on history sees the history the block will.
                if (not all_validated_transfers and (custom_tau_inputs or has_rules)
                        and not skip_tau_eval and not tau_force_test):
                    unified_inputs = dict(custom_tau_inputs)
                    unified_inputs[5] = str(admission_ts)
                    admission_tau.step_multi(unified_inputs, source=sender_pubkey)
            elif custom_tau_inputs and not all_validated_transfers and not skip_tau_eval:
                if tau_force_test:
                    logger.info("TAU_FORCE_TEST=1: skipping Tau custom input validation.")
                else:
                    logger.info("Validating custom inputs with Tau: %s", custom_tau_inputs.keys())
                    # Send custom inputs targeting o0 (general ack/output)
                    tau_output_custom = tau_manager.communicate_with_tau(
                        rule_text=None,
                        target_output_stream_index=0,
                        input_stream_values=custom_tau_inputs,
                        source=sender_pubkey,
                        apply_rules_update=False,
                    )
                    if "Error" in tau_output_custom:
                        return _qt_err(
                            "TX_REJECTED",
                            f"Transaction rejected by Tau (custom input validation). Output: {tau_output_custom}",
                        )
                    logger.info("Tau custom input validation successful.")

            # Step 3: Transfer Validation
            if has_transfers and all_validated_transfers and not skip_tau_eval:
                if tau_force_test:
                    logger.info(
                        "TAU_FORCE_TEST=1: skipping Tau transfer validation for %s transfers.",
                        len(all_validated_transfers),
                    )
                else:
                    logger.info("Validating %s transfers with Tau...", len(all_validated_transfers))
                    for i, (tau_input_dict, transfer_details) in enumerate(
                        zip(transfer_tau_inputs, all_validated_transfers)
                    ):
                        logger.debug("Validating transfer #%s: %s", i + 1, transfer_details)

                        # Tau program expects inputs on separate streams for the single-pass validation
                        # i1: amount, i2: balance, i3: from_id, i4: to_id

                        tau_input_stream_values = {}
                        tau_input_stream_values[1] = str(tau_input_dict['amount'])
                        # i2: the sender's balance at the current HEAD, identical
                        # for every transfer in this tx — matching the engine,
                        # which feeds the parent-block snapshot frozen for the
                        # whole block (issue #20). Deliberately NOT the intra-tx
                        # decremented `tau_input_dict['balance']`: that is more
                        # accurate locally but diverges from what apply will feed,
                        # and agreeing with apply is what makes a balance-reading
                        # rule deterministic. Advisory in the same sense as i5 —
                        # the tx may land a few blocks later; apply is
                        # authoritative. `remaining_balances` still drives the
                        # affordability pre-check below.
                        tau_input_stream_values[2] = _admission_i2(sender_pubkey)
                        # i3/i4: full 384-bit from/to pubkeys. The bv-shrink layer
                        # interns these equality-only address streams to a small bv
                        # for evaluation; the canonical full-width rule text is hashed.
                        tau_input_stream_values[3] = "{ #x" + tau_input_dict['from_addr'] + " }:bv[384]"
                        tau_input_stream_values[4] = "{ #x" + tau_input_dict['to_addr'] + " }:bv[384]"
                        # i12: full 384-bit sender public key (bv[384]) for user-policy
                        # rules that scope on the real key.
                        tau_input_stream_values[12] = "{ #x" + sender_pubkey + " }:bv[384]"
                        # Custom input streams (i13+). Merged AFTER i12 and BEFORE
                        # i5, byte-identical to the apply-time overlay order in
                        # consensus/engine.py, so rules combining i13+ with the
                        # transfer fields (i1/i3/i4/i5/i12) are enforced the same
                        # at admission and apply. Keys 2-12 are rejected upstream,
                        # so custom keys can never clobber a reserved stream.
                        for k, v in custom_tau_inputs.items():
                            tau_input_stream_values[k] = v
                        # Approval slots (i18..i25). An ORDINARY transfer always
                        # feeds 0 on every slot, which equals no approver pubkey,
                        # so a co-signature policy clause keeps blocking until the
                        # parked-request path supplies real votes. Fed after the
                        # custom merge and before i5, byte-identically at apply.
                        # Reserved upstream, so a sender cannot pre-fill one.
                        for slot in _approval_slot_feed(tip_view):
                            tau_input_stream_values[slot] = "0"
                        # i5: advisory block timestamp (see admission_ts above) so
                        # time-lock o5 rules pre-check at admission; apply is
                        # authoritative.
                        tau_input_stream_values[5] = str(admission_ts)

                        logger.info(
                            "Sending Tau inputs for transfer #%s validation: %s",
                            i + 1,
                            tau_input_stream_values,
                        )
                        tau_outputs = admission_tau.step_multi(
                            tau_input_stream_values, source=sender_pubkey,
                        )

                        # --- Built-in Transfer Validation (o1) ---
                        o1_raw = tau_outputs.get(1)
                        expected_amount = transfer_details[2]
                        if not _decode_single_transfer_output(o1_raw or "0", expected_amount):
                            return _qt_err(
                                "TX_REJECTED",
                                (
                                    f"Transaction rejected by Tau logic for transfer #{i+1} "
                                    f"({transfer_details}). Tau output: {o1_raw}"
                                ),
                                transfer_index=i + 1,
                            )

                        # --- User Policy Check (o5) ---
                        o5_raw = tau_outputs.get(tau_defs.USER_POLICY_STREAM_INDEX)
                        if o5_raw is not None:
                            from tau_manager import parse_tau_output as _parse
                            policy_val = _parse(o5_raw)
                            if policy_val == tau_defs.USER_POLICY_BLOCK_VALUE:
                                return _qt_err(
                                    "TX_REJECTED",
                                    (
                                        f"Transaction rejected by user policy (o5) for transfer #{i+1} "
                                        f"({transfer_details}). Policy output: {o5_raw}"
                                    ),
                                    transfer_index=i + 1,
                                )

                        own_blocks, own_o5 = _sender_clause_blocks(
                            tip_view, sender_pubkey,
                            tau_input_stream_values, admission_tau.budget,
                        )
                        if own_blocks:
                            return _qt_err(
                                "TX_REJECTED",
                                (
                                    f"Transaction rejected: the sender's own policy clause "
                                    f"blocked transfer #{i+1} ({transfer_details}). "
                                    f"Policy output: {own_o5}"
                                ),
                                transfer_index=i + 1,
                            )

                        # --- Recipient policy (the recipient's own clause) ---
                        # After the sender's side, as at apply: each transfer is
                        # judged by its own recipient, and one refusal fails the
                        # whole transaction.
                        refusal = _recipient_refusal(
                            tip_view, tau_input_dict['to_addr'],
                            tau_input_stream_values,
                            _receive_record(tx_type, admission_eval.data, admission_ts,
                                            tip_view.next_block_height),
                            admission_tau.budget,
                            transfer_index=i + 1,
                            transfer_details=transfer_details,
                        )
                        if refusal is not None:
                            return refusal

                        # --- Fee Estimation (o9 consensus + o8 custom) ---
                        # Same tau_outputs dict: zero extra roundtrips.
                        try:
                            estimated_fee_total += fees.parse_consensus_fee(
                                tau_outputs.get(tau_defs.CONSENSUS_FEE_STREAM_INDEX),
                                context=f"queue transfer #{i+1}",
                            ) + fees.parse_custom_fee(
                                tau_outputs.get(tau_defs.CUSTOM_FEE_STREAM_INDEX),
                                context=f"queue transfer #{i+1}",
                            )
                        except FeeRuleError as fee_exc:
                            # Voted consensus rules emit garbage on o9:
                            # the fee is undeterminable -> cannot admit.
                            return _qt_err(
                                "FEE_RULE_ERROR",
                                f"Consensus fee rule failure: {fee_exc}",
                            )
                    logger.info("All Tau transfer validations successful.")
                    facts.fee_estimated = tx_type in FEE_BEARING_TX_TYPES

        # Step 3b: Fee estimate for any fee-bearing tx with no transfers, for
        # every type, as apply charges it. An approval_request is priced on its
        # parked transfer. The rest get the canonical mocked fee-query step.
        if (
            tx_type in FEE_BEARING_TX_TYPES
            and not all_validated_transfers
            and not tau_force_test
            and not skip_tau_eval
            and (admission_tau.isolated or tau_manager.tau_ready.is_set())
        ):
            try:
                if tx_type == TX_TYPE_APPROVAL_REQUEST:
                    fee_query_inputs = _parked_transfer_inputs(
                        sender_pubkey, admission_eval.data, tip_view, admission_ts,
                    )
                else:
                    # i2 is the sender's head balance here too, matching the
                    # engine's transfer-less fee-query step (issue #20).
                    fee_query_inputs = {1: "0", 2: _admission_i2(sender_pubkey),
                                        3: "0", 4: "0"}
                    fee_query_inputs[5] = str(admission_ts)
                    fee_query_inputs[12] = "{ #x" + sender_pubkey + " }:bv[384]"
                    # Custom streams (i13+) last, matching the apply-time
                    # fee-query overlay order in consensus/engine.py.
                    for k, v in custom_tau_inputs.items():
                        fee_query_inputs[k] = v
                fee_outputs = admission_tau.step_multi(
                    fee_query_inputs, source=sender_pubkey,
                )
                estimated_fee_total += fees.parse_consensus_fee(
                    fee_outputs.get(tau_defs.CONSENSUS_FEE_STREAM_INDEX),
                    context="queue fee-query",
                ) + fees.parse_custom_fee(
                    fee_outputs.get(tau_defs.CUSTOM_FEE_STREAM_INDEX),
                    context="queue fee-query",
                )
                if tx_type == TX_TYPE_APPROVAL_REQUEST:
                    from commands.getapprovalpreview import _o5_allows

                    # Apply drops a request whose transfer the policy already
                    # allows: the o5 rules and the sender's own clause, which
                    # the registry holds apart from the step.
                    if _o5_allows(fee_outputs) and not _sender_clause_blocks(
                        tip_view, sender_pubkey, fee_query_inputs,
                        admission_tau.budget,
                    )[0]:
                        return _qt_err(
                            "APPROVAL_NOT_NEEDED",
                            "The sender's policy allows this transfer with no votes. "
                            "Send it as an ordinary transfer.",
                            request_id=admission_eval.data["request_id"],
                        )
                facts.fee_estimated = True
            except FeeRuleError as fee_exc:
                return _qt_err(
                    "FEE_RULE_ERROR",
                    f"Consensus fee rule failure: {fee_exc}",
                )
            except Exception:
                if admission_tau.isolated:
                    # A context that could not answer is not an estimate of
                    # zero: admitting on it would quote a fee the block then
                    # charges differently. Reported by the handlers below.
                    raise
                logger.warning(
                    "Fee-query estimation failed; estimate stays %s (engine is authoritative).",
                    estimated_fee_total, exc_info=True,
                )

        # Evaluation is over; the context goes before anything is queued.
        admission_tau.close()

        # --- Post-Tau Processing ---
        # Note: We do NOT increment sequence number or update balances here anymore.
        # This is now an ingestion-only phase. State mutation happens during mining.

        if all_validated_transfers:
            logger.info(
                "Validated %s transfers (dry-run). State will be updated upon mining.",
                len(all_validated_transfers),
            )
            # for from_addr, to_addr, amt in all_validated_transfers:
            #     if not chain_state.update_balances_after_transfer(from_addr, to_addr, amt):
            #         return (
            #             "FAILURE: Transaction invalid. "
            #             f"Could not apply transfer ({from_addr[:10]}... -> {to_addr[:10]}..., amount {amt})."
            #         )

        # --- Fee cap + best-effort funds check (user_tx only) ---
        # The engine re-derives and charges the fee authoritatively at
        # block application; this layer is anti-spam. The estimate can
        # diverge only for fee rules that violate the documented
        # determinism constraint (i2/i3/i4 are mocked at apply time).
        if tx_type in FEE_BEARING_TX_TYPES:
            if estimated_fee_total > fee_limit_int and not estimate:
                return _qt_err(
                    "FEE_LIMIT_TOO_LOW",
                    f"required estimated fee {estimated_fee_total}, fee_limit {fee_limit_int}",
                    required_fee=estimated_fee_total,
                    fee_limit=fee_limit_int,
                )
            sum_amounts = sum(amt for _, _, amt in all_validated_transfers)
            sender_balance = chain_state.get_balance(sender_pubkey)
            if sender_balance < sum_amounts + estimated_fee_total:
                return _qt_err(
                    "INSUFFICIENT_FUNDS",
                    (
                        f"Sender balance {sender_balance} cannot cover transfers "
                        f"{sum_amounts} plus estimated fee {estimated_fee_total}."
                    ),
                    balance=sender_balance,
                    required=sum_amounts + estimated_fee_total,
                )

        tx_message_id, tx_canonical_blob = _compute_transaction_message_id(payload)

        # --- Evaluation ends here; everything below mutates state. -----------
        # A dry run returns the verdict now: before the mempool-capacity check
        # (a capacity fact about the node, not a verdict about this tx) and
        # before the two mutations.
        if dry_run:
            verdict = {
                "ok": True,
                "tx_hash": tx_message_id,
                "message": "Transaction would be admitted.",
                "admissible": True,
                "tx_type": tx_type,
            }
            if facts.fee_estimated:
                verdict["estimated_fee"] = str(estimated_fee_total)
                verdict["fee_limit"] = str(fee_limit_int)
            update_id = admission_eval.data.get("update_id")
            if update_id:
                verdict["update_id"] = update_id
            return verdict

        if db.count_mempool_txs() >= config.MAX_MEMPOOL_TXS:
            return _qt_err(
                "MEMPOOL_FULL",
                f"Mempool is full ({config.MAX_MEMPOOL_TXS} pending transactions). Please try again later.",
                current_count=db.count_mempool_txs(),
                limit=config.MAX_MEMPOOL_TXS
            )
        # Use canonical blob for storage to ensure consistency
        # Use milliseconds for received_at for better ordering resolution
        received_at = int(time.time() * 1000)
        db.add_mempool_tx(
            tx_canonical_blob, tx_message_id, received_at,
            fee_limit=fee_limit_int,
            estimated_fee=estimated_fee_total if tx_type in FEE_BEARING_TX_TYPES else 0,
            lane=classify_lane(payload),
        )
        chain_seq = chain_state.get_committed_sequence_number(sender_pubkey)
        if chain_seq > sequence_number:
            # A block used this sequence during admission. Its mempool
            # sweep ran before this row existed, so the row goes here.
            db.remove_mempool_by_hashes([tx_message_id])
            sealed_in = db.get_canonical_tx_location(tx_message_id)
            if sealed_in is not None:
                return _qt_ok(
                    tx_message_id,
                    message=f"Transaction confirmed in block {sealed_in['block_number']}.",
                    status="confirmed",
                    block_hash=sealed_in["block_hash"],
                    block_number=sealed_in["block_number"],
                )
            return _qt_err(
                "INVALID_SEQUENCE",
                f"Invalid sequence number: a block used {sequence_number} during admission "
                f"(next is {chain_seq}).",
                expected=chain_seq,
                received=sequence_number,
            )
        logger.info("Transaction successfully queued in mempool.")
        if propagate:
            if network_bus is not None:
                svc = network_bus.get()
                if svc:
                    svc.broadcast_transaction(tx_canonical_blob, tx_message_id)
        msg = (
            "Transaction queued (empty transfer list)."
            if empty_transfer_list
            else "Transaction queued."
        )
        # Admission already derived the update_id for a consensus_rule_update
        # (via the same compute_update_id getupdateid uses) and returned it on
        # the result; hand it back so a wallet can track the proposal without a
        # second round trip (issue #23).
        extra = {}
        update_id = admission_eval.data.get("update_id")
        if update_id:
            extra["update_id"] = update_id
        return _qt_ok(tx_message_id, message=msg, **extra)

    except ValueError as e:
        return _qt_err("INVALID_PARAMS", f"Could not process transaction. {e}")
    except TauCommunicationError as e:
        logger.error("Tau rule validation failed: %s", e)
        return _qt_err("TX_REJECTED", f"Transaction rejected by Tau. {e}")
    except tau_admission.StepRefused as e:
        # The engine refused this request's own inputs, against committed state:
        # the same refusal wherever they run.
        return _qt_err("TX_REJECTED", f"Transaction rejected by Tau. {e}")
    except tau_admission.EstimateBusy as e:
        logger.info("Fee estimate refused: %s", e)
        # The sender did not get the slot, so its retry costs it nothing.
        estimate_started = None
        return _estimate_busy()
    except tau_admission.AdmissionTimeout as e:
        logger.warning("Admission evaluation timed out: %s", e)
        return _qt_err(
            "ADMISSION_TIMEOUT",
            f"Transaction evaluation timed out after {admission_tau.budget:g}s "
            f"and was rejected.",
            timeout_seconds=admission_tau.budget,
        )
    except tau_admission.AdmissionUnavailable as e:
        # Operational. Never answered from the in-process interpreter instead:
        # that is the shared evaluator an admission context exists to replace.
        logger.warning("Admission evaluation unavailable: %s", e)
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "Transaction validation is temporarily unavailable; please resubmit.",
        )
    except Exception as e:
        logger.exception("An unexpected error occurred in queue_transaction: %s", e)
        return _qt_err("INTERNAL_ERROR", "An unexpected server error occurred.")
    finally:
        admission_tau.close()
        if estimate_started is not None:
            _estimate_buckets.charge(sender_pubkey,
                                     _estimate_buckets.clock() - estimate_started)


def execute(raw_command: str, container):
    """
    Executes the sendtx command.
    Expected format: sendtx <json_payload>
    """
    prefix = 'sendtx '
    if not raw_command.lower().startswith(prefix):
        return api_response.error_response(
            "sendtx",
            "Invalid sendtx format. Use sendtx '{\"0\":...}'.",
            "INVALID_PARAMS",
        )

    json_blob = raw_command[len(prefix):].strip()
    logger.debug("Received sendtx payload: %s", json_blob)

    try:
        result = queue_transaction(json_blob)
    except Exception as exc:
        logger.exception("sendtx queue failed")
        return api_response.error_response("sendtx", str(exc), "INTERNAL_ERROR")

    if result.get("ok"):
        data = public_result(result)
        del data["ok"]
        data = {"message": data.pop("message", "Transaction queued."), **data}
        if result.get("status") == "confirmed":
            data["status"] = "confirmed"
            data["block_hash"] = result["block_hash"]
            data["block_number"] = result["block_number"]
        return api_response.success_response("sendtx", data)
    return api_response.error_response(
        "sendtx",
        result.get("message", "Transaction rejected."),
        result.get("code", "TX_REJECTED"),
        details=result.get("details"),
    )
