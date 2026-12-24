import contextlib
import copy
import hashlib
import json
import logging
import math
import os
import threading
import time
from typing import NamedTuple


import config
import chain_state
import db
import tau_admission
import tau_defs
import tau_manager
import tau_native
from tau_manager import parse_tau_output
import utils
from errors import TauCommunicationError
from consensus import fees, sender_policy, step_inputs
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
from consensus.approvals import (
    APPROVAL_TX_TYPES,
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
from network.protocols import TAU_MAX_TX_BYTES_BY_TYPE
import api_response
from rate_limit import KeyedBuckets, RecentAnswers, WaitersFull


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


# A clause that does not build drops the admission policy worker and its cache,
# so each sender gets a few such builds at once, then one each cooldown.
_CLAUSE_BUILD_MAX_KEYS = 4096
_CLAUSE_BUILD_MAX_ANSWER_BYTES = 16 * 1024 * 1024
# A signed transaction whose clause did not build keeps its answer until it
# expires, at most this long: the expiry of each wallet and script here fits.
_SIGNED_FAILURE_MAX_SECONDS = 3600.0
_SIGNED_FAILURE_MAX_BYTES = 16 * 1024 * 1024
# An equal share for each sender, so only the bound of senders drops the kept
# copies of another sender.
_SIGNED_FAILURE_SENDER_BYTES = _SIGNED_FAILURE_MAX_BYTES // _CLAUSE_BUILD_MAX_KEYS
_SIGNED_MARK_BYTES = 32


class _ClauseBuildLimits:
    """The tokens of each sender and the answers about its failed clauses.

    A sender can fail at most `failures + 1` builds in one cooldown, so the
    answers of all of them stay until they expire, unless the table is full.
    At most `failures` requests of one sender wait for the build of a clause.
    `signed_failures` marks a signed transaction of a sender whose clause
    did not build with an answer that cannot change, so a copy of it takes no
    token. `signed_answers` keeps the answers of these transactions while they
    fit in the share of the sender.
    """

    def __init__(self, failures: int, cooldown: float, clock=time.monotonic):
        self.settings = (failures, cooldown)
        self.tokens = KeyedBuckets(float(failures), 1.0 / float(cooldown),
                                   _CLAUSE_BUILD_MAX_KEYS, clock=clock)
        self.failed = RecentAnswers(failures + 1, float(cooldown), _CLAUSE_BUILD_MAX_KEYS,
                                    _CLAUSE_BUILD_MAX_ANSWER_BYTES, clock=clock,
                                    max_waiting=failures)
        # Only a failed build adds an entry, so this is the most entries that
        # one sender can add in the life of an entry.
        per_sender = failures + 1 + math.ceil(_SIGNED_FAILURE_MAX_SECONDS / cooldown)
        self.signed_failures = self._signed_table(per_sender, clock)
        self.signed_answers = self._signed_table(per_sender, clock)

    @staticmethod
    def _signed_table(per_sender: int, clock) -> RecentAnswers:
        return RecentAnswers(per_sender, _SIGNED_FAILURE_MAX_SECONDS, _CLAUSE_BUILD_MAX_KEYS,
                             _SIGNED_FAILURE_MAX_BYTES, clock=clock,
                             owner_bytes=_SIGNED_FAILURE_SENDER_BYTES)


_clause_build_clock = time.monotonic


def _clause_build_wall_clock() -> float:
    # A late look-up, so a fake `time.time` also reaches the envelope.
    return time.time()


_clause_build_limits_lock = threading.Lock()
_clause_build_limits_now: "_ClauseBuildLimits | None" = None


def _clause_build_limits() -> _ClauseBuildLimits:
    """The limits of the settings now, built at first use and after a change."""
    global _clause_build_limits_now
    authority = config.settings.authority
    wanted = (authority.clause_build_failures, authority.clause_build_cooldown)
    with _clause_build_limits_lock:
        if _clause_build_limits_now is None or _clause_build_limits_now.settings != wanted:
            _clause_build_limits_now = _ClauseBuildLimits(*wanted, clock=_clause_build_clock)
        return _clause_build_limits_now


def reset_clause_build_limits() -> None:
    """Forget every sender's failed builds and read the limits from config again."""
    global _clause_build_limits_now
    with _clause_build_limits_lock:
        _clause_build_limits_now = None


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


def _estimate_busy(message: str = "Another fee estimate is running on this node; please retry.") -> dict:
    return _qt_err("ESTIMATE_BUSY", message)


def _funds_refusal(sender_pubkey: str, required: int, purpose: str):
    """The rejection envelope when the committed balance is below `required`, or None."""
    balance = chain_state.get_committed_spendable_balance(sender_pubkey)
    if balance >= required:
        return None
    return _qt_err(
        "INSUFFICIENT_FUNDS",
        f"Sender balance {balance} cannot cover {purpose}.",
        balance=balance,
        required=required,
    )


def _admission_i2(address: str) -> str:
    """i2 (sender balance) for the admission-time Tau steps.

    The head balance, clamped to the width the rules declare. Mirrors
    consensus.engine's parent-snapshot `_parent_bal` so admission and apply feed
    the same shape; admission's value is an estimate (the tx may be included
    several blocks later), exactly like the advisory i5 timestamp.
    """
    try:
        value = int(chain_state.get_committed_spendable_balance(address))
    except (TypeError, ValueError):
        value = 0
    return str(max(0, min(value, tau_defs.MAX_TRANSFER_VALUE)))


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


def _prepare_transfer_inputs(transfer_entry, sender_pubkey) -> dict:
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

    return {
        'amount': amount,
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


def _approval_slot_feed(slots_active: bool) -> tuple:
    """Approval slot indices to feed, or empty while the feature is inactive.

    Feeding them only when active keeps a pre-activation node byte-identical:
    nothing references the slots, so nothing is fed, so no evaluation changes.
    The caller gives its own read of the tip: a block can commit between two reads.
    """
    if not slots_active:
        return ()
    return tau_defs.approval_slot_indices()


def _parked_transfer_inputs(sender_pubkey: str, request: dict, slots_active: bool,
                            admission_ts: int) -> dict:
    """Tau inputs of the step that prices an approval_request.

    Apply prices a parked transfer with its real transfer inputs, so admission
    feeds the same keys in the same order as the per-transfer step.
    """
    return step_inputs.transfer_inputs(
        request["amount"], _admission_i2(sender_pubkey),
        sender_pubkey, request["recipient_pubkey"], signer=sender_pubkey,
        customs={int(k): str(v)
                 for k, v in (request.get("custom_inputs") or {}).items()},
        slots={slot: "0" for slot in _approval_slot_feed(slots_active)},
        timestamp=admission_ts,
    )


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

    logger.info("Processing %s transfers...", len(transfers))
    for i, transfer_entry in enumerate(transfers):
        logger.debug("Processing transfer #%s: %s", i + 1, transfer_entry)
        try:
            transfer_input_dict = _prepare_transfer_inputs(transfer_entry, sender_pubkey)
            logger.debug("Transfer input dictionary: %s", transfer_input_dict)
            # Store the full integer amount for post-validation balance updates
            amount_int = transfer_input_dict['amount']
            validated_transfers.append((sender_pubkey, transfer_entry[1], amount_int))
            tau_inputs.append(transfer_input_dict)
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
        prior = chain_state.get_committed_rules_state()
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
        timeout=tau_native.admission_compile_timeout(),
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
    """What the last check of one request really ran, as opposed to what its mode allowed."""

    def __init__(self):
        self.unsigned = False
        self.start_check()

    def start_check(self) -> None:
        self.tau_steps = 0
        self.fee_estimated = False
        self._rebuilds_ended = chain_state.rebuilds_ended()
        self.rule_read_journal = False

    def start_journal_read(self) -> None:
        """Call this before a rule check that reads the journal or the in-process
        engine. Raises `_RulesChanged` while a rebuild makes them differ from the
        held state."""
        self.rule_read_journal = True
        if self.rebuild_overlaps():
            raise _RulesChanged()

    def rebuild_overlaps(self) -> bool:
        """True when a rebuild makes the verdict on the rule text worthless."""
        return chain_state.rebuild_overlaps(
            self._rebuilds_ended, reads_journal=self.rule_read_journal)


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

    def __init__(self, *, candidate_rules=(), estimate=False, facts=None, precheck=None):
        import tau_admission
        self.isolated = tau_admission.enabled()
        self._candidates = tuple(c for c in candidate_rules if c)
        self._estimate = estimate
        self._precheck = precheck
        self._context = None
        self.facts = facts if facts is not None else _TauFacts()

    @property
    def budget(self) -> float:
        """The time limit of the next step. In a repeated check it shrinks."""
        return tau_admission.default_budget()

    def _ctx(self):
        if self._context is None:
            import tau_admission
            self._context = tau_admission.open_context(
                candidate_rules=self._candidates, budget=self.budget,
                label="estimate" if self._estimate else "admission",
                estimate=self._estimate, precheck=self._precheck,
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
            outputs = self._ctx().step(inputs, recheck=True)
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
    """(blocked, detail) for the sender's own policy parts on one transfer's inputs."""
    parts = sender_policy.policy_parts(tip_view.clause_for, sender_pubkey)
    return _policy_call(lambda: sender_policy.policy_blocks(
        parts, values, pool="admission", timeout=budget
    ))


def _clause_build_rate_limited(wait: float) -> dict:
    seconds = max(1, math.ceil(wait))
    return _qt_err(
        "RATE_LIMITED",
        f"Clauses of this sender are refused here for {seconds} s. Retry after that time.",
        retry_after=seconds,
    )


def _clause_digest(body) -> str:
    return hashlib.sha256(repr(body).encode("utf-8")).hexdigest()


def _clause_build_outcome(body, budget):
    """(refusal, build): the rejection envelope when `body` does not build as
    a clause, or None, and its `tau_policy.PolicyBuild`."""
    build = _policy_call(lambda: sender_policy.clause_build(
        body, pool="admission", timeout=budget
    ))
    if build.ok:
        return None, build
    from tau_native import strip_ansi
    return _qt_err(
        "TX_REJECTED",
        f"Transaction rejected by Tau (rule validation). {strip_ansi(str(build.error)).strip()}",
    ), build


def _clause_build_error(body, budget):
    """The rejection envelope when `body` does not build as a clause, or None."""
    return _clause_build_outcome(body, budget)[0]


class _SignedCopy(NamedTuple):
    """A signed transaction in one request: the digest of its signed bytes,
    the clock time of the request, and the clock time at which the envelope
    starts to refuse the transaction as expired, or `now` plus or minus
    `_SIGNED_FAILURE_MAX_SECONDS` when that time is further away."""
    digest: bytes
    now: float
    until: float


def _signed_copy_at(digest: bytes, expires_at: int, wall: float,
                    now: float) -> _SignedCopy:
    """The copy in a request whose envelope was checked at `wall`, the same
    moment as `now` of the clause build clock. `until` stays within
    `_SIGNED_FAILURE_MAX_SECONDS` of `now`, so any int expiry gives a float."""
    # The envelope accepts a copy in the whole second of its expiry. An int
    # compares exactly with a float, so a huge expiry gives a verdict.
    end = expires_at + 1
    if end > wall + _SIGNED_FAILURE_MAX_SECONDS:
        return _SignedCopy(digest, now, now + _SIGNED_FAILURE_MAX_SECONDS)
    if end < wall - _SIGNED_FAILURE_MAX_SECONDS:
        return _SignedCopy(digest, now, now - _SIGNED_FAILURE_MAX_SECONDS)
    return _SignedCopy(digest, now, now + expires_at + 1 - wall)


def _signed_copy(payload: dict, wall: float, now: float) -> _SignedCopy:
    digest = hashlib.sha256(_get_signing_message_bytes(payload)).digest()
    return _signed_copy_at(digest, payload["expiration_time"], wall, now)


def _signed_copy_refusal() -> dict:
    return _qt_err(
        "TX_REJECTED",
        "Transaction rejected by Tau (rule validation). "
        "The clause of this signed transaction did not build.",
    )


def _signed_copy_answer(limits, key, signed):
    """The answer of a marked copy of a signed transaction, or None."""
    if signed is None or not limits.signed_failures.answer(
            key, signed.digest, now=signed.now):
        return None
    known = limits.signed_answers.answer(key, signed.digest, now=signed.now)
    return copy.deepcopy(known) if known is not None else _signed_copy_refusal()


def _remember_signed_failure(limits, key, signed, refusal) -> None:
    if signed is None:
        return
    ttl = min(signed.until - signed.now, _SIGNED_FAILURE_MAX_SECONDS)
    if ttl > 0:
        limits.signed_failures.remember(key, signed.digest, True, _SIGNED_MARK_BYTES,
                                        ttl=ttl, now=signed.now)
        limits.signed_answers.remember(key, signed.digest, copy.deepcopy(refusal),
                                       _SIGNED_MARK_BYTES + len(json.dumps(refusal)),
                                       ttl=ttl, now=signed.now)


def _clause_build_early_refusal(body, sender_pubkey, *, signed=None):
    """The answer of `_clause_build_refusal` that needs no build, or None.

    It takes no token, claims nothing and waits for nothing, so it can come
    before the Tau steps. While another request of the sender builds the same
    clause, it gives None: that request waits for the build later.
    """
    limits = _clause_build_limits()
    key = sender_pubkey.lower()
    answer = _signed_copy_answer(limits, key, signed)
    if answer is not None:
        return answer
    known, claimed = limits.failed.peek(key, _clause_digest(body))
    if known is not None:
        return copy.deepcopy(known)
    if claimed:
        return None
    wait = limits.tokens.seconds_until_token_if_known(key)
    if wait:
        return _clause_build_rate_limited(wait)
    return None


def _clause_build_refusal(body, budget, sender_pubkey, *, signed=None):
    """The rejection envelope when `body` does not build as a clause, or None.

    The build holds one token of the sender and gives it back only when the
    clause builds, so requests at the same time cannot pass the limit. The
    sender's repeat of a clause that did not build gets the same answer for one
    cooldown, with no token and no build. A request over the limit of waiting
    requests of the sender gets `RATE_LIMITED` at once, with no token.

    `signed` is the `_signed_copy` of the transaction. A copy of a signed
    transaction whose clause did not build, with an answer that cannot change,
    gets no token and no build until that transaction expires. It gets the
    same answer while the answer fits in the share of the sender, else
    `_signed_copy_refusal`. The marks are read at the time of the request, the
    same time as the expiry in the envelope.

    A build that ends with an engine code that a limit can give
    (`PolicyBuild.limit_code`), or a build that a second call can change
    (`PolicyBuild.retry`), keeps its answer for one cooldown only and marks no
    signed transaction.
    """
    limits = _clause_build_limits()
    key = sender_pubkey.lower()
    answer = _signed_copy_answer(limits, key, signed)
    if answer is not None:
        return answer
    body_digest = _clause_digest(body)
    try:
        known, claimed = limits.failed.claim(key, body_digest, budget)
    except WaitersFull:
        return _clause_build_rate_limited(limits.tokens.seconds_until_token(key))
    if known is not None:
        return copy.deepcopy(known)
    try:
        wait = limits.tokens.take_or_wait(key)
        if wait:
            return _clause_build_rate_limited(wait)
        refusal, build = _clause_build_outcome(body, budget)
        if refusal is None:
            limits.tokens.give(key)
            return None
        limits.failed.remember(key, body_digest, copy.deepcopy(refusal),
                               len(body_digest) + len(json.dumps(refusal)))
        # Only an answer that cannot change marks a signed transaction.
        if not build.limit_code and not build.retry:
            _remember_signed_failure(limits, key, signed, refusal)
        return refusal
    finally:
        if claimed:
            limits.failed.release(key, body_digest)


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


def _admission_candidate(tx_type: str, operations: dict, admission_eval) -> str | None:
    """The revision an isolated admission context plans for, or None."""
    if not tau_admission.enabled() or tx_type != "user_tx":
        return None
    rule_value = operations.get("0")
    if (isinstance(rule_value, str) and rule_value.strip()
            and not (admission_eval.data or {}).get("o5_clause_action")):
        return rule_value.strip()
    return None


def _carries_rule_text(tx_type: str, operations: dict, admission_eval) -> bool:
    """True when admission checked a rule text of the transaction against the
    rules of its head: an op "0" rule, a consensus revision or a clause body."""
    if tx_type == "consensus_rule_update":
        return True
    if tx_type in (TX_TYPE_RULE_OFFER, TX_TYPE_RULE_OFFER_ACCEPT, TX_TYPE_RULE_CHANGE_REQUEST):
        return bool((admission_eval.data or {}).get("clause_body"))
    rule_value = operations.get("0") if tx_type == "user_tx" else None
    return isinstance(rule_value, str) and bool(rule_value.strip())


def _rule_refusal(tx_type: str, operations: dict, admission_eval, admission_tau, *,
                  tau_force_test: bool, skip_tau_eval: bool,
                  clause_refusal) -> dict | None:
    """The refusal of the rule text that the transaction carries, or None.

    `operations` holds the op "0" rule of a user_tx, or is empty.
    `clause_refusal(body)` gives the refusal of a policy clause body, or None.
    Raises the admission exceptions that `_tau_failure_verdict` maps, and
    `_RulesChanged` when a rebuild blocks a check that needs the journal.
    """
    if tx_type in (TX_TYPE_RULE_OFFER, TX_TYPE_RULE_OFFER_ACCEPT):
        return clause_refusal((admission_eval.data or {}).get("clause_body"))

    if tx_type == TX_TYPE_RULE_CHANGE_REQUEST:
        clause_body = (admission_eval.data or {}).get("clause_body")
        if clause_body:
            return clause_refusal(clause_body)
        return None

    if tx_type != "user_tx" or "0" not in operations:
        return None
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
            return clause_refusal((admission_eval.data or {}).get("o5_clause_body"))
        return None
    if not rule_text:
        return None
    if tau_force_test:
        logger.info("TAU_FORCE_TEST=1: skipping Tau rule validation.")
        return None
    if admission_tau.isolated and not skip_tau_eval:
        admission_tau.facts.start_journal_read()
        # An evaluator from the committed journal meets each type commitment
        # of the chain. A fresh process has no such history, and the
        # in-process mirror is not the form that the authority runs.
        refusal = _revision_refusal(admission_tau.revise(rule_text))
        if refusal is None:
            logger.info("Tau rule validation successful (admission context).")
        return refusal

    # apply_block compiles the rule only at its activation height. The
    # isolated compile finds a parse or overflow error before the mempool.
    # Only the test switch skips it: no unchecked rule enters the mempool.
    if not tau_manager.tau_ready.is_set():
        logger.warning("Tau is not ready; rule admission refused.")
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "Rule validation is temporarily unavailable; please resubmit.",
        )
    try:
        prior_spec = chain_state.get_committed_rules_state()
        # The killable subprocess is the only op-"0" compile path: an
        # in-process compile can hang where the watchdog cannot see it. The
        # bound is below the client socket timeout, so the refusal arrives.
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
        # A transient spawn failure (EMFILE, ENOMEM). No fall back to the
        # unbounded in-process path: the client can resubmit.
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

    # A fresh process has no type commitments and does no shrinking, so the
    # prepared rule that apply feeds is checked on the runtime baseline too.
    # It runs Tau in this process, so a request with no Tau run skips it.
    if not skip_tau_eval:
        admission_tau.facts.start_journal_read()
        return _preflight_prepared_rule(rule_text)
    return None


def _tau_failure_verdict(exc: BaseException, budget: float) -> dict | None:
    """The sendtx verdict for an exception of a Tau admission step, or None."""
    if isinstance(exc, tau_admission.RequestRefused):
        return exc.verdict
    if isinstance(exc, TauCommunicationError):
        logger.error("Tau rule validation failed: %s", exc)
        return _qt_err("TX_REJECTED", f"Transaction rejected by Tau. {exc}")
    if isinstance(exc, tau_admission.StepRefused):
        # A fresh full-width evaluator refused the same inputs too, so every
        # node refuses them. A shrunk-only refusal is ADMISSION_UNAVAILABLE.
        return _qt_err("TX_REJECTED", f"Transaction rejected by Tau. {exc}")
    if isinstance(exc, tau_admission.AdmissionTimeout):
        logger.warning("Admission evaluation timed out: %s", exc)
        return _qt_err(
            "ADMISSION_TIMEOUT",
            f"Transaction evaluation timed out after {budget:g}s "
            f"and was rejected.",
            timeout_seconds=budget,
        )
    if isinstance(exc, tau_admission.AdmissionUnavailable):
        # Operational. Never answered from the in-process interpreter instead:
        # that is the shared evaluator an admission context exists to replace.
        logger.warning("Admission evaluation unavailable: %s", exc)
        return _qt_err(
            "ADMISSION_UNAVAILABLE",
            "Transaction validation is temporarily unavailable; please resubmit.",
        )
    return None


# Hex characters of a BLS12-381 G2 signature.
_SIGNATURE_HEX_LENGTH = 192


def _check_tx_envelope(payload: dict, now: float | None = None, *,
                       unsigned: bool = False) -> dict | None:
    """Shape, wall-clock expiry and BLS signature checks, in the order sendtx
    reports them. The `_qt_err` verdict, or None when the envelope is sound.
    `now` is the wall time of the request (None: the time of the check).
    `unsigned` is for a draft: its size counts the signature it will get."""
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
    current_time = int(time.time() if now is None else now)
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

    if tx_type != "user_tx":
        signed = {**payload, "signature": "0" * _SIGNATURE_HEX_LENGTH} if unsigned else payload
        size = len(_canonicalize_transaction(signed).encode("utf-8"))
        cap = TAU_MAX_TX_BYTES_BY_TYPE[tx_type]
        if size > cap:
            return _qt_err(
                "TX_TOO_LARGE",
                f"Transaction is {size} bytes; peers drop a {tx_type} over {cap} bytes.",
                size=size,
                limit=cap,
            )

    if tx_type == "user_tx":
        if 'operations' not in payload or not isinstance(payload['operations'], dict):
            return _qt_err("INVALID_PARAMS", "Missing or invalid 'operations' in user_tx.")
    elif 'operations' in payload:
        return _qt_err("INVALID_PARAMS", f"A {tx_type} carries no 'operations'; only a user_tx does.")

    if unsigned:
        return None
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
# Checks of one transaction before sendtx or the restore gives up on a chain
# that keeps moving.
_HEAD_ATTEMPTS = 3
# The longest total wait of one restore job for rebuilds. The time of its checks
# does not count. A replay on the in-process engine can take minutes, and the
# thread of the restore has no other work.
_REBUILD_WAIT_SECONDS = 600.0


def readmit_orphaned_transactions(txs: list) -> dict:
    """Put an orphaned branch's transactions back in the mempool, but only the
    ones this node would still admit: block building never checks signatures, so
    whatever lands here can be mined as it stands.

    The checks run on the committed tip, with the rule checks of sendtx: a rule
    that fails on this tip, or that no check can judge now, is dropped.
    Sequence checks, capacity checks and insertion share the admission window.
    The checks run again when the head moves before the window. A rule check
    that needs the journal waits, with no lock held, while a rebuild blocks it.
    No broadcast or eviction of rows already queued. Returns
    {"restored": [tx_hash], "dropped": {tx_hash: code}}; every drop is also
    recorded for gettxstatus. Never raises.
    """
    restored: list = []
    dropped: dict = {}
    details: dict = {}

    def drop(tx_hash: str, code: str, message: str) -> None:
        logger.warning("Reorg restore dropped %s: %s %s", tx_hash, code, message)
        dropped[tx_hash] = code
        details[tx_hash] = (code, message)

    try:
        from consensus.facade import TipAdmissionView

        budget = int(config.REORG_RESTORE_MAX_VERIFY)
        candidates = []
        for tx in txs:
            if not isinstance(tx, dict):
                continue
            try:
                tx_hash, blob = _compute_transaction_message_id(tx)
            except Exception:
                logger.warning("Orphaned transaction could not be hashed; skipped.", exc_info=True)
                continue
            if len(candidates) >= budget:
                drop(tx_hash, "RESTORE_LIMIT",
                     f"Reorg restore verifies at most {budget} transactions.")
                continue
            candidates.append((tx_hash, tx, blob))

        senders: dict = {}
        for _hash, tx, _blob in candidates:
            senders.setdefault(_sender_key(tx), len(senders))
        candidates.sort(key=lambda e: (senders[_sender_key(e[1])], _sequence_key(e[1])))

        stalled: set = set()
        wait_left = _REBUILD_WAIT_SECONDS
        for tx_hash, tx, blob in candidates:
            # A head that moves or a rebuild between the check and the window
            # can change the verdict, so the check runs again.
            checks = 0
            while checks < _HEAD_ATTEMPTS:
                facts = _TauFacts()
                checked_head = chain_state.get_committed_head_hash()
                # A later reorg can put it back on the chain.
                if db.get_canonical_tx_location(tx_hash) is not None:
                    break
                try:
                    verdict = _restore_verdict(tx, TipAdmissionView(), facts)
                    checks += 1
                except _RulesChanged:
                    # The check gave no verdict, so this try does not count.
                    wait_start = time.monotonic()
                    ended = chain_state.wait_for_rebuild(wait_left)
                    wait_left = max(0.0, wait_left - (time.monotonic() - wait_start))
                    if ended:
                        continue
                    drop(tx_hash, "ADMISSION_UNAVAILABLE",
                         "A reorg did not end in time for the reorg restore.")
                    break
                except Exception as exc:
                    checks += 1
                    logger.exception("Orphaned transaction %s could not be re-admitted: %s", tx_hash, exc)
                    verdict = _qt_err("INTERNAL_ERROR", "An unexpected server error occurred.")
                with chain_state.admission_window():
                    if (chain_state.get_committed_head_hash() != checked_head
                            or facts.rebuild_overlaps()):
                        continue
                    if verdict is not None:
                        drop(tx_hash, verdict["code"], verdict["message"])
                    else:
                        _insert_restored(tx_hash, tx, blob, stalled, restored, drop)
                break
            else:
                drop(tx_hash, "ADMISSION_UNAVAILABLE",
                     "The chain head kept changing during the reorg restore.")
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


def _restore_verdict(tx: dict, tip_view, facts: _TauFacts | None = None) -> dict | None:
    """The sendtx verdict of an orphaned transaction on the tip of `tip_view`,
    or None when sendtx would admit it. Raises `_RulesChanged` as `_rule_refusal`."""
    from consensus.admission import validate_mempool_admission

    verdict = _check_tx_envelope(tx)
    if verdict is not None:
        return verdict
    admission_tau = None
    try:
        admission = validate_mempool_admission(tx, tip_view)
        if not admission.is_valid:
            return _qt_err(admission.code or "TX_REJECTED", admission.error)
        tx_type = tx.get("tx_type", "user_tx")
        operations = tx.get("operations", {}) if tx_type == "user_tx" else {}
        candidate = _admission_candidate(tx_type, operations, admission)
        admission_tau = _AdmissionTau(candidate_rules=(candidate,) if candidate else (),
                                      facts=facts)
        # The sender limit is for new requests. A restore takes no token and
        # reads no answer of the limit.
        return _rule_refusal(
            tx_type, operations, admission, admission_tau,
            tau_force_test=tau_manager.is_force_test_enabled(), skip_tau_eval=False,
            clause_refusal=lambda body: _clause_build_error(body, admission_tau.budget),
        )
    except (tau_admission.RequestRefused, TauCommunicationError,
            tau_admission.StepRefused, tau_admission.AdmissionUnavailable) as exc:
        return _tau_failure_verdict(exc, tau_admission.default_budget())
    finally:
        if admission_tau is not None:
            admission_tau.close()


def _sender_key(tx: dict) -> str:
    sender = tx.get("sender_pubkey")
    return sender if isinstance(sender, str) else ""


def _sequence_key(tx: dict) -> int:
    seq = tx.get("sequence_number")
    return seq if isinstance(seq, int) else -1


def _insert_restored(tx_hash: str, tx: dict, blob: str, stalled: set,
                     restored: list, drop) -> None:
    """Insert one checked orphaned transaction. The restore gives each sender's
    transactions in sequence order. Callers hold the admission window."""
    sender = tx["sender_pubkey"]
    chain_seq = chain_state.get_committed_sequence_number(sender)
    available = db.get_pending_sequences(sender)
    seq = tx["sequence_number"]
    reach = chain_seq
    while reach in available:
        reach += 1
    if seq < chain_seq:
        drop(tx_hash, "INVALID_SEQUENCE",
             f"Sequence {seq} was used on the winning branch (next is {chain_seq}).")
        return
    if seq > reach:
        drop(tx_hash, "INVALID_SEQUENCE",
             f"Sequence gap: {seq} would wait on {reach}, which is not queued.")
        return
    if db.get_mempool_entry(tx_hash) is not None:
        restored.append(tx_hash)
        return
    lane = classify_lane(tx)
    if sender in stalled or not db.mempool_has_room(lane):
        stalled.add(sender)
        drop(tx_hash, "MEMPOOL_FULL", "Mempool is full; restore never evicts.")
        return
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
        return
    restored.append(tx_hash)


def _next_sequence(sender_pubkey: str, below: int | None = None) -> int:
    """The sequence number after the committed one and the sender's pending rows.

    With `below`, only pending rows under that sequence number count.
    """
    expected = chain_state.get_committed_sequence_number(sender_pubkey)
    pending = db.get_pending_sequence(sender_pubkey, below=below)
    if pending is not None and pending >= expected:
        return pending + 1
    return expected


class _RulesChanged(Exception):
    """A block or a rebuild changed what this admission checked a rule text against."""


def _rules_in_force(payload: dict) -> tuple:
    """What the verdict on the rule text of `payload` depends on."""
    host_patch = payload.get("host_contract_patch")
    # The activation of the approval slots audits the clauses of each account.
    audits_clauses = isinstance(host_patch, dict) and "approval_slots_active" in host_patch
    return chain_state.get_committed_rules_in_force(
        payload["sender_pubkey"], all_clauses=audits_clauses)


def queue_transaction(json_blob: str, propagate: bool = True, *,
                      dry_run: bool = False, skip_tau_eval: bool = False,
                      estimate: bool = False, draft: bool = False) -> dict:
    """Validate a transaction and (unless dry_run) queue it in the mempool.

    The flags give the forms of checktx (docs/developer_cli.md). Flags on this one
    function keep a dry-run verdict equal to the sendtx verdict by construction.
    `skip_tau_eval` exists because in-process Tau steps intern addresses and advance time.
    `draft` lets a plain dry run take a transaction with no `signature` key.

    When a block changes the rules during the check of a rule text, or a rebuild
    that blocks rule checks ends in that time, the whole check runs again. All
    checks share one time budget: the client waits. A rebuild can block for longer
    than the client waits, so a blocked check gets a refusal.
    """
    if draft and (not dry_run or estimate):
        raise ValueError("a draft is only for a plain dry run")
    facts = _TauFacts()
    deadline = time.monotonic() + tau_native.admission_compile_timeout()
    verdict = None
    for attempt in range(_HEAD_ATTEMPTS):
        started = time.monotonic()
        facts.start_check()
        bound = tau_native.admission_deadline(deadline) if attempt else contextlib.nullcontext()
        try:
            with bound:
                verdict = _queue_transaction(
                    json_blob, propagate, dry_run=dry_run, skip_tau_eval=skip_tau_eval,
                    estimate=estimate, draft=draft, facts=facts,
                )
            queued = verdict["ok"] and not dry_run
            # A refusal and a dry run also need the journal of the held state.
            if queued or not (facts.rule_read_journal and facts.rebuild_overlaps()):
                break
        except _RulesChanged:
            pass
        verdict = None
        if facts.rule_read_journal and chain_state.rule_checks_blocked():
            verdict = _qt_err(
                "ADMISSION_UNAVAILABLE",
                "A reorg runs on this node, so it cannot check the rule now; please resubmit.",
            )
            break
        now = time.monotonic()
        # The next check takes about as long as this one.
        if now + (now - started) > deadline:
            break
    # A later check has less than the full budget, so its timeout is no
    # verdict on the rule.
    if verdict is None or (attempt and verdict.get("code") == "ADMISSION_TIMEOUT"):
        verdict = _qt_err(
            "ADMISSION_UNAVAILABLE",
            "The rules changed during admission; please resubmit.",
        )
    if dry_run:
        verdict["tau_evaluated"] = facts.tau_steps > 0
        verdict["fee_checked"] = facts.fee_estimated
        verdict["unsigned"] = facts.unsigned
    return verdict


def _queue_transaction(json_blob: str, propagate: bool, *, dry_run: bool,
                       skip_tau_eval: bool, estimate: bool, draft: bool,
                       facts: _TauFacts) -> dict:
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
    facts.unsigned = draft and 'signature' not in payload
    # The expiry and the marks of failed copies use one time for the request.
    request_wall, request_now = _clause_build_wall_clock(), _clause_build_clock()
    envelope_error = _check_tx_envelope(payload, now=request_wall,
                                        unsigned=facts.unsigned)
    if envelope_error is not None:
        return envelope_error
    sender_pubkey = payload['sender_pubkey']
    sequence_number = payload['sequence_number']
    fee_limit_int = fees.parse_fee_limit(payload['fee_limit'])
    tx_type = payload.get("tx_type", "user_tx")

    # Read before the first account read: a later head shows up in the window.
    # The head comes before the rules, so no new head goes with old rules.
    admission_head = chain_state.get_committed_head_hash()
    admission_rules = _rules_in_force(payload)
    expected_seq = _next_sequence(sender_pubkey)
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
    from consensus.admission import TipKeyModes, validate_mempool_admission
    from consensus.facade import TipAdmissionView
    tip_view = TipAdmissionView()
    # The custom input parse refuses exactly the keys that admission refuses.
    key_modes = TipKeyModes.read(tip_view)

    try:
        admission_eval = validate_mempool_admission(payload, tip_view, key_modes=key_modes)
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
        reserved_ops = key_modes.reserved_operation_keys()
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
                if idx in tau_defs.RESERVED_STREAMS or idx in reserved_ops:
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
    try:
        admission_candidate = _admission_candidate(tx_type, operations if has_rules else {},
                                                   admission_eval)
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
        refusal = _funds_refusal(sender_pubkey, floor, "transfers and a fee")
        if refusal is not None:
            return refusal
    precheck = None
    if all_validated_transfers and not estimate:
        # A fee is never below 0: the final funds check asks for this or more.
        transfer_sum = sum(amt for _, _, amt in all_validated_transfers)
        precheck = lambda: _funds_refusal(sender_pubkey, transfer_sum, f"transfers {transfer_sum}")
    estimate_started = None
    if estimate:
        if not _estimate_buckets.admit(sender_pubkey):
            return _estimate_busy("This sender used its share of fee estimates; please retry.")
        estimate_started = _estimate_buckets.clock()
    admission_tau = _AdmissionTau(
        candidate_rules=(admission_candidate,) if admission_candidate else (),
        estimate=estimate, facts=facts, precheck=precheck,
    )

    # Advisory block timestamp for i5 at admission (see _admission_timestamp).
    # Read once: every step of one request is judged at the same moment.
    admission_ts = _admission_timestamp()
    # A draft has no signature of the sender, so it reads and sets no mark.
    signed = (None if facts.unsigned
              else _signed_copy(payload, request_wall, request_now))

    # Built after the funds check: a sender that cannot pay uses no build.
    # The answers of the limit that need no build come before the Tau steps.
    clause_builds = []

    def plan_clause_build(body):
        clause_builds.append(body)
        return _clause_build_early_refusal(body, sender_pubkey, signed=signed)

    try:
        refusal = _rule_refusal(
            tx_type, operations if has_rules else {}, admission_eval, admission_tau,
            tau_force_test=tau_force_test, skip_tau_eval=skip_tau_eval,
            clause_refusal=plan_clause_build,
        )
        if refusal is not None:
            return refusal

        if tx_type in ("user_tx", TX_TYPE_RETRACTABLE_TRANSFER):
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

                        # i2 is the HEAD balance: apply feeds one parent-block
                        # balance to the whole block, and a balance rule must
                        # agree with apply. i5 is advisory here.
                        tau_input_stream_values = step_inputs.transfer_inputs(
                            tau_input_dict['amount'], _admission_i2(sender_pubkey),
                            tau_input_dict['from_addr'], tau_input_dict['to_addr'],
                            signer=sender_pubkey,
                            customs=custom_tau_inputs,
                            slots={slot: "0"
                                   for slot in _approval_slot_feed(key_modes.slots_active)},
                            timestamp=admission_ts,
                        )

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
                        sender_pubkey, admission_eval.data, key_modes.slots_active,
                        admission_ts,
                    )
                else:
                    # i2 is the sender's head balance here too, matching the
                    # engine's transfer-less fee-query step (issue #20).
                    fee_query_inputs = step_inputs.fee_query_inputs(
                        _admission_i2(sender_pubkey), sender_pubkey, admission_ts,
                        customs=custom_tau_inputs,
                    )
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
            required_funds = sum_amounts + estimated_fee_total
            refusal = _funds_refusal(
                sender_pubkey, required_funds,
                f"transfers {sum_amounts} plus estimated fee {estimated_fee_total}",
            )
            if refusal is not None:
                return refusal

        for body in clause_builds:
            refusal = _clause_build_refusal(body, admission_tau.budget, sender_pubkey,
                                            signed=signed)
            if refusal is not None:
                return refusal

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

        # A block apply and a reorg take the same lock, so no head change runs
        # between the insert and the sequence check below.
        with chain_state.admission_window():
            settled = chain_state.settle_owed_sweep()
            pending = db.count_mempool_txs()
            if not settled:
                # The insert removes the settled rows before it evicts
                # a pending row.
                pending -= db.count_settled_pending_mempool_txs()
            if pending >= config.MAX_MEMPOOL_TXS:
                return _qt_err(
                    "MEMPOOL_FULL",
                    f"Mempool is full ({config.MAX_MEMPOOL_TXS} pending transactions). Please try again later.",
                    current_count=pending,
                    limit=config.MAX_MEMPOOL_TXS
                )
            # A rebuild that aborts leaves the head equal, so the head does not
            # decide here. A used sequence number needs no new check: the insert
            # below answers that case.
            if (_carries_rule_text(tx_type, operations if has_rules else {}, admission_eval)
                    and chain_state.get_committed_sequence_number(sender_pubkey)
                    <= sequence_number
                    and (facts.rebuild_overlaps()
                         or _rules_in_force(payload) != admission_rules)):
                raise _RulesChanged()
            if chain_state.get_committed_head_hash() != admission_head:
                # A next sequence above this one means that a block used it.
                # The check after the insert answers that case.
                next_seq = _next_sequence(sender_pubkey, below=sequence_number)
                if next_seq < sequence_number or (
                    next_seq == sequence_number
                    and tx_type in FEE_BEARING_TX_TYPES
                    and chain_state.get_committed_spendable_balance(sender_pubkey)
                    < required_funds
                ):
                    return _qt_err(
                        "ADMISSION_UNAVAILABLE",
                        "The chain head changed during admission; please resubmit.",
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
                    # The row is in the mempool, so the sender must not count
                    # the transaction as refused.
                    try:
                        svc.broadcast_transaction(tx_canonical_blob, tx_message_id)
                    except Exception as e:
                        logger.warning("Transaction %s is queued, but its broadcast failed: %s",
                                       tx_message_id, e, exc_info=True)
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

    except _RulesChanged:
        raise
    except tau_admission.RequestRefused as e:
        return e.verdict
    except ValueError as e:
        return _qt_err("INVALID_PARAMS", f"Could not process transaction. {e}")
    except tau_admission.EstimateBusy as e:
        logger.info("Fee estimate refused: %s", e)
        # The sender did not get the slot, so its retry costs it nothing.
        estimate_started = None
        return _estimate_busy()
    except (TauCommunicationError, tau_admission.StepRefused,
            tau_admission.AdmissionUnavailable) as e:
        return _tau_failure_verdict(e, admission_tau.budget)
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
