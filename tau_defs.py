"""
Constants for Tau Interaction using Bitvectors

This module is simplified to reflect the new boolean validation model.
"""

import re
from dataclasses import dataclass, field
from typing import Optional


# --- Stream table ------------------------------------------------------------
# One row for each stream of the node. `key` is the name in node code.
# `engine_name` is the name in the running spec.

_NUMBERED_NAME = re.compile(r"([io])(\d+)")
_NAME_PREFIX = {"in": "i", "out": "o"}


@dataclass(frozen=True)
class Stream:
    key: str            # "transfer.amount"
    engine_name: str    # "i1"
    direction: str      # "in" or "out"
    width: Optional[int]  # bits, or None when the node fixes no width
    # The number of a numbered engine name, or None, as for `u`.
    index: Optional[int] = field(init=False, compare=False)

    def __post_init__(self):
        match = _NUMBERED_NAME.fullmatch(self.engine_name)
        object.__setattr__(self, "index", int(match.group(2)) if match else None)


_AMOUNT = 24
_PUBKEY = 384
_TIME = 64
_FLAG = 16

STREAMS: tuple[Stream, ...] = (
    Stream("rule_update", "i0", "in", None),
    Stream("transfer.amount", "i1", "in", _AMOUNT),
    Stream("transfer.balance", "i2", "in", _AMOUNT),
    Stream("transfer.sender", "i3", "in", _PUBKEY),
    Stream("transfer.recipient", "i4", "in", _PUBKEY),
    Stream("transfer.time", "i5", "in", _TIME),
    Stream("block.height", "i6", "in", _TIME),
    Stream("block.time", "i7", "in", _TIME),
    # i8, i9 and i11 carry a node-local text id, so they have no fixed width.
    Stream("block.proposer", "i8", "in", None),
    Stream("block.parent", "i9", "in", None),
    Stream("block.proof_ok", "i10", "in", _FLAG),
    Stream("block.claims", "i11", "in", None),
    Stream("transfer.signer", "i12", "in", _PUBKEY),
    Stream("block.proposer_key", "i13", "in", _PUBKEY),
    Stream("block.stake", "i14", "in", _TIME),
    Stream("block.mode", "i15", "in", _FLAG),
    Stream("transfer.cooldown", "i16", "in", _TIME),
    *(Stream("approvals.slot%d" % n, "i%d" % (17 + n), "in", _PUBKEY)
      for n in range(1, 9)),
    Stream("rule_ack", "o0", "out", None),
    Stream("settled", "o1", "out", _AMOUNT),
    Stream("funds_ok", "o2", "out", _AMOUNT),
    Stream("distinct_ok", "o3", "out", _FLAG),
    Stream("nonzero_ok", "o4", "out", _AMOUNT),
    Stream("policy", "o5", "out", _AMOUNT),
    Stream("block_valid", "o6", "out", _FLAG),
    Stream("eligible", "o7", "out", _FLAG),
    Stream("custom_fee", "o8", "out", _AMOUNT),
    Stream("consensus_fee", "o9", "out", _AMOUNT),
    Stream("u", "u", "out", None),
)

_BY_KEY = {s.key: s for s in STREAMS}


def stream(key: str) -> Stream:
    """The row of a key. KeyError for an unknown key."""
    return _BY_KEY[key]


def input_stream(key) -> Optional[Stream]:
    """The input row of a table key such as `transfer.amount`, or None."""
    row = _BY_KEY.get(key) if isinstance(key, str) else None
    return row if row is not None and row.direction == "in" else None


def numbered_index(name, direction: str) -> Optional[int]:
    """The number of a numbered engine name of this direction, or None.

    Custom streams such as `i26` have no row, but the engine names them the same way.
    """
    match = _NUMBERED_NAME.fullmatch(name) if isinstance(name, str) else None
    if match is None or match.group(1) != _NAME_PREFIX[direction]:
        return None
    return int(match.group(2))


def numbered_name(index, direction: str) -> str:
    """The engine name of stream number `index`, such as `o5`."""
    return f"{_NAME_PREFIX[direction]}{index}"


def worker_input_name(key) -> str:
    """The engine name that a worker session feeds for an input key.

    A table key gives its engine name, a text that starts with `i` stays, and
    any other key gets the prefix `i`.
    """
    row = input_stream(key)
    if row is not None:
        return row.engine_name
    if isinstance(key, str) and key.startswith("i"):
        return key
    return numbered_name(key, "in")


def decode_tau_int(text: str) -> int:
    """The int of a Tau output literal. ValueError for text that is no literal.

    It takes a `result:` prefix, a `{ #x0a }:bv[24]` wrapper, `#b` and `#x`
    radixes and plain decimals. Each caller chooses its own answer for bad text.
    """
    val = text.strip()
    if val.startswith("result:"):
        val = val[7:].strip()
    if val.startswith("{") and "}" in val:
        val = val[val.find("{") + 1: val.find("}")].strip().rstrip(",")
    if val.startswith("#b"):
        return int(val[2:], 2)
    if val.startswith("#x"):
        return int(val[2:], 16)
    return int(val)


# --- Generic Logical Values ----
# These are the primary values returned by validation logic.
TAU_VALUE_ZERO = "0"    # Represents logical false, failure, or zero.
TAU_VALUE_ONE = "1"     # Represents logical true, success, or one.

# --- Failure/Success Codes from Tau ---
# The new bitvector-based transaction validation returns a single boolean on o1.
# 0 for any failure, 1 for success.
TRANSACTION_VALIDATION_FAIL = TAU_VALUE_ZERO
TRANSACTION_VALIDATION_SUCCESS = TAU_VALUE_ONE

# --- Success / Acknowledgement Codes for other operations ---
# --- Success / Acknowledgement Codes for other operations ---
ACK_RULE_PROCESSED = TAU_VALUE_ONE
ACK_RULE_PROCESSED_SBF = TAU_VALUE_ONE

# --- Legacy Error Codes (Mapped to Generic Failure 0) ---
FAIL_INSUFFICIENT_FUNDS_SBF = TAU_VALUE_ZERO
FAIL_SRC_EQ_DEST_SBF = TAU_VALUE_ZERO
FAIL_ZERO_AMOUNT_SBF = TAU_VALUE_ZERO
FAIL_INVALID_FORMAT_SBF = TAU_VALUE_ZERO
FAIL_INVALID_SBF = TAU_VALUE_ZERO

# --- Transfer value width ---
# i1 (amount) and i2 (balance) are typed bv[24] by the SHIPPED application rules
# (rules/01, rules/03, rules/04), so 16777215 is the largest value they can carry.
# The host used to range-check both against DEFAULT_RULE_BV_WIDTH (64) instead,
# accepting amounts the rules then silently truncated mod 2^24 —
# tau_manager.normalize_rule_bitvector_sizes would have rewritten the widths, but
# it is short-circuited in production by preprocess_spec_text.
#
# Narrowing the HOST to match the rules is the safe direction: it is pure
# admission tightening, with no rule text, no vote and no state-hash effect.
# Widening the RULES to bv[64] is the unsafe one — rule files are replayed through
# i0 and accumulate into _application_rules_state, which is hashed into every
# block, so editing them diverges a restarted node from a running one.
TRANSFER_VALUE_BV_WIDTH = stream("transfer.amount").width
MAX_TRANSFER_VALUE = (1 << TRANSFER_VALUE_BV_WIDTH) - 1

# o5 (user policy) and o8 (user custom fee) are the same width as the transfer
# value streams. Per-stream bitvector typing is process-global and sticky: the
# first unit that types o5 pins the interpreter, so a later bv[16] clause
# leaves get_interpreter failing for everyone. User rules, clause bodies and
# governance revisions are all reject-unless-annotated bv[24] at admission and
# apply (consensus/approvals.py::screen_policy_widths).
# o9 is pinned by the shipped genesis consensus rules; advertised here so
# wallets stop scraping rule text for widths.
USER_POLICY_BV_WIDTH = stream("policy").width
CUSTOM_FEE_BV_WIDTH = stream("custom_fee").width
CONSENSUS_FEE_BV_WIDTH = stream("consensus_fee").width

# Frozen constants `getgovernance` returns as `stream_widths`. Not inferred
# from live spec text — a poisoned chain must not teach wallets the wrong width.
HOST_STREAM_WIDTHS = {
    stream(key).engine_name: stream(key).width
    for key in ("transfer.amount", "transfer.balance", "policy",
                "custom_fee", "consensus_fee")
}

# --- Transaction expiry ---
# Every transaction carries `expire_at_height`: the first height at which it is
# too late to include it. Height is the expiry a proposer cannot lie about --
# `expiration_time` is checked at apply against the block TIMESTAMP, which the
# proposer chooses within the clock tolerance, so a proposer can hold a
# transaction past its owner's deadline or bury one that should still be live.
# A height cannot be backdated without the block itself being invalid.
#
# The window matches approval requests (consensus/approvals.py), which have
# lived with it: far enough ahead that an honest sender is never caught by it,
# near enough that a mempool cannot hold a transaction indefinitely.
TX_EXPIRY_MAX_WINDOW_BLOCKS = 10_000
# What a client picks when the user does not: roughly a day of blocks.
DEFAULT_TX_EXPIRY_BLOCKS = 1_000

# --- Tau Pin/Stream Names (Symbolic, for clarity in wrapper logic) ---
# Inputs
TAU_INPUT_STREAM_RULES = stream("rule_update").engine_name
TAU_INPUT_STREAM_AMOUNT = stream("transfer.amount").engine_name
TAU_INPUT_STREAM_BALANCE = stream("transfer.balance").engine_name
TAU_INPUT_STREAM_FROM_ID = stream("transfer.sender").engine_name
TAU_INPUT_STREAM_TO_ID = stream("transfer.recipient").engine_name

# Outputs
TAU_OUTPUT_STREAM_RULES = stream("rule_ack").engine_name
TAU_OUTPUT_STREAM_VALIDATION_RESULT = stream("settled").engine_name

# --- User Policy Stream ---
# o5 rules are per-account clauses. o8 fee rules share one spec, so each must be fenced to its
# author with `(i12[t]:bv[384] = { #x<own pubkey> }:bv[384]) -> ( ... )` (UNSCOPED_USER_RULE), or it
# would charge every account; i4/i5 are real at admission and apply, so they may gate rules.
#
# Semantics:
#   o5 = 0       -> explicit block (user policy rejects transfer)
#   o5 = 1       -> explicit allow  (user policy approves transfer)
#   o5 missing   -> no user policy triggered -> allow
#
# Enforced at BOTH mempool admission (commands/sendtx.py) AND block apply
# (consensus/engine.py, fee-era transfer loop): a transfer is allowed only if
# o1 passes AND (o5 absent OR o5 != 0). A policy block on ANY transfer rejects
# the WHOLE user_tx (no partial execution). Malformed/unparseable o5 fails
# closed (parse_tau_output -> 0 -> block).
#
# Width: every o5 (and o8) occurrence must be `o5[t]:bv[24]`, and every literal
# assigned to them must be a bv[24] literal. Untyped `o5[t] = 0` is how a stray
# width gets inferred process-wide. Screened at admission and hard-rejected at
# apply (WIDTH_MISMATCH).
USER_POLICY_STREAM_INDEX = stream("policy").index
USER_POLICY_BLOCK_VALUE = 0
USER_POLICY_ALLOW_VALUE = 1

# An account's rule-change guard lives in the clause registry beside its o5
# clause, at this stream index. It is not an output stream: the top of the
# uint32 range is never a real stream, and offers can only target o5.
RULE_CHANGE_GUARD_INDEX = 0xFFFFFFFF

# i1 of a guard evaluation: which policy change is being judged.
RULE_CHANGE_KIND_SET_POLICY = 1
RULE_CHANGE_KIND_REVOKE_POLICY = 2
RULE_CHANGE_KIND_ACCEPT_OFFER = 3
RULE_CHANGE_KIND_SET_GUARD = 4
RULE_CHANGE_KIND_REVOKE_GUARD = 5

# Authority chain: R(L) judges changes to R(L-1). R0 is the o5 policy, R1 the
# guard above. An account may hold one chain of its own and one per policy part.
MAX_AUTHORITY_LEVELS = 8
ACCOUNT_CHAIN = 0
# A part's chain sits below the policy part indices, one 256-slot block per part.
PART_CHAIN_INDEX_BASE = 0xFFFE0000

# Kinds beyond the level-0 trio: set R(L) = 2L+2, revoke R(L) = 2L+3.
_AUTHORITY_KIND_BASE = 2
RULE_CHANGE_KIND_MAX = 2 * MAX_AUTHORITY_LEVELS + 3


def _is_int_in(value, low: int, high: int) -> bool:
    return (not isinstance(value, bool) and isinstance(value, int)
            and low <= value <= high)


def authority_index(level: int, chain: int = ACCOUNT_CHAIN) -> int:
    """Registry stream index of R(level) on `chain` (0 = account-wide, p = part p)."""
    if not _is_int_in(level, 1, MAX_AUTHORITY_LEVELS):
        raise ValueError(f"authority level must be 1..{MAX_AUTHORITY_LEVELS}")
    if not _is_int_in(chain, ACCOUNT_CHAIN, MAX_POLICY_PARTS):
        raise ValueError(f"authority chain must be 0..{MAX_POLICY_PARTS}")
    if chain == ACCOUNT_CHAIN:
        return RULE_CHANGE_GUARD_INDEX - (level - 1)
    return PART_CHAIN_INDEX_BASE + (chain << 8) + level


def authority_slot(index: int) -> Optional[tuple[int, int]]:
    """(chain, level) of the rule at registry `index`, or None."""
    if isinstance(index, bool) or not isinstance(index, int):
        return None
    level = RULE_CHANGE_GUARD_INDEX - index + 1
    if 1 <= level <= MAX_AUTHORITY_LEVELS:
        return ACCOUNT_CHAIN, level
    chain, level = divmod(index - PART_CHAIN_INDEX_BASE, 256)
    if 1 <= chain <= MAX_POLICY_PARTS and 1 <= level <= MAX_AUTHORITY_LEVELS:
        return chain, level
    return None


def is_authority_index(index: int) -> bool:
    return authority_slot(index) is not None


def is_authority_kind(kind: int) -> bool:
    return (not isinstance(kind, bool) and isinstance(kind, int)
            and RULE_CHANGE_KIND_SET_GUARD <= kind <= RULE_CHANGE_KIND_MAX)


def is_authority_set_kind(kind: int) -> bool:
    return is_authority_kind(kind) and kind_target(kind)[1] == "set"


def kind_target(kind: int) -> tuple[int, str]:
    """(target level, op) of a change kind; op is "set", "revoke" or "accept"."""
    if isinstance(kind, bool) or not isinstance(kind, int) \
            or not RULE_CHANGE_KIND_SET_POLICY <= kind <= RULE_CHANGE_KIND_MAX:
        raise ValueError(f"invalid rule-change kind: {kind!r}")
    if kind == RULE_CHANGE_KIND_SET_POLICY:
        return 0, "set"
    if kind == RULE_CHANGE_KIND_REVOKE_POLICY:
        return 0, "revoke"
    if kind == RULE_CHANGE_KIND_ACCEPT_OFFER:
        return 0, "accept"
    offset = kind - _AUTHORITY_KIND_BASE
    return offset // 2, "set" if offset % 2 == 0 else "revoke"


def authority_kind(op: str, level: int) -> int:
    """Kind for `op` ("set" or "revoke") on R(level), 1 <= level <= MAX_AUTHORITY_LEVELS."""
    authority_index(level)
    if op == "set":
        return _AUTHORITY_KIND_BASE + 2 * level
    if op == "revoke":
        return _AUTHORITY_KIND_BASE + 2 * level + 1
    raise ValueError(f"invalid authority op: {op!r}")


# A rule's own escape delay is a registry entry below the part chains. A request
# lives at most 10,000 blocks, so a longer delay could never fire.
ESCAPE_NEVER = "never"
MAX_ESCAPE_DELAY_BLOCKS = 9000
ESCAPE_DELAY_INDEX_BASE = 0xFFFD0000


def escape_delay_index(chain: int, level: int) -> int:
    """Registry stream index of the delay of R(level) on `chain`; level 0 is
    policy part `chain` itself."""
    if not _is_int_in(level, 0, MAX_AUTHORITY_LEVELS):
        raise ValueError(f"authority level must be 0..{MAX_AUTHORITY_LEVELS}")
    if not _is_int_in(chain, ACCOUNT_CHAIN, MAX_POLICY_PARTS):
        raise ValueError(f"authority chain must be 0..{MAX_POLICY_PARTS}")
    if chain == ACCOUNT_CHAIN and level == 0:
        raise ValueError("the account-wide chain has no policy part")
    return ESCAPE_DELAY_INDEX_BASE + (chain << 8) + level


def escape_delay_slot(index: int) -> Optional[tuple[int, int]]:
    """(chain, level) of the delay entry at registry `index`, or None."""
    if isinstance(index, bool) or not isinstance(index, int):
        return None
    chain, level = divmod(index - ESCAPE_DELAY_INDEX_BASE, 256)
    if 0 <= chain <= MAX_POLICY_PARTS and 0 <= level <= MAX_AUTHORITY_LEVELS \
            and (chain, level) != (ACCOUNT_CHAIN, 0):
        return chain, level
    return None


def is_setting_index(index: int) -> bool:
    """True for registry entries that hold a setting rather than Tau text."""
    return escape_delay_slot(index) is not None


def default_escape_delay(level: int) -> Optional[int]:
    """Delay of a rule that registers none; None means never."""
    return RULE_CHANGE_DELAY_BLOCKS if level <= 1 else None


# A transfer passes only if every o5 policy part allows it. Part 1 is the o5 clause;
# parts 2..N sit near the top of the uint32 range, which no real stream uses,
# below the authority indices.
MAX_POLICY_PARTS = 8
DEFAULT_POLICY_PART = 1
# Comparisons over all parts of one account: bounds what one transfer evaluates.
MAX_ACCOUNT_POLICY_COMPARISONS = 128
POLICY_PART_INDEX_BASE = 0xFFFF0000

# i2 of a guard evaluation: the part a kind 1..3 change targets, or the chain a
# kind 4+ change targets (0 = account-wide).
RULE_CHANGE_PART_INPUT_INDEX = 2
RULE_CHANGE_PART_BV_WIDTH = 24


def policy_part_index(part: int) -> int:
    """Registry stream index of policy part `part`, 1 <= part <= MAX_POLICY_PARTS."""
    if isinstance(part, bool) or not isinstance(part, int) \
            or not DEFAULT_POLICY_PART <= part <= MAX_POLICY_PARTS:
        raise ValueError(f"policy part must be 1..{MAX_POLICY_PARTS}")
    if part == DEFAULT_POLICY_PART:
        return USER_POLICY_STREAM_INDEX
    return POLICY_PART_INDEX_BASE + part


def policy_part(index: int) -> Optional[int]:
    """The part whose clause lives at registry `index`, or None."""
    if isinstance(index, bool) or not isinstance(index, int):
        return None
    if index == USER_POLICY_STREAM_INDEX:
        return DEFAULT_POLICY_PART
    part = index - POLICY_PART_INDEX_BASE
    if DEFAULT_POLICY_PART < part <= MAX_POLICY_PARTS:
        return part
    return None


def is_policy_part_index(index: int) -> bool:
    return policy_part(index) is not None


def policy_part_indices() -> list:
    return [policy_part_index(p) for p in range(DEFAULT_POLICY_PART, MAX_POLICY_PARTS + 1)]


# Blocks after which a parked rule-change request may release without approvals.
RULE_CHANGE_DELAY_BLOCKS = 1000

# Bounds the clause builds one block's release sweep may run.
MAX_RULE_CHANGE_RELEASES_PER_BLOCK = 8

# --- Fee Streams ---
# o8: user CUSTOM FEE output stream (application rules, user-deployed).
# o9: CONSENSUS FEE output stream (consensus rules, governance-voted).
# Like i5/o5, the i8/i9 consensus ABI inputs below and the o8/o9 fee
# outputs are separate namespaces and do not conflict.
#
# During each per-transfer Tau evaluation step the node reads both streams
# and adds them to the transaction's total fee:
#   total_fee = sum over steps of (o9 + o8)
# A transfer-less user_tx is charged via one dedicated fee-query step with
# the canonical mocked transfer inputs (i1=i2=i3=i4="0", i5=block
# timestamp, i12=sender pubkey).
#
# Parse policy (see consensus/fees.py):
#   o9 STRICT  — absent -> 0 (fee model inactive); present-but-invalid ->
#                FeeRuleError (consensus failure: proposer aborts the
#                round, validator defers the block).
#   o8 LENIENT — absent -> 0 silently; invalid -> 0 + loud warning.
#
# DETERMINISM CONSTRAINT for rule authors: during block apply the node feeds
# real values on i1 (amount), i3/i4 (from/to pubkeys bv[384]), i5 (block
# timestamp), i12 (sender pubkey bv[384]) and the tx's custom input streams
# (i13+). Custom streams are merged into the SAME per-transfer evaluation step
# at both mempool admission (commands/sendtx.py) and block apply
# (consensus/engine.py), in byte-identical overlay order, so a rule combining a
# custom stream (i13+) with the transfer fields (i1/i3/i4/i5/i12) is enforced
# identically at admission and apply — passphrase confirmation, 2FA flags,
# escrow conditions and multi-party approval all gate `sendtx`, not just apply.
# i2 (balance) is the sender's balance at the PARENT block, frozen for the whole
# block (issue #20), so proposer and verifier feed the same value and a
# balance-reading POLICY rule (o5) is deterministic across both. Two transfers
# from one sender in a block therefore see the SAME pre-block balance: a
# min-balance floor does not compound within a block, and the fee/balance
# re-check at block build remains the backstop.
#
# What remains is admission-estimate drift: admission evaluates i2 against the
# current head, and the tx may land several blocks later — the same advisory
# relationship i5 has. That drift only matters for FEES, where a wrong estimate
# is quoted to the sender and then charged differently at inclusion. So rule text
# reading i2 is rejected only when it also writes o8 (user fee), and consensus o9
# revisions reading i2 remain hard-rejected (see consensus/admission.py
# APPLY_MOCKED_INPUT_STREAMS). i3/i4/i5 are immutable per-transfer / consensus-
# injected, hence identical at admission and apply, and may be read freely
# (recipient whitelists on i4, time-locks on i5). Wallets cannot know the final
# fee without simulating the same rules; admission errors return the computed
# estimate (required_fee).
CUSTOM_FEE_STREAM_INDEX = stream("custom_fee").index
CONSENSUS_FEE_STREAM_INDEX = stream("consensus_fee").index

# Input Streams (additional)
TAU_INPUT_STREAM_TIMESTAMP = stream("transfer.time").engine_name

# System Reserved Streams
# 0..4 are core protocol streams; 5 is consensus timestamp injected by node (i5).
# Note: i5 is a reserved INPUT stream (consensus clock). o5 is the user policy
# OUTPUT stream — these are separate namespaces and do not conflict.
# i12 (sender pubkey, node-injected) is ALSO reserved as an operations key but is
# NOT in this set: this constant is shared with the engine, which uses it for
# other purposes, so i12 is screened explicitly at every ingest/apply site
# (commands/sendtx.py, consensus/admission.py, consensus/engine.py). User custom
# input streams therefore start at i13 (i12/i14/i15/i16 are screened explicitly
# at every ingest/apply site; i13 only under tau_validator_set).
RESERVED_STREAMS = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}

# --- Tau Consensus ABI v1 ---
# Blocks and consensus metadata injected for policy evaluation.

# Inputs
TAU_INPUT_STREAM_HEIGHT = stream("block.height").engine_name          # Block height (uint64 string)
TAU_INPUT_STREAM_CONSENSUS_TS = stream("block.time").engine_name      # Block timestamp (uint64 string)
TAU_INPUT_STREAM_PROPOSER = stream("block.proposer").engine_name      # Proposer identity (proposer_yid, lowercase hex string)
TAU_INPUT_STREAM_PARENT_HASH = stream("block.parent").engine_name     # Previous block hash (parent_hash_yid, lowercase hex string)
TAU_INPUT_STREAM_PROOF_OK = stream("block.proof_ok").engine_name      # Proof validation result from host (1 for valid, 0 for invalid)
TAU_INPUT_STREAM_CLAIMS = stream("block.claims").engine_name          # Endorsed claims summary (claims_yid, lowercase hex string)

# Outputs
TAU_OUTPUT_STREAM_BLOCK_VALID = stream("block_valid").engine_name  # Block validity verdict (1 for accept, 0 for reject)
TAU_OUTPUT_STREAM_ELIGIBLE = stream("eligible").engine_name        # Proposer eligibility verdict (1 for eligible, 0 for ineligible)

# --- Tau Consensus ABI v1.1 additions (stake-eligibility) ---
TAU_INPUT_STREAM_PROPOSER_STAKE = stream("block.stake").engine_name   # Proposer parent-state balance (uint64 string)
TAU_INPUT_STREAM_ELIGIBILITY_MODE = stream("block.mode").engine_name  # 0 = validator_set, 1 = stake (bv[16])

# --- Per-account transfer history (issue #21) ---
# i16: seconds since this sender's previous transfer, host-computed from the
# PARENT snapshot (bv[64]). Host-computed rather than the raw previous timestamp
# so a cooldown rule is a single comparison -- no bv subtraction, no underflow
# question, and no special case for "never sent":
#
#   always ((i12[t]:bv[384] = ME) -> (i16[t]:bv[64] < {900}:bv[64] -> o5[t] = 0)).
#
# COOLDOWN_NEVER_SENT is fed when the account has never sent, so any cooldown
# comparison passes. It also saturates a non-monotonic block timestamp, which
# would otherwise go negative and wrap to a huge value.
#
# Like i2 this is per-account mutable state, so a FEE rule reading it would
# compute a different fee at admission than at inclusion; it is screened out of
# o8/o9 rules for exactly the reason i2 is.
TAU_INPUT_STREAM_SINCE_LAST_TRANSFER = stream("transfer.cooldown").engine_name
COOLDOWN_STREAM_INDEX = stream("transfer.cooldown").index
COOLDOWN_NEVER_SENT = (1 << 63) - 1

# OFF by default, and flipping it is a CONSENSUS CHANGE requiring coordinated
# activation across the network -- same class as editing a rules/ file, not a
# per-node preference. Two things change together when it goes on:
#   1. the engine starts feeding i16, which can change an o5 verdict, and
#   2. i16 becomes a reserved operations key.
# Until then i16 stays an ordinary user custom stream, so rules already deployed
# against it keep working. This mirrors the "reserve i13 only under
# tau_validator_set" precedent: reserve a stream exactly when the node feeds it.
#
# Storage, persistence and the accounts column ship unconditionally ahead of the
# feed, so by the time this is switched on the history is already accumulated.
COOLDOWN_STREAM_ACTIVE = False

# --- Tau Consensus ABI v1.2 additions (Tau-encoded validator membership) ---
# Proposer BLS pubkey fed so a consensus rule can test set membership itself
# (o7 = 1 iff i13 equals one of the validator pubkey constants baked into the
# rule text). bv[384] = 96 hex chars; fed as a wrapped literal `{ #x.. }:bv[384]`
# via the engine/shrink path, or bare `#x..` via raw TauInterface (gen_genesis).
TAU_INPUT_STREAM_PROPOSER_PUBKEY = stream("block.proposer_key").engine_name

# Operations keys reserved OUTSIDE RESERVED_STREAMS (that set is shared with the
# engine for other purposes, so these are screened explicitly at every
# ingest/apply site: commands/sendtx.py, consensus/admission.py,
# consensus/engine.py). i12 = sender pubkey; i14/i15 = consensus stake/mode
# inputs. User custom input streams start at i13 (issue #16).
EXTRA_RESERVED_OPERATION_KEYS = (12, 14, 15)

# i13 is the proposer pubkey ONLY while the network runs eligibility_mode
# tau_validator_set: that is the one mode where the engine actually feeds i13
# (see TauConsensusEngine._build_consensus_input_streams), so it is the only mode
# where a user rule typing i13 at another width could poison process-global
# stream typing. Under validator_set / stake nothing feeds i13 and it stays an
# ordinary custom stream, so pre-existing user rules keep working.
TAU_VALIDATOR_SET_RESERVED_OPERATION_KEYS = (13,)


# --- Co-signature approval slots (i18..i25) ----------------------------------
# Streams the node fills with the public key of an approver who has actually
# submitted a verified vote on a parked transfer. A user policy rule tests them
# the way the wallet's multisig template tests a co-signer:
#
#   always ( ... && !(i18[t]:bv[384] = { #x<APPROVER> }:bv[384]) -> o5[t] = 0 ).
#
# They are WRITE-reserved and nothing more: a sender must never be able to put
# "18" in `operations` (that would let them forge their own approvals -- the live
# flaw in the wallet's escrow template, whose arbiter flag is a sender-supplied
# i13), but a registered o5 clause MUST be able to READ them or the feature has
# no point. So `reserved_operation_keys` governs writes and
# `rule_text_forbidden_input_streams` governs reads, per context.
#
# Width is FROZEN at bv[384] (a full pubkey; 0 = no vote). Per-stream bitvector
# typing is process-global and sticky, so one rule typing i18 at bv[384] and
# another at bv[24] leaves get_interpreter failing for everyone --
# measured, and it fails closed. The clause screen therefore rejects any slot
# occurrence not annotated at exactly bv[384], unannotated ones included.
APPROVAL_SLOT_BASE = stream("approvals.slot1").index
APPROVAL_SLOT_COUNT = sum(1 for s in STREAMS if s.key.startswith("approvals."))
APPROVAL_SLOT_BV_WIDTH = stream("approvals.slot1").width

# A parked request's own custom inputs (a 2FA code, a comment to a partner) live
# ABOVE the slot block. They must also clear the widest reserved set: i13 and i16
# become reserved under tau_validator_set and cooldown activation respectively,
# and a parked request can outlive the mode it was admitted under.
REQUEST_CUSTOM_INPUT_MIN = APPROVAL_SLOT_BASE + APPROVAL_SLOT_COUNT

# Rule-text screening contexts. Slots are readable in exactly one of them.
RULE_TEXT_CONTEXT_USER = "user_rule"
RULE_TEXT_CONTEXT_O5_CLAUSE = "o5_clause"
RULE_TEXT_CONTEXT_CONSENSUS = "consensus_revision"


def approval_slot_indices() -> tuple:
    """The approval slot stream indices, low to high."""
    return tuple(range(APPROVAL_SLOT_BASE, APPROVAL_SLOT_BASE + APPROVAL_SLOT_COUNT))


def reserved_operation_keys(
    eligibility_mode: str = "", approval_slots_active: bool = False
) -> tuple:
    """Operation keys a user_tx may not target, for the given eligibility mode.

    Every ingest/apply site must derive the set through this helper so admission,
    sendtx and block apply agree — a disagreement here is a consensus split.

    `approval_slots_active` comes from CONSENSUS STATE (the lifecycle manager's
    one-way activation flag, read from the parent snapshot), never from a module
    global: block apply deep-copies the lifecycle manager per candidate, so a
    global would leak across simulation, rollback and reorg.
    """
    keys = EXTRA_RESERVED_OPERATION_KEYS
    if eligibility_mode == "tau_validator_set":
        keys = keys + TAU_VALIDATOR_SET_RESERVED_OPERATION_KEYS
    if COOLDOWN_STREAM_ACTIVE:
        # Reserved only while the node actually feeds i16 (see above), so
        # pre-existing user rules using it keep working until activation.
        keys = keys + (COOLDOWN_STREAM_INDEX,)
    if approval_slots_active:
        # Reserved exactly when the node starts feeding them, mirroring the i13
        # and i16 precedents.
        keys = keys + approval_slot_indices()
    return keys


def rule_text_forbidden_input_streams(
    context: str = RULE_TEXT_CONTEXT_USER,
    eligibility_mode: str = "",
    approval_slots_active: bool = False,
) -> tuple:
    """Input stream NAMES that rule text of this kind may not reference.

    Split out from `reserved_operation_keys` because the two questions differ:
    writing a stream as an operation is always forbidden, while *reading* it from
    rule text depends on what the rule is. i12 is the standing example — reading
    the sender pubkey is how a policy rule scopes itself, only writing it as an
    operation is forbidden. Approval slots are the second: write-forbidden
    everywhere, readable only from a registered o5 clause.
    """
    keys = reserved_operation_keys(
        eligibility_mode, approval_slots_active=approval_slots_active
    )
    readable = {12}
    if context == RULE_TEXT_CONTEXT_O5_CLAUSE:
        readable |= set(approval_slot_indices())
    return tuple(f"i{idx}" for idx in keys if idx not in readable)
