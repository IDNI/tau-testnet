from typing import Any, Dict, List, Optional, Iterable, Union
import copy
import logging
import re
from dataclasses import asdict, dataclass

from consensus.rule_fragment import MAX_WIDTH
from consensus.serialization import compute_update_id
from consensus.rule_offers import RuleOfferLifecycleManager
from consensus.retractable import RetractableBook

logger = logging.getLogger(__name__)
from consensus.approvals import (
    ApprovalRequestLifecycleManager,
    audit_stream_collisions,
)
from consensus.recipient_policy import audit_receive_stream_collisions

VALIDATOR_DELTA_FIELDS = ("validator_additions", "validator_removals")

# Quorum policy grammar (shared by genesis tooling, admission, and the runtime).
# A policy is one canonical STRING: "majority", "supermajority", or "count:<N>"
# with N a decimal integer in [1, 999999999] (no leading zero, sign, or
# whitespace). The strict regex gives each semantic value exactly ONE byte
# representation, so update_ids and the consensus meta hash stay byte-stable.
QUORUM_COUNT_RE = re.compile(r"^count:([1-9][0-9]{0,8})$")


def quorum_count(policy: str) -> Optional[int]:
    """Return N for a canonical 'count:N' policy, else None."""
    if not isinstance(policy, str):
        return None
    m = QUORUM_COUNT_RE.match(policy)
    return int(m.group(1)) if m else None


def validate_quorum_policy(policy: Any) -> Optional[str]:
    """Return an error string if `policy` is not a deployable quorum policy, else
    None. Accepts 'majority', 'supermajority', and canonical 'count:N'. Rejects
    the empty string here (it is only legal as the internal 'genesis did not pin'
    sentinel, never as an authored/activated value)."""
    if not isinstance(policy, str):
        return "must be a string"
    if policy in ("majority", "supermajority"):
        return None
    if quorum_count(policy) is not None:
        return None
    return (
        "must be 'majority', 'supermajority', or 'count:N' "
        "(N a decimal integer 1..999999999, no leading zero)"
    )

# Eligibility-mode grammar (shared by genesis tooling, admission, and the
# runtime). Closed set of canonical strings so update_ids and the consensus
# meta hash stay byte-stable.
ELIGIBILITY_MODES = ("validator_set", "tau_validator_set", "stake")
DEFAULT_ELIGIBILITY_MODE = "validator_set"

# Modes where Tau's o7 is the BINDING proposer-eligibility authority: the host
# membership gate (proposer must be in active_validators) is bypassed in both the
# mining dry-run and block verification, and verify consults o7 (not just o6).
#   - "stake":             o7 evaluated against the proposer's parent-state balance.
#   - "tau_validator_set": o7 evaluated against the proposer pubkey (i13) tested
#                          for membership INSIDE the consensus rule itself.
# "validator_set" (default PoA) is NOT here: it keeps the host-enforced membership
# gate with o7 pinned to 1 by the rule.
TAU_AUTHORITATIVE_ELIGIBILITY_MODES = ("stake", "tau_validator_set")

# Every key a host_contract_patch may carry. Single source of truth: admission
# screens against this, and apply_host_contract_patch below reads exactly these.
#
# An unrecognised key used to be admitted, folded into the update_id, voted on,
# activated — and then silently ignored, because apply only reads known keys. So
# a proposal could look like it passed while doing nothing. There is no
# forward-compat argument for keeping that: a newer client's key would be honoured
# by upgraded nodes and ignored by older ones, which is a silent divergence with
# no hash mismatch to catch it. input_contract_version is equality-checked
# against 1 and has never been bumped, so there is no negotiation to lean on.
#
# NOTE: this is screened at ADMISSION only (one caller,
# consensus/admission._check_host_contract_patch). Block apply uses
# can_admit_update, which validates no patch — so an unknown key inside an
# already-scheduled update still activates-and-does-nothing, and a block carrying
# such a tx is still accepted. Closing that needs a symmetric check inside
# apply_host_contract_patch, which IS consensus-binding and needs an activation
# height. Tracked separately; deliberately not bundled here.
HOST_CONTRACT_PATCH_KEYS = frozenset({
    "proof_scheme",
    "fork_choice_scheme",
    "input_contract_version",
    "validator_additions",
    "validator_removals",
    "vote_quorum",
    "eligibility_mode",
    "fee_beneficiary",
    "max_rule_txs_per_block",
    "shared_rule_limits",
    "approval_slots_active",
    "recipient_policy_active",
})


def validate_approval_slots_active(value: Any) -> Optional[str]:
    """Approval-slot activation is a ONE-WAY switch to True.

    Turning it back off would un-reserve i18..i25 while requests and policy
    clauses still depend on them: a sender could then write their own approval
    slots and self-approve a parked transfer. So only `True` is a legal patch
    value, and `apply_host_contract_patch` additionally refuses a downgrade.
    """
    if value is not True:
        return "must be true; approval slots cannot be deactivated once active"
    return None


def validate_recipient_policy_active(value: Any) -> Optional[str]:
    """Receive-stream activation is a ONE-WAY switch to True, like the approval
    slots: turning it off would un-reserve the receive record while registered
    clauses still read it, and a sender could then answer the recipient's question for them.
    """
    if value is not True:
        return "must be true; the receive record cannot be deactivated once active"
    return None


def is_tau_authoritative_eligibility_mode(mode: Any) -> bool:
    """True when Tau o7 binds proposer eligibility (host membership gate off)."""
    return mode in TAU_AUTHORITATIVE_ELIGIBILITY_MODES


def validate_eligibility_mode(mode: Any) -> Optional[str]:
    """Return an error string if `mode` is not a deployable eligibility mode,
    else None. Rejects the empty string here (it is only legal as the internal
    'genesis did not pin' sentinel, never as an authored/activated value)."""
    if not isinstance(mode, str):
        return "must be a string"
    if mode in ELIGIBILITY_MODES:
        return None
    return "must be one of " + ", ".join(repr(m) for m in ELIGIBILITY_MODES)


# --- Fee beneficiary (issue #25) ---------------------------------------------
# Where the o9 consensus levy is credited. Absence means "the block proposer",
# which is what the engine has always hard-wired, so the default is the empty
# string and a default network's state hash is unchanged (see
# consensus_meta_hash below).
#
# The literal "proposer" is accepted as an explicit way to revert to the default
# and is normalized back to "" at activation, so one semantics has exactly one
# stored representation — the value is bound into update_id and the meta hash,
# where two spellings of the same thing would produce two different hashes.
DEFAULT_FEE_BENEFICIARY = ""
FEE_BENEFICIARY_PROPOSER = "proposer"


def validate_fee_beneficiary(value: Any) -> Optional[str]:
    """Return an error string if `value` is not a deployable fee beneficiary.

    Rejects the empty string: like eligibility_mode's sentinel, "" is only legal
    as the internal 'not set' marker, never as an authored value. Callers wanting
    the default spell it "proposer".
    """
    if not isinstance(value, str):
        return "must be a string"
    if value == FEE_BENEFICIARY_PROPOSER:
        return None
    if not value:
        return "must not be empty (use 'proposer' for the default)"
    try:
        normalize_validator_pubkey(value)
    except ValueError as exc:
        return f"must be 'proposer' or a 96-char lowercase hex pubkey ({exc})"
    return None


def normalize_fee_beneficiary(value: str) -> str:
    """Canonical stored form: "" for the proposer default, else the pubkey."""
    return "" if value == FEE_BENEFICIARY_PROPOSER else value


# Rule-bearing transactions permitted per block. Bounds how many interpreter
# rebuilds a validator must pay to verify one block: rebuild cost climbs
# steeply with specification complexity, and an unbounded count would let a
# proposer author a block that every validator times out on (COMM_TIMEOUT,
# then a watchdog kill). Governance-patchable via host_contract_patch, and
# bound into the consensus state hash only when non-default so pre-existing
# chains keep a byte-identical hash.
DEFAULT_MAX_RULE_TXS_PER_BLOCK = 8
MAX_MAX_RULE_TXS_PER_BLOCK = 1024


def validate_max_rule_txs_per_block(value: Any) -> Optional[str]:
    """Return an error string if `value` is not a deployable per-block rule
    budget, else None."""
    if isinstance(value, bool) or not isinstance(value, int):
        return "must be an integer"
    if value < 1:
        return "must be at least 1"
    if value > MAX_MAX_RULE_TXS_PER_BLOCK:
        return f"must be at most {MAX_MAX_RULE_TXS_PER_BLOCK}"
    return None


INT_LIMIT_MAX = 2**31 - 1


@dataclass(frozen=True)
class SharedRuleLimits:
    """Resource limits on the op-0 rules that accumulate in the shared spec."""

    occurrences: int = 10
    total_nodes: int = 80
    rule_nodes: int = 32
    rule_depth: int = 8
    rule_bytes: int = 1024
    width: int = MAX_WIDTH


DEFAULT_SHARED_RULE_LIMITS = SharedRuleLimits()

_SHARED_RULE_LIMIT_BOUNDS = {
    "occurrences": (0, INT_LIMIT_MAX),
    "total_nodes": (0, INT_LIMIT_MAX),
    "rule_nodes": (1, INT_LIMIT_MAX),
    "rule_depth": (1, INT_LIMIT_MAX),
    "rule_bytes": (1, INT_LIMIT_MAX),
    "width": (1, MAX_WIDTH),
}


def validate_shared_rule_limits(value: Any) -> Optional[str]:
    """Return an error string if `value` is not a full, in-range limits object."""
    if not isinstance(value, dict):
        return "must be an object"
    keys = set(value)
    expected = set(_SHARED_RULE_LIMIT_BOUNDS)
    if keys != expected:
        missing = sorted(expected - keys)
        extra = sorted(str(k) for k in keys - expected)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"unknown {', '.join(extra)}")
        return "must carry exactly " + ", ".join(sorted(expected)) + " (" + "; ".join(parts) + ")"
    for name, (low, high) in _SHARED_RULE_LIMIT_BOUNDS.items():
        item = value[name]
        if isinstance(item, bool) or not isinstance(item, int):
            return f"{name} must be an integer"
        if not low <= item <= high:
            return f"{name} must be between {low} and {high}"
    return None


def build_mechanism_metadata(
    vote_quorum: str,
    eligibility_mode: str = DEFAULT_ELIGIBILITY_MODE,
    fee_beneficiary: str = DEFAULT_FEE_BENEFICIARY,
    rule_offers_root: str = "",
    rule_clauses_root: str = "",
    max_rule_txs_per_block: int = DEFAULT_MAX_RULE_TXS_PER_BLOCK,
    approval_requests_root: str = "",
    approval_slots_active: bool = False,
    retractable_transfers_root: Optional[str] = None,
    faucet_amount: int = 0,
    recipient_policy_active: bool = False,
    shared_rule_limits: SharedRuleLimits = DEFAULT_SHARED_RULE_LIMITS,
    shared_rule_count: int = 0,
    shared_rule_nodes: int = 0,
) -> dict:
    """The `mechanism_specific_metadata` dict bound into the consensus meta hash.

    ONE implementation, called by both the runtime hash
    (ConsensusLifecycleManager.consensus_meta_hash) and the genesis generator.
    They must agree byte-for-byte or block 0 fails its own state-hash invariant
    on replay; this used to be two copies of the conditional carrying a
    "MUST match" comment, with gen_genesis hardcoding the default value instead
    of importing it.

    Non-default fields are included ONLY when set, so a network that never
    touches them hashes exactly as it did before the field existed.
    """
    mech = {"vote_quorum": vote_quorum}
    if eligibility_mode != DEFAULT_ELIGIBILITY_MODE:
        mech["eligibility_mode"] = eligibility_mode
    if fee_beneficiary != DEFAULT_FEE_BENEFICIARY:
        mech["fee_beneficiary"] = fee_beneficiary
    # Rule sharing: emitted ONLY once something has been offered or accepted, so
    # a chain that predates the feature keeps a byte-identical meta hash and
    # needs no regenesis. Once the first offer lands the keys appear, and a node
    # still running the old binary diverges loudly (state-hash mismatch -> block
    # rejected) rather than silently. gen_genesis calls this without them, so
    # block 0 is unaffected.
    if rule_offers_root:
        mech["rule_offers_root"] = rule_offers_root
        mech["rule_clauses_root"] = rule_clauses_root
    if max_rule_txs_per_block != DEFAULT_MAX_RULE_TXS_PER_BLOCK:
        mech["max_rule_txs_per_block"] = max_rule_txs_per_block
    # Co-signature approvals: same non-default gate, same reasoning. The flag is
    # emitted only once activated and the root only once a request exists, so a
    # chain that never turns the feature on hashes exactly as it did before the
    # fields existed, and gen_genesis (which calls this without them) is
    # unaffected.
    if approval_slots_active:
        mech["approval_slots_active"] = True
    if approval_requests_root:
        mech["approval_requests_root"] = approval_requests_root
    if faucet_amount:
        mech["faucet_amount"] = faucet_amount
    # Recipient-side policy: emitted only once activated, so a chain that never
    # turns it on hashes exactly as it did before the field existed.
    if recipient_policy_active:
        mech["recipient_policy_active"] = True
    # Always present, unlike the keys above: the feature has no activation gate,
    # so the empty-book root is part of every chain's genesis hash.
    if retractable_transfers_root is None:
        retractable_transfers_root = RetractableBook().root().hex()
    mech["retractable_transfers_root"] = retractable_transfers_root
    # Always present: the budget has no activation gate, so the limits and the
    # usage counters are part of every chain's hash from genesis.
    mech["shared_rule_limits"] = asdict(shared_rule_limits)
    mech["shared_rule_count"] = shared_rule_count
    mech["shared_rule_nodes"] = shared_rule_nodes
    return mech


# Network-wide quorum policy used when genesis does not pin one. The consensus
# tally MUST resolve to a deterministic value here and never read per-node
# config: two nodes with different TAU_VALIDATOR_VOTE_QUORUM would otherwise
# compute different approval thresholds and silently fork. The resolved policy
# is additionally bound into the consensus state hash (see
# ConsensusLifecycleManager.consensus_meta_hash) so any divergence surfaces as
# a hash mismatch rather than an undetected split.
DEFAULT_QUORUM_POLICY = "supermajority"


def _open_governance_admission() -> bool:
    """Lazy config read; must match network-wide (same fork caveat as quorum policy)."""
    try:
        import config as _config
        return bool(getattr(_config.settings.authority, "open_governance_admission", False))
    except Exception:
        return False


def normalize_validator_pubkey(pubkey: Any) -> str:
    """Return a canonical 96-character lowercase validator pubkey hex string."""
    if isinstance(pubkey, (bytes, bytearray)):
        pubkey = bytes(pubkey).hex()
    if not isinstance(pubkey, str):
        raise ValueError("validator pubkey must be a string")
    if pubkey.startswith("0x"):
        raise ValueError("validator pubkey must not have 0x prefix")
    if len(pubkey) != 96:
        raise ValueError(f"validator pubkey must be exactly 96 hex chars, got {len(pubkey)}")
    if pubkey != pubkey.lower():
        raise ValueError("validator pubkey must be lowercase hex")
    try:
        bytes.fromhex(pubkey)
    except ValueError as exc:
        raise ValueError("validator pubkey must be valid hex") from exc
    return pubkey


def normalize_validator_set(validators: Optional[Iterable[Any]]) -> set[str]:
    if not validators:
        return set()
    return {normalize_validator_pubkey(validator) for validator in validators}


def normalize_validator_delta(values: Any, field_name: str) -> List[str]:
    if values is None:
        return []
    if not isinstance(values, list):
        raise ValueError(f"{field_name} must be a list")
    try:
        return sorted({normalize_validator_pubkey(value) for value in values})
    except ValueError as exc:
        raise ValueError(f"{field_name}: {exc}") from exc

@dataclass
class ConsensusRuleUpdate:
    rule_revisions: List[str]
    activate_at_height: int
    host_contract_patch: Optional[Dict[str, Union[int, str, bool, List[str]]]] = None
    proposer_pubkey: Optional[str] = None

    @property
    def update_id(self) -> bytes:
        return compute_update_id(
            revisions=self.rule_revisions,
            activate_at_height=self.activate_at_height,
            patch=self.host_contract_patch
        )
        
    @property
    def update_id_hex(self) -> str:
        return self.update_id.hex()

@dataclass
class ConsensusRuleVote:
    update_id: bytes
    approve: bool

def parse_consensus_rule_update(tx: Dict[str, Any]) -> Optional[ConsensusRuleUpdate]:
    """
    Parse a transaction dictionary into a ConsensusRuleUpdate if it matches the schema.
    Read rule_revisions, activate_at_height and host_contract_patch from ROOT
    fields only; a nested `payload` is unsigned data.
    """
    if tx.get("tx_type") != "consensus_rule_update":
        return None

    revisions = tx.get("rule_revisions")
    if not isinstance(revisions, list):
        return None

    activate_at = tx.get("activate_at_height")
    if not isinstance(activate_at, int):
        try:
            activate_at = int(activate_at)
        except Exception:
            return None

    patch = tx.get("host_contract_patch")
    if patch is not None and not isinstance(patch, dict):
        return None

    proposer_pubkey = tx.get("sender_pubkey")
    if not isinstance(proposer_pubkey, str):
        proposer_pubkey = None

    return ConsensusRuleUpdate(
        rule_revisions=revisions,
        activate_at_height=activate_at,
        host_contract_patch=patch,
        proposer_pubkey=proposer_pubkey
    )

def parse_consensus_rule_vote(tx: Dict[str, Any]) -> Optional[ConsensusRuleVote]:
    """
    Parse a transaction dictionary into a ConsensusRuleVote if it matches the schema.
    Read update_id and approve from ROOT fields only; a nested `payload` is unsigned data.
    """
    if tx.get("tx_type") != "consensus_rule_vote":
        return None

    update_id_str = tx.get("update_id")
    if not isinstance(update_id_str, str):
        return None

    try:
        update_id = bytes.fromhex(update_id_str)
        if len(update_id) != 32:
            return None
    except ValueError:
        return None

    approve = tx.get("approve", True)  # Default to true for approvals
    if not isinstance(approve, bool):
        if str(approve).lower() == "false" or approve == 0:
            approve = False
        else:
            approve = True

    return ConsensusRuleVote(
        update_id=update_id,
        approve=approve
    )

class ConsensusLifecycleManager:
    """
    Manages the lifecycle of Governance consensus updates: 
    Pending -> Scheduled -> Active -> Archival.
    Also handles duplicate rejection according to Phase 2 rules.
    """
    def __init__(self, 
                 pending_updates: Optional[List[bytes]] = None,
                 scheduled_updates: Optional[List[tuple[int, bytes]]] = None,
                 archival_updates: Optional[List[bytes]] = None,
                 votes: Optional[Dict[bytes, List[bytes]]] = None, # update_id -> list of voter_pubkey bytes
                 active_validators: Optional[Iterable[Any]] = None):
        
        self.pending_updates = set(pending_updates) if pending_updates else set()
        # Scheduled is list of (activation_height, update_id)
        self.scheduled_updates = scheduled_updates if scheduled_updates else []
        self.archival_updates = set(archival_updates) if archival_updates else set()
        
        # In-memory tracking of full payload for pending/scheduled items
        self.update_payloads: Dict[bytes, ConsensusRuleUpdate] = {}
        
        self.votes: Dict[bytes, set[bytes]] = {
            k: set(v) for k, v in (votes or {}).items()
        }
        self.active_validators = normalize_validator_set(active_validators)
        # Quorum policy is pinned by genesis
        # (consensus_meta.mechanism_specific_metadata.vote_quorum) and is "" until
        # that genesis value is loaded, at which point it resolves to
        # DEFAULT_QUORUM_POLICY. It is mutable at runtime via an activated
        # host_contract_patch carrying "vote_quorum" (see apply_host_contract_patch)
        # and persisted so a reload reproduces it. It is NEVER read from per-node
        # config (fork hazard) and is bound into the consensus state hash.
        self.quorum_policy: str = ""
        # Eligibility mode mirrors quorum_policy exactly: "" until the genesis
        # value is loaded (then resolves to DEFAULT_ELIGIBILITY_MODE), mutable
        # at runtime via an activated host_contract_patch carrying
        # "eligibility_mode", persisted, NEVER read from per-node config, and
        # bound into the consensus state hash (only when != default, to keep
        # existing chains' hashes byte-stable).
        self.eligibility_mode: str = ""
        # Fee beneficiary mirrors eligibility_mode exactly: "" until genesis pins
        # one (then resolves to the proposer), mutable at runtime via an activated
        # host_contract_patch, persisted, NEVER read from per-node config, and
        # bound into the consensus state hash only when non-default so existing
        # chains keep byte-identical hashes.
        self.fee_beneficiary: str = ""

        # Rule sharing lives here as a FIELD rather than a sibling object so
        # consensus_meta_hash() picks it up automatically. There are three
        # state-hash call sites (chain_state, engine, createblock); a sibling
        # would have to be threaded through all of them, and a missed one is a
        # silent fork.
        self.rule_offers = RuleOfferLifecycleManager()
        # Caps rule-bearing transactions per block, bounding how many
        # interpreter rebuilds a validator must pay to verify one block.
        # Governance-patchable; bound into the meta hash only when non-default.
        self.max_rule_txs_per_block: int = DEFAULT_MAX_RULE_TXS_PER_BLOCK
        # Budget on accumulated op-0 rules; the counters only ever grow.
        self.shared_rule_limits: SharedRuleLimits = DEFAULT_SHARED_RULE_LIMITS
        self.shared_rule_count: int = 0
        self.shared_rule_nodes: int = 0

        # Co-signature approvals. A FIELD for the same reason rule_offers is.
        self.approval_requests = ApprovalRequestLifecycleManager()
        self.retractable_transfers = RetractableBook()
        # ONE-WAY activation, held in consensus state rather than as a module
        # global: block apply deep-copies this manager per candidate block
        # (engine.py:511), so a global would leak across candidate simulation,
        # rollback, reorg and competing branches. Read from the PARENT snapshot,
        # so an activation recorded in block H governs H+1 onward.
        self.approval_slots_active: bool = False
        # Recipient-side policy (the receive record, i17 and i50 to i54). ONE-WAY and held in
        # consensus state for the same reasons, and read from the PARENT
        # snapshot the same way.
        self.recipient_policy_active: bool = False
        # Pinned by genesis for the life of the network: no patch sets it.
        # Bound into the meta hash only when non-zero.
        self.faucet_amount: int = 0
        self.recompute_approval_threshold()

    def fork(self) -> "ConsensusLifecycleManager":
        """A private copy for one transaction. Only an accepted one is adopted."""
        return copy.deepcopy(self)

    def adopt(self, fork: "ConsensusLifecycleManager") -> None:
        """Take the state of an accepted fork, and keep this object for the block hash.

        The sub-managers are replaced. No caller keeps one across an adopt.
        """
        self.__dict__ = dict(fork.__dict__)

    def effective_quorum_policy(self) -> str:
        """Deterministic resolved quorum policy: the genesis-pinned value, else
        the network-wide DEFAULT_QUORUM_POLICY. Never reads per-node config, so
        every node with the same genesis resolves the same threshold."""
        return self.quorum_policy or DEFAULT_QUORUM_POLICY

    def effective_eligibility_mode(self) -> str:
        """Deterministic resolved eligibility mode: the genesis-pinned value,
        else DEFAULT_ELIGIBILITY_MODE. Never reads per-node config."""
        return self.eligibility_mode or DEFAULT_ELIGIBILITY_MODE

    def effective_fee_beneficiary(self) -> str:
        """Resolved levy destination, or "" meaning 'credit the block proposer'.

        Deliberately does NOT resolve to a proposer pubkey: this manager has no
        proposer, and only the engine's per-block context knows one. The engine
        reads this and falls back."""
        return self.fee_beneficiary or DEFAULT_FEE_BENEFICIARY

    def recompute_approval_threshold(self) -> int:
        policy = self.effective_quorum_policy()
        n_validators = len(self.active_validators)
        count = quorum_count(policy)
        if not n_validators:
            self.approval_threshold = 1
        elif policy == "majority":
            self.approval_threshold = (n_validators // 2) + 1
        elif count is not None:
            # Fixed-count quorum, CLAMPED to the current validator set. An
            # unreachable threshold (count > validators) would freeze governance
            # permanently — no proposal could pass to fix it — so degrade to
            # unanimity; the stored policy string is untouched, so the full count
            # is automatically restored once the set grows back. Deterministic:
            # a pure function of the meta-hash-bound (policy, validator set).
            self.approval_threshold = max(1, min(count, n_validators))
        else:
            # "supermajority" and any unknown string (admission/genesis validation
            # makes malformed strings unreachable in consensus state) -> 2/3.
            self.approval_threshold = max(1, (2 * n_validators + 2) // 3)
        return self.approval_threshold

    def consensus_meta_hash(self) -> bytes:
        """Canonical BLAKE3 digest of this manager's consensus metadata.

        Single source of truth for every state-hash call site (chain_state,
        engine, createblock). Binds the active validator set, pending/scheduled
        governance, votes, AND the resolved quorum policy, so none of those
        fields can drift between code paths or between nodes without surfacing
        as a state-hash mismatch.
        """
        from consensus.state import compute_consensus_meta_hash
        vote_records = [
            (uid, voter) for uid, voters in self.votes.items() for voter in voters
        ]
        # Shared with scripts/gen_genesis.py so the two cannot drift apart; the
        # non-default gating lives there (hash-compat).
        # Shared with scripts/gen_genesis.py so the two cannot drift apart; the
        # non-default gating lives there (hash-compat).
        empty_book = self.rule_offers.is_empty()
        mech = build_mechanism_metadata(
            self.effective_quorum_policy(),
            self.effective_eligibility_mode(),
            self.effective_fee_beneficiary(),
            rule_offers_root=("" if empty_book else self.rule_offers.offers_root().hex()),
            rule_clauses_root=("" if empty_book else self.rule_offers.clauses_root().hex()),
            max_rule_txs_per_block=self.max_rule_txs_per_block,
            approval_requests_root=(
                "" if self.approval_requests.is_empty()
                else self.approval_requests.requests_root().hex()
            ),
            approval_slots_active=self.approval_slots_active,
            retractable_transfers_root=self.retractable_transfers.root().hex(),
            faucet_amount=self.faucet_amount,
            recipient_policy_active=self.recipient_policy_active,
            shared_rule_limits=self.shared_rule_limits,
            shared_rule_count=self.shared_rule_count,
            shared_rule_nodes=self.shared_rule_nodes,
        )
        return compute_consensus_meta_hash(
            host_contract={},
            active_validators=list(self.active_validators),
            pending_updates=list(self.pending_updates),
            vote_records=vote_records,
            activation_schedule=self.scheduled_updates,
            checkpoint_references=[],
            mechanism_specific_metadata=mech,
        )

    def preview_validator_patch(self, patch: Optional[Dict[str, Any]]) -> set[str]:
        """Return the validator set that would result if this host patch activated.

        NOTE (tau_validator_set mode): this host `active_validators` set is the
        governance ELECTORATE — who may propose updates, whose votes tally, and
        the quorum/threshold math. In `tau_validator_set` mode proposer
        ELIGIBILITY is decided separately by the Tau rule's i13 membership test,
        whose validator pubkeys are baked into the rule TEXT. A validator delta
        therefore changes the electorate but NOT who may propose blocks; to
        change eligible proposers under tau_validator_set you must vote in a new
        consensus rule revision that lists the new pubkey constants."""
        next_validators = set(self.active_validators)
        if not patch:
            return next_validators
        additions = normalize_validator_delta(patch.get("validator_additions"), "validator_additions")
        removals = normalize_validator_delta(patch.get("validator_removals"), "validator_removals")
        next_validators.difference_update(removals)
        next_validators.update(additions)
        return next_validators

    def apply_host_contract_patch(
        self, patch: Optional[Dict[str, Any]], effective_spec_texts=None
    ) -> None:
        """Apply activation-time host metadata changes governed by consensus.

        Ordering: validator delta first, then vote_quorum, then a single
        recompute. The order is cosmetic for the final threshold (recompute is a
        pure function of both the resolved policy and the post-delta validator
        set), but pinned so every node applies the patch identically.

        Effect timing: the new threshold governs promotions AFTER this patch
        activates. A pending proposal already holding >= the new threshold does
        NOT auto-promote at the activation boundary — _check_approval_promotion
        fires only from submit_vote, so it re-evaluates on the next incoming
        vote. This matches existing validator-delta semantics (a removal that
        lowers the threshold likewise does not re-scan pending proposals)."""
        if not patch:
            return
        next_validators = self.preview_validator_patch(patch)
        if not next_validators:
            raise ValueError("validator delta would leave no active validators")
        self.active_validators = next_validators
        if "vote_quorum" in patch:
            policy = patch["vote_quorum"]
            err = validate_quorum_policy(policy)
            if err:
                raise ValueError(f"vote_quorum: {err}")
            self.quorum_policy = policy
        if "eligibility_mode" in patch:
            mode = patch["eligibility_mode"]
            err = validate_eligibility_mode(mode)
            if err:
                raise ValueError(f"eligibility_mode: {err}")
            self.eligibility_mode = mode
        if "fee_beneficiary" in patch:
            beneficiary = patch["fee_beneficiary"]
            # This raise is the ONLY consensus-binding validation of the value:
            # _check_host_contract_patch runs at mempool admission only, and block
            # apply reaches here without it. So validate completely, not as a
            # duplicate-for-nicety of the admission screen.
            err = validate_fee_beneficiary(beneficiary)
            if err:
                raise ValueError(f"fee_beneficiary: {err}")
            self.fee_beneficiary = normalize_fee_beneficiary(beneficiary)

        if "max_rule_txs_per_block" in patch:
            budget = patch["max_rule_txs_per_block"]
            err = validate_max_rule_txs_per_block(budget)
            if err:
                raise ValueError(f"max_rule_txs_per_block: {err}")
            self.max_rule_txs_per_block = int(budget)

        if "shared_rule_limits" in patch:
            limits = patch["shared_rule_limits"]
            err = validate_shared_rule_limits(limits)
            if err:
                raise ValueError(f"shared_rule_limits: {err}")
            self.shared_rule_limits = SharedRuleLimits(**limits)

        if "approval_slots_active" in patch:
            # Same "only consensus-binding validation" reasoning as
            # fee_beneficiary above: _check_host_contract_patch runs at mempool
            # admission only and block apply reaches here without it.
            err = validate_approval_slots_active(patch["approval_slots_active"])
            if err:
                raise ValueError(f"approval_slots_active: {err}")

            # Second phase of a two-phase activation. Raising here would make
            # EVERY block at and after the activation height invalid, which
            # freezes the chain permanently -- so a collision leaves the flag
            # False and the chain running, unactivated.
            #
            # No extra hash key is needed to make that agree across nodes: the
            # audit reads only hash-bound state (consensus rules, the
            # application-rules accumulation, the clause registry), so every node
            # computes the same findings and the flag -- which IS hash-bound --
            # stays False on all of them identically.
            corpus = effective_spec_texts() if callable(effective_spec_texts) else effective_spec_texts
            findings = audit_stream_collisions(corpus or ())
            if findings:
                logger.error(
                    "approval_slots_active activation REFUSED at this height; the "
                    "effective spec already collides: %s",
                    "; ".join(findings),
                )
            else:
                self.activate_approval_slots()

        if "recipient_policy_active" in patch:
            err = validate_recipient_policy_active(patch["recipient_policy_active"])
            if err:
                raise ValueError(f"recipient_policy_active: {err}")
            # Two-phase, exactly as above: a collision at the activation height
            # leaves the flag False on every node alike instead of freezing the
            # chain. The audit reads only hash-bound state.
            corpus = effective_spec_texts() if callable(effective_spec_texts) else effective_spec_texts
            findings = audit_receive_stream_collisions(corpus or ())
            if findings:
                logger.error(
                    "recipient_policy_active activation REFUSED at this height; the "
                    "effective spec already reads the receive record: %s",
                    "; ".join(findings),
                )
            else:
                self.activate_recipient_policy()
        self.recompute_approval_threshold()

    def activate_recipient_policy(self) -> None:
        """Turn the receive record on. Idempotent, and there is no way back."""
        self.recipient_policy_active = True

    def activate_approval_slots(self) -> None:
        """Turn approval slots on. Idempotent, and there is no way back.

        Deactivation is unrepresentable on purpose: it would un-reserve
        i18..i25 while parked requests and registered policy clauses still
        depend on them, letting a sender write their own approval slots.
        """
        self.approval_slots_active = True

    def knows_update(self, update_id: bytes) -> bool:
        """Check if an update is currently known in any state."""
        if update_id in self.pending_updates:
            return True
        if update_id in self.archival_updates:
            return True
        for _, u_id in self.scheduled_updates:
            if u_id == update_id:
                return True
        return False

    def can_admit_update(self, update: ConsensusRuleUpdate, is_mempool: bool = False) -> bool:
        """
        Enforce Strict Admission Handling:
        Mempool and block admission drop unrecognized updates implicitly, but here we just check
        if it's a completely new update payload. Duplicate updates are skipped silently but mempool drops them.
        """
        uid = update.update_id
        if self.knows_update(uid):
            # Duplicate update handling:
            # - Mempool rejects known entirely.
            # - Block processing skips silently (valid no-op)
            if is_mempool:
                return False
        return True

    def submit_update(self, update: ConsensusRuleUpdate) -> bool:
        """
        Apply a consensus update proposal to the state.
        Returns True if it was a new update, False if it was duplicate (no-op).
        """
        uid = update.update_id
        if self.knows_update(uid):
            return False
            
        self.pending_updates.add(uid)
        self.update_payloads[uid] = update
        self.votes[uid] = set()
        return True

    def can_admit_vote(self, vote: ConsensusRuleVote, voter_pubkey: bytes, is_mempool: bool = False) -> bool:
        """
        Strict Admission handling for votes.
        - Mempool drops unrecognized updates.
        - Mempool drops post-approval duplicates.
        - Mempool drops already-voted same-validator duplicates.
        - Mempool drops approve=False in v1.
        """
        uid = vote.update_id
        
        if vote.approve is False:
            if is_mempool:
                return False # approve=false unsupported in v1 mempool
        
        if uid not in self.pending_updates:
            # Unknown update_id -> reject from mempool
            # Known non-pending (already approved/archival) -> reject from mempool
            if is_mempool:
                return False

        # Non-validator voters are dropped at the mempool only. The block path
        # must NOT hard-reject here: submit_vote ignores them as a soft no-op,
        # which keeps block validity deterministic across replays.
        if is_mempool and not _open_governance_admission():
            try:
                voter_hex = normalize_validator_pubkey(voter_pubkey)
            except ValueError:
                return False
            if voter_hex not in self.active_validators:
                return False

        # Already voted duplicate check
        if uid in self.votes and self._normalize_voter(voter_pubkey) in self.votes[uid]:
            if is_mempool:
                return False

        return True

    def submit_vote(self, vote: ConsensusRuleVote, voter_pubkey: bytes) -> bool:
        """
        Process a vote from a validator.
        Returns True if the vote contributed to the tally, False if duplicate no-op or invalid state.
        """
        uid = vote.update_id

        # v1 has no decline semantics: a signed approve=False is dropped by the
        # mempool (see can_admit_vote) and by admission/gossip, so it must not
        # contribute to the tally on the block-apply path either. Counting it
        # let a proposer turn a validator's signed "no" into a "yes" and promote
        # a rule update (issue #164). Soft no-op, never a hard reject: block
        # validity has to stay deterministic across replays.
        if vote.approve is False:
            return False

        if uid not in self.pending_updates:
            # Non-duplicate vote targeting an update that is already approved-and-scheduled is invalid in context
            # "duplicate vote by the same validator for the same update_id in the same block is always a valid no-op"
            # Here we follow the block processing rule: if not pending anymore, we reject unless it's a safe duplicate.
            # However, the top-level block application normally checks this. We return False to signify no tally change.
            return False

        # Only active validators may contribute to the tally. A forged vote
        # inside a block is a deterministic soft no-op, never a hard reject.
        try:
            voter_hex = normalize_validator_pubkey(voter_pubkey)
        except ValueError:
            return False
        if not _open_governance_admission() and voter_hex not in self.active_validators:
            return False

        if uid not in self.votes:
            self.votes[uid] = set()

        if voter_hex in self.votes[uid]:
            # Duplicate vote by the same validator for the same update_id is a valid no-op.
            return False

        self.votes[uid].add(voter_hex)

        # Check for promotion
        self._check_approval_promotion(uid)
        return True

    @staticmethod
    def _normalize_voter(voter_pubkey) -> str:
        try:
            return normalize_validator_pubkey(voter_pubkey)
        except ValueError:
            return ""

    def _check_approval_promotion(self, update_id: bytes):
        """Evaluate threshold and promote to scheduled if approved."""
        if update_id in self.pending_updates:
            if len(self.votes.get(update_id, set())) >= self.approval_threshold:
                # Promote to Scheduled
                self.pending_updates.remove(update_id)
                activation_height = self.update_payloads[update_id].activate_at_height
                self.scheduled_updates.append((activation_height, update_id))
                # Keep sorted by activation height ensuring deterministic order
                self.scheduled_updates.sort(key=lambda x: (x[0], x[1]))

    def process_height_transitions(
        self, current_height: int, effective_spec_texts=None
    ) -> List[ConsensusRuleUpdate]:
        """
        Perform precise lifecycles evaluations at a block boundary.
        Pending -> Expired
        Scheduled -> Active -> Archival
        Returns the list of updates that just activated (to apply to Tau).
        """
        newly_active = []

        # 0. Expire rule offers whose window has closed. Runs first and
        # unconditionally, at exactly one point per block on every node, so the
        # offer book is settled before the state hash is computed.
        self.rule_offers.expire_at_height(current_height)

        # 0b. Same for parked approval requests. NOTE this runs AFTER the
        # transaction loop in engine.apply, so it is a backstop only: the vote
        # apply branch must check expire_at_height itself or a vote included at
        # exactly the expiry height would execute before this sweep sees it.
        self.approval_requests.expire_at_height(current_height)

        # 1. Expire pending updates that missed their activation height
        expired_uids = []
        for uid in self.pending_updates:
            if uid in self.update_payloads:
                if self.update_payloads[uid].activate_at_height <= current_height:
                    expired_uids.append(uid)
                    
        for uid in expired_uids:
            self.pending_updates.remove(uid)
            self.archival_updates.add(uid)
            # Cleanup votes
            if uid in self.votes:
                del self.votes[uid]
                
        # 2. Activate scheduled updates
        still_scheduled = []
        for activation_height, uid in self.scheduled_updates:
            if activation_height <= current_height:
                # Activate
                if uid in self.update_payloads:
                    update = self.update_payloads[uid]
                    self.apply_host_contract_patch(
                        update.host_contract_patch,
                        effective_spec_texts=effective_spec_texts,
                    )
                    newly_active.append(update)
                self.archival_updates.add(uid)
                if uid in self.votes:
                    del self.votes[uid]
            else:
                still_scheduled.append((activation_height, uid))
                
        self.scheduled_updates = still_scheduled
        
        return newly_active
