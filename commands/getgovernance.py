import json
from types import SimpleNamespace

import api_response
import tau_defs
from consensus.admission import precheck_scheduled_update


def _normalize_hexish(value):
    if isinstance(value, bytes):
        return value.hex()
    return value


def _copy_lifecycle(lm):
    """The parts of the lifecycle that the answer reads, copied for a read with no lock."""
    return SimpleNamespace(
        active_validators=list(lm.active_validators),
        archival_updates=list(lm.archival_updates),
        update_payloads=dict(lm.update_payloads),
        pending_updates=set(lm.pending_updates),
        scheduled_updates=list(lm.scheduled_updates),
        votes={uid: list(voters) for uid, voters in lm.votes.items()},
        approval_threshold=lm.approval_threshold,
        quorum_policy=lm.effective_quorum_policy(),
        eligibility_mode=lm.effective_eligibility_mode(),
        fee_beneficiary=lm.effective_fee_beneficiary(),
    )


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) != 1:
        return api_response.error_response(
            "getgovernance", "Usage: getgovernance", "INVALID_PARAMS"
        )

    chain_state = container.chain_state
    db = container.db

    # No state writer waits for the database reads. A block evicts its rows
    # after its commit, so the mempool read comes before the copy. The committed
    # view names the head: the database tip can be ahead of the memory state.
    try:
        mempool_tx_payloads = db.get_mempool_txs()
    except Exception:
        mempool_tx_payloads = []

    with chain_state._balance_lock, chain_state._sequence_lock, chain_state._rules_lock:
        committed = chain_state.committed_view()
        lm = _copy_lifecycle(committed.lifecycle)
        active_consensus_id = committed.active_consensus_id
        consensus_rules = committed.consensus_rules
        application_rules = committed.application_rules
        tip_hash = committed.head_hash

    head = (db.get_block_by_hash(tip_hash) if tip_hash else None) or {}
    header = head.get("header") or {}
    head_hash = head.get("block_hash", "")
    head_number = int(header.get("block_number", 0))

    active_validators = sorted(_normalize_hexish(v) for v in lm.active_validators)
    validator_count = len(active_validators)
    next_block_height = head_number + 1
    min_activation_height = next_block_height + validator_count

    pending_updates = []
    scheduled_updates = []
    archival_updates = sorted(_normalize_hexish(uid) for uid in lm.archival_updates)
    votes = []
    lifecycle = {}

    for uid, update in lm.update_payloads.items():
        uid_hex = _normalize_hexish(uid)
        lifecycle[uid_hex] = "unknown"
        if uid in lm.pending_updates:
            lifecycle[uid_hex] = "pending"
            pending_updates.append(
                {
                    "update_id": uid_hex,
                    "rule_revisions": list(update.rule_revisions),
                    "activate_at_height": int(update.activate_at_height),
                    "host_contract_patch": update.host_contract_patch,
                    "proposer_pubkey": update.proposer_pubkey,
                }
            )

    try:
        from consensus.governance import parse_consensus_rule_update
        for tx_payload_str in mempool_tx_payloads:
            try:
                tx_data = json.loads(tx_payload_str)
                update_obj = parse_consensus_rule_update(tx_data)
                if update_obj:
                    uid_hex = _normalize_hexish(update_obj.update_id)
                    if uid_hex not in lifecycle:
                        lifecycle[uid_hex] = "mempool"
                        pending_updates.append(
                            {
                                "update_id": uid_hex,
                                "rule_revisions": list(update_obj.rule_revisions),
                                "activate_at_height": int(update_obj.activate_at_height),
                                "host_contract_patch": update_obj.host_contract_patch,
                                "proposer_pubkey": update_obj.proposer_pubkey,
                            }
                        )
            except Exception:
                continue
    except Exception:
        pass


    scheduled_prechecks = []
    precheck_validators = set(lm.active_validators)
    for activation_height, uid in lm.scheduled_updates:
        uid_hex = _normalize_hexish(uid)
        lifecycle[uid_hex] = "approved-and-scheduled"
        entry = {
            "activation_height": int(activation_height),
            "update_id": uid_hex,
        }
        # The full payload is retained in update_payloads for the whole
        # scheduled lifetime (read at promotion and again at activation), so
        # surface it here too. Without this, clients can show the rule text of
        # PENDING proposals but not of approved/scheduled ones, even though the
        # node already holds it. Mirrors the pending serialization above.
        payload_obj = lm.update_payloads.get(uid)
        if payload_obj is not None:
            entry["rule_revisions"] = list(payload_obj.rule_revisions)
            entry["activate_at_height"] = int(payload_obj.activate_at_height)
            entry["host_contract_patch"] = payload_obj.host_contract_patch
            entry["proposer_pubkey"] = payload_obj.proposer_pubkey
        scheduled_prechecks.append((entry, payload_obj))
        scheduled_updates.append(entry)

    for uid, voter_set in lm.votes.items():
        uid_hex = _normalize_hexish(uid)
        for voter in voter_set:
            votes.append(
                {
                    "update_id": uid_hex,
                    "voter_pubkey": _normalize_hexish(voter),
                }
            )

    for uid_hex in archival_updates:
        if active_consensus_id and uid_hex.startswith(active_consensus_id):
            lifecycle[uid_hex] = "activated"
        elif lifecycle.get(uid_hex) not in ("pending", "approved-and-scheduled"):
            lifecycle[uid_hex] = "archived"

    # Payload of updates that already activated/archived. `archival_updates`
    # stays a list of bare hex strings — it is documented that way and the
    # CLI's `gov list` consumes it — so this is a parallel field rather than
    # a shape change (issue #23).
    #
    # `payload_available` is honest about a real limitation: activation does
    # not delete from update_payloads, but only pending|scheduled payloads are
    # persisted, so a node restart loses the text of everything already
    # activated. Widening the persistence set would grow without bound.
    archival_update_details = []
    for uid_hex in archival_updates:
        payload_obj = None
        for uid, obj in lm.update_payloads.items():
            if _normalize_hexish(uid) == uid_hex:
                payload_obj = obj
                break
        entry = {
            "update_id": uid_hex,
            "lifecycle": lifecycle.get(uid_hex, "archived"),
            "payload_available": payload_obj is not None,
        }
        if payload_obj is not None:
            entry["rule_revisions"] = list(payload_obj.rule_revisions)
            entry["activate_at_height"] = int(payload_obj.activate_at_height)
            entry["host_contract_patch"] = payload_obj.host_contract_patch
            entry["proposer_pubkey"] = payload_obj.proposer_pubkey
        archival_update_details.append(entry)

    payload = {
        "head_hash": head_hash,
        "head_number": head_number,
        "next_block_height": next_block_height,
        "active_validator_count": validator_count,
        "approval_threshold": lm.approval_threshold,
        # The resolved policy string, not just the integer it derives: at
        # N=4 validators, 'count:3' and 'supermajority' both yield 3, so the
        # threshold alone cannot tell a client which policy is active, nor
        # confirm that an activated vote_quorum patch took effect (#23).
        "vote_quorum": lm.quorum_policy,
        "eligibility_mode": lm.eligibility_mode,
        # "" means the levy goes to each block's proposer (the default).
        "fee_beneficiary": lm.fee_beneficiary,
        "active_validators": active_validators,
        "min_activation_height_for_next_update": min_activation_height,
        "active_consensus_id": active_consensus_id,
        "consensus_rules": consensus_rules,
        "application_rules": application_rules,
        "pending_updates": pending_updates,
        "scheduled_updates": scheduled_updates,
        "archival_updates": archival_updates,
        "archival_update_details": archival_update_details,
        "votes": sorted(votes, key=lambda entry: (entry["update_id"], entry["voter_pubkey"])),
        "lifecycle": lifecycle,
        "stream_widths": dict(tau_defs.HOST_STREAM_WIDTHS),
    }

    # Advisory only: consensus never reads the verdict. It runs after the
    # release because the precheck reads the tip rules through chain_state,
    # and the state locks are not reentrant.
    for entry, payload_obj in scheduled_prechecks:
        precheck = precheck_scheduled_update(payload_obj, precheck_validators)
        entry["precheck"] = precheck["status"]
        if precheck["error"]:
            entry["precheck_error"] = precheck["error"]

    return api_response.success_response("getgovernance", payload)
