import pytest
import json
import threading
from dataclasses import dataclass
from types import SimpleNamespace

from consensus.governance import ConsensusRuleUpdate, ConsensusLifecycleManager

VALIDATOR_1 = f"{1:096x}"
VALIDATOR_2 = f"{2:096x}"
VALIDATOR_3 = f"{3:096x}"


class MockChainState:
    def __init__(self):
        self._balance_lock = self.DummyLock()
        self._sequence_lock = self.DummyLock()
        self._rules_lock = self.DummyLock()
        
        self._active_consensus_id = None
        self._consensus_rules_state = "rules"
        self._application_rules_state = "apps"
        self._canonical_head_hash = "abc"

        self._lifecycle_manager = ConsensusLifecycleManager(
            active_validators=[VALIDATOR_1, VALIDATOR_2, VALIDATOR_3]
        )

    class DummyLock:
        def __enter__(self): pass
        def __exit__(self, exc_type, exc_val, exc_tb): pass

    def committed_view(self):
        return SimpleNamespace(
            lifecycle=self._lifecycle_manager,
            active_consensus_id=self._active_consensus_id,
            consensus_rules=self._consensus_rules_state,
            application_rules=self._application_rules_state,
            head_hash=self._canonical_head_hash,
        )

class MockDB:
    def current_tip(self):
        return "abc"

    def get_block_by_hash(self, block_hash):
        return {
            "block_hash": block_hash,
            "header": {"block_number": 100}
        }

class MockContainer:
    def __init__(self):
        self.chain_state = MockChainState()
        self.db = MockDB()

from commands.getgovernance import execute as getgov_execute

def test_getgovernance_includes_approval_threshold():
    container = MockContainer()
    resp_raw = getgov_execute("getgovernance", container)
    envelope = json.loads(resp_raw)
    assert envelope["status"] == "ok"
    resp = envelope["data"]

    assert "approval_threshold" in resp
    assert resp["approval_threshold"] == 2 # (3 // 2) + 1

def test_pending_updates_include_revisions_and_patch():
    container = MockContainer()
    
    # Add a pending update
    update = ConsensusRuleUpdate(
        rule_revisions=["rule 1", "rule 2"],
        activate_at_height=500,
        host_contract_patch={"proof_scheme": "bls_header_sig"},
        proposer_pubkey=VALIDATOR_1,
    )
    container.chain_state._lifecycle_manager.submit_update(update)
    
    resp_raw = getgov_execute("getgovernance", container)
    resp = json.loads(resp_raw)["data"]

    assert len(resp["pending_updates"]) == 1
    pu = resp["pending_updates"][0]
    
    assert pu["update_id"] == update.update_id_hex
    assert pu["activate_at_height"] == 500
    assert pu["rule_revisions"] == ["rule 1", "rule 2"]
    assert pu["host_contract_patch"] == {"proof_scheme": "bls_header_sig"}
    assert pu["proposer_pubkey"] == VALIDATOR_1

def test_lifecycle_status_explicit():
    container = MockContainer()
    
    update1 = ConsensusRuleUpdate(["pending rule"], 500)
    update2 = ConsensusRuleUpdate(["scheduled rule"], 500)
    
    mgr = container.chain_state._lifecycle_manager
    mgr.submit_update(update1)
    mgr.submit_update(update2)
    
    # promote update2 to scheduled
    mgr.pending_updates.remove(update2.update_id)
    mgr.scheduled_updates.append((500, update2.update_id))
    
    resp_raw = getgov_execute("getgovernance", container)
    resp = json.loads(resp_raw)["data"]

    assert resp["lifecycle"][update1.update_id_hex] == "pending"
    assert resp["lifecycle"][update2.update_id_hex] == "approved-and-scheduled"

def test_only_pending_in_pending_updates():
    container = MockContainer()
    
    update1 = ConsensusRuleUpdate(["pending"], 500)
    update2 = ConsensusRuleUpdate(["scheduled"], 500)
    update3 = ConsensusRuleUpdate(["archival"], 500)
    
    mgr = container.chain_state._lifecycle_manager
    mgr.submit_update(update1)
    
    mgr.update_payloads[update2.update_id] = update2
    mgr.scheduled_updates.append((500, update2.update_id))
    
    mgr.update_payloads[update3.update_id] = update3
    mgr.archival_updates.add(update3.update_id)
    
    resp_raw = getgov_execute("getgovernance", container)
    resp = json.loads(resp_raw)["data"]

    assert len(resp["pending_updates"]) == 1
    assert resp["pending_updates"][0]["update_id"] == update1.update_id_hex

def test_votes_only_counted_for_pending():
    container = MockContainer()
    
    update1 = ConsensusRuleUpdate(["pending"], 500)
    mgr = container.chain_state._lifecycle_manager
    mgr.submit_update(update1)
    
    from consensus.governance import ConsensusRuleVote
    v1 = ConsensusRuleVote(update1.update_id, True)
    mgr.submit_vote(v1, VALIDATOR_1)
    mgr.submit_vote(v1, VALIDATOR_2)
    
    resp_raw = getgov_execute("getgovernance", container)
    resp = json.loads(resp_raw)["data"]

    assert len(resp["votes"]) == 2
    for v in resp["votes"]:
        assert v["update_id"] == update1.update_id_hex
        assert v["voter_pubkey"] in [VALIDATOR_1, VALIDATOR_2]


def test_scheduled_updates_include_revisions_and_patch():
    # An approved-and-scheduled update must surface the same full payload as a
    # pending one (rule text / patch / proposer), not just {activation_height,
    # update_id}. The payload stays in update_payloads for the whole scheduled
    # lifetime, so clients can keep showing the rule text after approval.
    container = MockContainer()

    update = ConsensusRuleUpdate(
        rule_revisions=["scheduled rule 1", "scheduled rule 2"],
        activate_at_height=700,
        host_contract_patch={"proof_scheme": "bls_header_sig"},
        proposer_pubkey=VALIDATOR_2,
    )
    mgr = container.chain_state._lifecycle_manager
    mgr.update_payloads[update.update_id] = update
    mgr.scheduled_updates.append((700, update.update_id))

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert len(resp["scheduled_updates"]) == 1
    su = resp["scheduled_updates"][0]

    assert su["update_id"] == update.update_id_hex
    assert su["activation_height"] == 700
    assert su["rule_revisions"] == ["scheduled rule 1", "scheduled rule 2"]
    assert su["activate_at_height"] == 700
    assert su["host_contract_patch"] == {"proof_scheme": "bls_header_sig"}
    assert su["proposer_pubkey"] == VALIDATOR_2
    assert resp["lifecycle"][update.update_id_hex] == "approved-and-scheduled"


def test_scheduled_update_without_retained_payload_degrades_gracefully():
    # If the payload isn't retained in update_payloads, the entry must fall back
    # to the legacy two-field shape rather than erroring.
    container = MockContainer()

    update = ConsensusRuleUpdate(["orphan scheduled"], 800)
    mgr = container.chain_state._lifecycle_manager
    mgr.scheduled_updates.append((800, update.update_id))  # no update_payloads entry

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert len(resp["scheduled_updates"]) == 1
    su = resp["scheduled_updates"][0]
    assert su["activation_height"] == 800
    assert su["update_id"] == update.update_id_hex
    # No payload fields invented for an entry whose payload is gone.
    for key in ("rule_revisions", "activate_at_height", "host_contract_patch",
                "proposer_pubkey"):
        assert key not in su
    # The advisory precheck reports the absence rather than a pass (#24 ask 4).
    assert su["precheck"] == "skipped"



# --- Issue #23 part 4: live host-contract params and activated payloads ------

def test_getgovernance_exposes_vote_quorum():
    """approval_threshold is the derived integer; the policy string is what a
    client needs to confirm an activated vote_quorum patch. At N=3, 'majority'
    and 'count:2' both yield 2, so the integer alone is ambiguous."""
    container = MockContainer()
    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert resp["vote_quorum"] == container.chain_state._lifecycle_manager.effective_quorum_policy()
    assert resp["approval_threshold"] == 2


def test_vote_quorum_reflects_an_activated_patch():
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    mgr.apply_host_contract_patch({"vote_quorum": "count:3"})

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert resp["vote_quorum"] == "count:3"
    assert resp["approval_threshold"] == 3


def test_activated_update_payload_surfaced():
    """An archived/activated proposal's rule text is readable, so a passed change
    can be shown. It previously dropped out of the response entirely."""
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager

    activated = ConsensusRuleUpdate(["always (o9[t] = 5)."], 500)
    mgr.update_payloads[activated.update_id] = activated
    mgr.archival_updates.add(activated.update_id)

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    details = {e["update_id"]: e for e in resp["archival_update_details"]}
    entry = details[activated.update_id_hex]
    assert entry["payload_available"] is True
    assert entry["rule_revisions"] == ["always (o9[t] = 5)."]
    assert entry["activate_at_height"] == 500


def test_archival_details_report_missing_payload_honestly():
    """Only pending|scheduled payloads are persisted, so after a restart an
    activated update has an id and no text. That must be visible, not implied by
    an absent key."""
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    forgotten = ConsensusRuleUpdate(["gone after restart"], 500)
    mgr.archival_updates.add(forgotten.update_id)  # id retained, payload not

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    entry = {e["update_id"]: e for e in resp["archival_update_details"]}[forgotten.update_id_hex]
    assert entry["payload_available"] is False
    assert "rule_revisions" not in entry


def test_archival_updates_stays_a_list_of_strings():
    """Regression lock: archival_updates is documented as bare hex strings and
    the CLI's `gov list` consumes it. The new detail field is a sibling, not a
    shape change."""
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    update = ConsensusRuleUpdate(["archived"], 500)
    mgr.update_payloads[update.update_id] = update
    mgr.archival_updates.add(update.update_id)

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert all(isinstance(uid, str) for uid in resp["archival_updates"])
    assert resp["archival_updates"] == [update.update_id_hex]


# --- Issue #24 ask 4: advisory precheck on scheduled updates -----------------

def _schedule(mgr, update, height=500):
    mgr.update_payloads[update.update_id] = update
    mgr.scheduled_updates.append((height, update.update_id))


def test_scheduled_update_reports_precheck_ok():
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    _schedule(mgr, ConsensusRuleUpdate(["always (o9[t]:bv[24] = { #x00000a }:bv[24])."], 500))

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    entry = resp["scheduled_updates"][0]
    assert entry["precheck"] == "ok"
    assert "precheck_error" not in entry


def test_precheck_flags_quorum_patch_gone_stale():
    """The staleness that actually happens: a count:N quorum was bounded against
    the validator set at submission time, and validators have since been removed
    so N is no longer reachable."""
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    _schedule(mgr, ConsensusRuleUpdate(["always (o6[t] = 1)."], 500,
                                       host_contract_patch={"vote_quorum": "count:3"}))
    # Set shrinks from 3 to 1 after the update was approved and scheduled.
    mgr.active_validators = type(mgr.active_validators)([VALIDATOR_1])

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    entry = resp["scheduled_updates"][0]
    assert entry["precheck"] == "fail"
    assert "vote_quorum" in entry["precheck_error"]


def test_precheck_flags_revision_reading_mocked_stream():
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    _schedule(mgr, ConsensusRuleUpdate(["always (o9[t]:bv[24] = i2[t]:bv[24])."], 500))

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    entry = resp["scheduled_updates"][0]
    assert entry["precheck"] == "fail"
    assert "i2" in entry["precheck_error"]


def test_precheck_is_skipped_when_payload_not_retained():
    """After a restart a scheduled id can outlive its text. That must read as
    'no verdict', never as a pass."""
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    orphan = ConsensusRuleUpdate(["never persisted"], 500)
    mgr.scheduled_updates.append((500, orphan.update_id))  # id only, no payload

    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    entry = resp["scheduled_updates"][0]
    assert entry["precheck"] == "skipped"
    assert "not retained" in entry["precheck_error"]


def test_precheck_does_not_affect_consensus_meta_hash():
    """The critical lock. If a precheck verdict could reach consensus state, two
    nodes disagreeing about it would compute different state hashes and fork.
    The verdict is derived at serialization time and must touch nothing."""
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    _schedule(mgr, ConsensusRuleUpdate(["always (o9[t]:bv[24] = i2[t]:bv[24])."], 500))

    before = mgr.consensus_meta_hash()
    resp = json.loads(getgov_execute("getgovernance", container))["data"]
    after = mgr.consensus_meta_hash()

    assert resp["scheduled_updates"][0]["precheck"] == "fail"
    assert before == after


def test_precheck_does_not_unschedule_anything():
    """A failing precheck must not drop the update: skipping an activation is a
    consensus decision, and a wall-clock/environment-dependent skip forks."""
    container = MockContainer()
    mgr = container.chain_state._lifecycle_manager
    bad = ConsensusRuleUpdate(["always (o9[t]:bv[24] = i2[t]:bv[24])."], 500)
    _schedule(mgr, bad)

    getgov_execute("getgovernance", container)

    assert (500, bad.update_id) in mgr.scheduled_updates
    assert bad.update_id in mgr.update_payloads


def test_approval_slots_precheck_does_not_deadlock_on_the_rules_lock(monkeypatch):
    """The approval_slots_active precheck reads the committed rules through
    chain_state, which takes _sequence_lock and _rules_lock. The real locks are
    not reentrant."""
    import chain_state as real_chain_state

    container = MockContainer()
    # Own locks, so that a stuck thread does not block the later tests.
    for name in ("_balance_lock", "_sequence_lock", "_rules_lock"):
        lock = threading.Lock()
        monkeypatch.setattr(real_chain_state, name, lock)
        setattr(container.chain_state, name, lock)
    # The verdict then shows that the precheck reached the committed read.
    monkeypatch.setattr(real_chain_state, "_committed_state", None)
    monkeypatch.setattr(real_chain_state, "_consensus_rules_state",
                        "always ( o6[t] = i18[t] ).")
    mgr = container.chain_state._lifecycle_manager
    _schedule(mgr, ConsensusRuleUpdate(["always (o6[t] = 1)."], 500,
                                       host_contract_patch={"approval_slots_active": True}))

    result = {}
    worker = threading.Thread(
        target=lambda: result.update(raw=getgov_execute("getgovernance", container)),
        daemon=True,
    )
    worker.start()
    worker.join(timeout=10)

    assert not worker.is_alive(), "getgovernance blocked on a state lock it holds"
    entry = json.loads(result["raw"])["data"]["scheduled_updates"][0]
    assert entry["precheck"] == "fail"
    assert "consensus_rules already references approval slot(s) i18" in entry["precheck_error"]


def test_db_reads_run_with_no_state_lock_and_keep_one_head():
    """A block commit during the head read must not wait for the command. The
    answer keeps the head of the locked read, and it still names the update
    that the block takes out of the mempool."""
    container = MockContainer()
    chain = container.chain_state
    locks = []
    for name in ("_balance_lock", "_sequence_lock", "_rules_lock"):
        locks.append(threading.Lock())
        setattr(chain, name, locks[-1])
    queued = ConsensusRuleUpdate(["in the mempool"], 900)
    writer = {}

    def commit_next_head():
        held = []
        for lock in locks:
            if not lock.acquire(timeout=2):
                break
            held.append(lock)
        writer["ran"] = len(held) == len(locks)
        if writer["ran"]:
            chain._lifecycle_manager.submit_update(queued)
            container.db.tip = "next"
            chain._canonical_head_hash = "next"
        for lock in reversed(held):
            lock.release()
        # A block evicts its rows after the release of the state locks.
        container.db.rows.clear()

    class CommittingDB:
        tip = "abc"
        numbers = {"abc": 100, "next": 101}
        rows = [json.dumps({
            "tx_type": "consensus_rule_update",
            "rule_revisions": queued.rule_revisions,
            "activate_at_height": queued.activate_at_height,
        })]

        def current_tip(self):
            return self.tip

        def get_block_by_hash(self, block_hash):
            if "ran" not in writer:
                thread = threading.Thread(target=commit_next_head)
                thread.start()
                thread.join()
            return {"block_hash": block_hash, "header": {"block_number": self.numbers[block_hash]}}

        def get_mempool_txs(self):
            return list(self.rows)

    container.db = CommittingDB()
    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert writer["ran"], "a block commit waited for the head read of getgovernance"
    assert (resp["head_hash"], resp["head_number"]) == ("abc", 100)
    assert resp["lifecycle"][queued.update_id_hex] == "mempool"


def test_head_is_the_head_of_the_copied_lifecycle_not_the_database_tip():
    """A block commit writes the database before it swaps the memory state.
    A call in that window names block N beside the lifecycle of block N."""
    container = MockContainer()
    block_n_validators = sorted([VALIDATOR_1, VALIDATOR_2, VALIDATOR_3])
    tip_reads = []

    class CommitWindowDB:
        numbers = {"abc": 100, "next": 101}

        def current_tip(self):
            tip_reads.append("next")
            return "next"

        def get_block_by_hash(self, block_hash):
            return {"block_hash": block_hash, "header": {"block_number": self.numbers[block_hash]}}

        def get_mempool_txs(self):
            return []

    container.db = CommitWindowDB()
    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert (resp["head_hash"], resp["head_number"]) == ("abc", 100)
    assert resp["active_validators"] == block_n_validators
    assert resp["min_activation_height_for_next_update"] == 101 + len(block_n_validators)
    assert tip_reads == []


def test_a_node_with_no_committed_head_names_no_head():
    container = MockContainer()
    container.chain_state._canonical_head_hash = ""
    resp = json.loads(getgov_execute("getgovernance", container))["data"]

    assert (resp["head_hash"], resp["head_number"]) == ("", 0)
    assert resp["min_activation_height_for_next_update"] == 1 + 3
