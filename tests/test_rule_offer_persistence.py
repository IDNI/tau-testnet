"""Rule-offer state survives a restart with a byte-identical meta hash.

The offer book and clause registry are bound into `consensus_meta_hash`. If
either fails to round-trip through `commit_state_to_db` / `load_state_from_db`,
a restarted node computes a different state hash than a peer replaying from
genesis, and the first block it mines afterwards is rejected by everyone --
the mine-vs-replay divergence shape of the Phase 9B/9C bugs.

The last test is the counterpart: `rule_text` and `status` are node-local
durability for the RPC surface and must NOT affect the hash, exactly as
governance update payloads do not.
"""
from dataclasses import asdict, replace
from types import SimpleNamespace

import chain_state
import pytest
import db
from consensus.governance import (
    DEFAULT_MAX_RULE_TXS_PER_BLOCK,
    DEFAULT_SHARED_RULE_LIMITS,
    ConsensusLifecycleManager,
)
from consensus.rule_offers import (
    STATUS_ACCEPTED,
    STATUS_EXPIRED,
    STATUS_OFFERED,
    STATUS_REJECTED,
    RuleOffer,
    RuleOfferDecision,
    clause_body_v1,
)

pytestmark = pytest.mark.usefixtures("isolated_chain_state")

A = "aa" * 48
B = "bb" * 48
C = "cc" * 48
BLOCK_RULE = "always ( o5[t]:bv[24] = { #x000000 }:bv[24] )."
TARGET = 5


def _seed_state(lm):
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state._balances["acct"] = 1
    chain_state._sequence_numbers["acct"] = 0
    chain_state._application_rules_state = "app rules"
    chain_state._consensus_rules_state = "consensus rules"
    chain_state._active_consensus_id = ""
    lm.quorum_policy = "majority"
    lm.eligibility_mode = ""
    lm.recompute_approval_threshold()
    chain_state._lifecycle_manager = lm
    return lm


def _offer(offerer=A, recipient=B, text=BLOCK_RULE, expire=500):
    return RuleOffer(offerer_pubkey=offerer, recipient_pubkey=recipient,
                     rule_text=text, expire_at_height=expire)


def _reload():
    """Commit, clobber the manager as a restart would, then reload."""
    chain_state.commit_state_to_db("head-hash", 20)
    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    return chain_state._lifecycle_manager


def test_outstanding_offer_round_trips(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    offer = _offer()
    lm.rule_offers.submit_offer(offer)
    before = lm.consensus_meta_hash()

    reloaded = _reload()

    entry = reloaded.rule_offers.get_offer(offer.offer_id)
    assert entry is not None, "outstanding offer was lost across restart"
    assert entry.offerer_pubkey == A
    assert entry.recipient_pubkey == B
    assert entry.expire_at_height == 500
    assert reloaded.consensus_meta_hash() == before
    # Node-local payload restored too, so the RPC surface can still show it.
    assert reloaded.rule_offers.offer_payloads[offer.offer_id] == BLOCK_RULE
    assert reloaded.rule_offers.terminal_status[offer.offer_id] == STATUS_OFFERED


def test_accepted_clause_round_trips(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    offer = _offer()
    lm.rule_offers.submit_offer(offer)
    lm.rule_offers.submit_decision(RuleOfferDecision(
        offer_id=offer.offer_id, actor_pubkey=B, accept=True, rule_text=BLOCK_RULE))
    before = lm.consensus_meta_hash()

    reloaded = _reload()

    assert reloaded.rule_offers.clause_for(B, TARGET) == clause_body_v1(BLOCK_RULE)
    assert offer.offer_id in reloaded.rule_offers.resolved
    assert reloaded.consensus_meta_hash() == before


def test_multiple_acceptors_round_trip(temp_database):
    """Each acceptor keeps its own clause across a restart."""
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    for recipient, expire in ((B, 500), (C, 501)):
        offer = _offer(recipient=recipient, expire=expire)
        lm.rule_offers.submit_offer(offer)
        lm.rule_offers.submit_decision(RuleOfferDecision(
            offer_id=offer.offer_id, actor_pubkey=recipient, accept=True,
            rule_text=BLOCK_RULE))
    before = lm.consensus_meta_hash()

    reloaded = _reload()

    assert reloaded.rule_offers.clause_for(B, TARGET) is not None
    assert reloaded.rule_offers.clause_for(C, TARGET) is not None
    assert reloaded.consensus_meta_hash() == before


def test_rejected_and_expired_round_trip(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    rejected = _offer(recipient=B, expire=500)
    expiring = _offer(recipient=C, expire=30)
    lm.rule_offers.submit_offer(rejected)
    lm.rule_offers.submit_offer(expiring)
    lm.rule_offers.submit_decision(RuleOfferDecision(
        offer_id=rejected.offer_id, actor_pubkey=B, accept=False))
    lm.rule_offers.expire_at_height(30)
    before = lm.consensus_meta_hash()

    reloaded = _reload()

    assert reloaded.rule_offers.resolved == {rejected.offer_id, expiring.offer_id}
    assert not reloaded.rule_offers.offered
    assert reloaded.rule_offers.terminal_status[rejected.offer_id] == STATUS_REJECTED
    assert reloaded.rule_offers.terminal_status[expiring.offer_id] == STATUS_EXPIRED
    assert reloaded.consensus_meta_hash() == before
    # Never prunes back to empty -- that would revert to the legacy preimage.
    assert not reloaded.rule_offers.is_empty()


def test_empty_book_round_trips_as_empty(temp_database):
    """A chain with no rule sharing must reload with an empty book, so its
    meta hash stays on the pre-feature preimage."""
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    assert lm.rule_offers.is_empty()
    before = lm.consensus_meta_hash()

    reloaded = _reload()

    assert reloaded.rule_offers.is_empty()
    assert reloaded.consensus_meta_hash() == before


def test_block_budget_round_trips(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    lm.max_rule_txs_per_block = 3
    before = lm.consensus_meta_hash()

    reloaded = _reload()

    assert reloaded.max_rule_txs_per_block == 3
    assert reloaded.consensus_meta_hash() == before


def test_default_block_budget_round_trips(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    before = lm.consensus_meta_hash()
    reloaded = _reload()
    assert reloaded.max_rule_txs_per_block == DEFAULT_MAX_RULE_TXS_PER_BLOCK
    assert reloaded.consensus_meta_hash() == before


def test_shared_rule_budget_round_trips(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    lm.shared_rule_limits = replace(
        DEFAULT_SHARED_RULE_LIMITS, occurrences=4, total_nodes=33, width=48)
    lm.shared_rule_count = 3
    lm.shared_rule_nodes = 21
    before = lm.consensus_meta_hash()

    reloaded = _reload()

    assert reloaded.shared_rule_limits == lm.shared_rule_limits
    assert (reloaded.shared_rule_count, reloaded.shared_rule_nodes) == (3, 21)
    assert reloaded.consensus_meta_hash() == before


def test_default_shared_rule_budget_round_trips(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    before = lm.consensus_meta_hash()
    reloaded = _reload()
    assert reloaded.shared_rule_limits == DEFAULT_SHARED_RULE_LIMITS
    assert (reloaded.shared_rule_count, reloaded.shared_rule_nodes) == (0, 0)
    assert reloaded.consensus_meta_hash() == before


def test_the_block_apply_rows_carry_the_budget(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    lm.shared_rule_limits = replace(DEFAULT_SHARED_RULE_LIMITS, rule_nodes=12)
    lm.shared_rule_count = 5
    lm.shared_rule_nodes = 17
    snapshot = SimpleNamespace(
        tau_bytes=b"app rules",
        metadata={
            "lifecycle_manager": lm,
            "balances": {"acct": 1},
            "sequence_numbers": {"acct": 0},
            "consensus_rules_state": "consensus rules",
        },
    )
    kwargs = chain_state._canonical_state_kwargs(snapshot, head_hash="head-hash", head_num=21)
    assert kwargs["shared_rule_budget"] == {
        "limits": {**asdict(DEFAULT_SHARED_RULE_LIMITS), "rule_nodes": 12},
        "count": 5,
        "nodes": 17,
    }

    db.save_canonical_state_atomically(**kwargs)
    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    reloaded = chain_state._lifecycle_manager
    assert reloaded.shared_rule_limits == lm.shared_rule_limits
    assert (reloaded.shared_rule_count, reloaded.shared_rule_nodes) == (5, 17)


def test_the_budget_rows_are_canonical_json_and_decimal_counters(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    lm.shared_rule_count = 2
    _reload()
    assert db.get_chain_state_value("shared_rule_limits", "") == (
        '{"occurrences":10,"rule_bytes":1024,"rule_depth":8,"rule_nodes":32,'
        '"total_nodes":80,"width":384}'
    )
    assert db.get_chain_state_value("shared_rule_count", "") == "2"
    assert db.get_chain_state_value("shared_rule_nodes", "") == "0"


@pytest.mark.parametrize("key,value", [
    ("shared_rule_limits", "not json"),
    ("shared_rule_limits", '{"occurrences":10}'),
    ("shared_rule_limits", '{"occurrences":10,"rule_bytes":1024,"rule_depth":8,"rule_nodes":32,"total_nodes":80,"width":999}'),
    ("shared_rule_count", "many"),
    ("shared_rule_count", "-4"),
    ("shared_rule_nodes", ""),
])
def test_malformed_budget_rows_fall_back_to_the_defaults(temp_database, key, value):
    _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    chain_state.commit_state_to_db("head-hash", 20)
    db.set_chain_state_value(key, value)
    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    lm = chain_state._lifecycle_manager
    assert lm.shared_rule_limits == DEFAULT_SHARED_RULE_LIMITS
    assert (lm.shared_rule_count, lm.shared_rule_nodes) == (0, 0)


def test_lost_rule_text_does_not_change_the_meta_hash(temp_database):
    """`rule_text` is node-local. A reload that loses it must still hash the
    same, which is what makes acceptance validate from hashed state alone."""
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    offer = _offer()
    lm.rule_offers.submit_offer(offer)
    expected = lm.consensus_meta_hash()

    chain_state.commit_state_to_db("head-hash", 20)

    # Simulate a node that has the consensus-bound row but not the payload.
    import db as db_module
    with db_module.get_db_connection() as conn:
        conn.execute("UPDATE rule_offers_v1 SET rule_text = ''")

    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    reloaded = chain_state._lifecycle_manager

    assert reloaded.rule_offers.get_offer(offer.offer_id) is not None
    assert reloaded.rule_offers.offer_payloads.get(offer.offer_id) is None
    assert reloaded.consensus_meta_hash() == expected


def test_malformed_offer_rows_are_skipped(temp_database):
    """A corrupt row must not take the node down on startup."""
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    offer = _offer()
    lm.rule_offers.submit_offer(offer)
    chain_state.commit_state_to_db("head-hash", 20)

    import db as db_module
    with db_module.get_db_connection() as conn:
        conn.execute(
            "INSERT INTO rule_offers_v1 (offer_id, offerer_pubkey, recipient_pubkey, "
            "rule_text, expire_at_height, status) VALUES (?, ?, ?, ?, ?, ?)",
            ("not-hex", A, B, "x", 1, STATUS_OFFERED))
        conn.execute(
            "INSERT INTO rule_offers_v1 (offer_id, offerer_pubkey, recipient_pubkey, "
            "rule_text, expire_at_height, status) VALUES (?, ?, ?, ?, ?, ?)",
            ("ab" * 8, A, B, "x", 1, STATUS_OFFERED))

    chain_state._lifecycle_manager = ConsensusLifecycleManager(active_validators=["d" * 96])
    assert chain_state.load_state_from_db() is True
    reloaded = chain_state._lifecycle_manager

    assert list(reloaded.rule_offers.offered) == [offer.offer_id]


def test_every_commit_site_persists_rule_offers():
    """Static audit: every canonical commit in chain_state must persist the
    rule-sharing and approval arguments.

    A path that omits them leaves the offer/clause/request tables holding an
    older block's rows, so a restart rehydrates a stale book and computes a state
    hash no peer agrees with. This is a source audit rather than a behavioural
    test because the failure only shows up after a restart on one specific path,
    which is exactly how the Phase 9B/9C bugs escaped.

    A commit site may pass the arguments explicitly, or delegate to
    `_canonical_state_kwargs` -- in which case the BUILDER is audited instead,
    so centralising the arguments cannot quietly drop one. The startup
    `save_canonical_state_atomically` site, the staged swap of a reorg, the one-transaction
    `commit_prepared_block` site, and the non-authority
    `commit_block_and_canonical_state` site are covered; a naive audit of the
    first alone would never see the other two.
    """
    import ast
    import inspect

    source = inspect.getsource(chain_state)
    tree = ast.parse(source)
    required = {
        "rule_offers", "rule_clauses", "max_rule_txs_per_block",
        # Limits and usage counters of the shared-rule budget are hash-bound.
        "shared_rule_budget",
        # Co-signature approvals: the request book root (including which
        # approvers have voted) is bound into consensus_meta_hash, so a path
        # that omits it rehydrates a stale book after a restart.
        "approval_requests", "approval_slots_active",
        # Escrowed retractable transfers: the open book and resolved commitment
        # are bound into consensus_meta_hash.
        "retractable_transfers",
    }

    # Names bound from the audited builder, anywhere in the module.
    builder_names = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id == "_canonical_state_kwargs"):
            builder_names |= {t.id for t in node.targets if isinstance(t, ast.Name)}

    def _delegates(call, *, via):
        for kw in call.keywords:
            if via == "**" and kw.arg is None and isinstance(kw.value, ast.Name):
                if kw.value.id in builder_names:
                    return True
            if via == "canonical" and kw.arg == "canonical" and isinstance(kw.value, ast.Name):
                if kw.value.id in builder_names:
                    return True
        return False

    saves, commits, block_commits, swaps = [], [], [], []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr == "save_canonical_state_atomically":
            saves.append(node)
        elif node.func.attr == "commit_prepared_block":
            commits.append(node)
        elif node.func.attr == "commit_block_and_canonical_state":
            block_commits.append(node)
        elif node.func.attr == "swap":
            swaps.append(node)

    assert len(saves) == 1, (
        f"expected 1 save_canonical_state_atomically site in chain_state "
        f"(startup snapshot), found {len(saves)}; a new one must also "
        "pass every hash-bound argument"
    )
    # The swaps of a reorg and a start take their rows from one builder.
    replay_names = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id == "_replay_canonical_kwargs"):
            replay_names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    assert len(swaps) == 2, f"expected 2 staged swap sites (reorg, start), found {len(swaps)}"
    for swap in swaps:
        assert (swap.args and isinstance(swap.args[0], ast.Name)
                and swap.args[0].id in replay_names), (
            f"chain_state.py:{swap.lineno}: the swap must take its canonical rows "
            "from _replay_canonical_kwargs"
        )
    replay_builder = next(
        n for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef) and n.name == "_replay_canonical_kwargs"
    )
    replay_returned = set()
    for n in ast.walk(replay_builder):
        if (isinstance(n, ast.Return) and isinstance(n.value, ast.Call)
                and isinstance(n.value.func, ast.Name) and n.value.func.id == "dict"):
            replay_returned |= {kw.arg for kw in n.value.keywords}
    assert not required - replay_returned, (
        f"_replay_canonical_kwargs omits {sorted(required - replay_returned)}"
    )
    assert len(commits) == 2, (
        f"expected 2 commit_prepared_block sites in chain_state (block apply, "
        f"journal rebuild), found {len(commits)}"
    )
    assert len(block_commits) == 1, (
        "expected 1 commit_block_and_canonical_state site (non-authority block "
        f"apply), found {len(block_commits)}"
    )
    delegated = False
    for call in saves:
        if _delegates(call, via="**"):
            delegated = True
            continue
        missing = required - {kw.arg for kw in call.keywords}
        assert not missing, (
            f"chain_state.py:{call.lineno} omits {sorted(missing)} when persisting "
            "canonical state; a restart would rehydrate a stale rule-offer book"
        )
    journal_only = 0
    for call in commits:
        if _delegates(call, via="canonical"):
            delegated = True
            continue
        # A journal-only commit must SAY so. Omitting `canonical=` is exactly how
        # a site forgets the rows; `canonical=None` written out is a decision.
        explicit_none = any(
            kw.arg == "canonical" and isinstance(kw.value, ast.Constant)
            and kw.value.value is None
            for kw in call.keywords
        )
        assert explicit_none, (
            f"chain_state.py:{call.lineno}: a commit must either take its canonical "
            "rows from _canonical_state_kwargs or declare canonical=None explicitly"
        )
        journal_only += 1
    for call in block_commits:
        assert _delegates(call, via="canonical"), (
            f"chain_state.py:{call.lineno}: commit_block_and_canonical_state "
            "must take its canonical rows from _canonical_state_kwargs"
        )
        delegated = True
    assert journal_only <= 1, "more than one journal-only commit site"

    if delegated:
        builder = next(
            n for n in ast.walk(tree)
            if isinstance(n, ast.FunctionDef) and n.name == "_canonical_state_kwargs"
        )
        returned = set()
        for n in ast.walk(builder):
            if (isinstance(n, ast.Return) and isinstance(n.value, ast.Call)
                    and isinstance(n.value.func, ast.Name) and n.value.func.id == "dict"):
                returned |= {kw.arg for kw in n.value.keywords}
        missing = required - returned
        assert not missing, (
            f"_canonical_state_kwargs omits {sorted(missing)}; every commit site "
            "that delegates to it would rehydrate a stale book after a restart"
        )


def test_acceptances_do_not_grow_the_accumulation_or_the_restore_plan(temp_database):
    """A registered clause lives in the registry only: the application-rules
    accumulation and the restore plan are the same with or without it."""
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    chain_state._application_rules_state = "always ( o1[t]:bv[24] = i1[t]:bv[24] )."
    baseline_units = len(chain_state._application_rules_state.split("\n"))
    plan_before = chain_state.get_tau_restore_plan()

    for recipient, expire in ((B, 500), (C, 501)):
        offer = _offer(recipient=recipient, expire=expire)
        lm.rule_offers.submit_offer(offer)
        lm.rule_offers.submit_decision(RuleOfferDecision(
            offer_id=offer.offer_id, actor_pubkey=recipient, accept=True,
            rule_text=BLOCK_RULE))

    assert len(chain_state._application_rules_state.split("\n")) == baseline_units
    assert "i12" not in chain_state._application_rules_state
    assert chain_state.get_tau_restore_plan() == plan_before


def test_the_restore_plan_survives_a_reload_with_clauses(temp_database):
    lm = _seed_state(ConsensusLifecycleManager(active_validators=[A]))
    offer = _offer()
    lm.rule_offers.submit_offer(offer)
    lm.rule_offers.submit_decision(RuleOfferDecision(
        offer_id=offer.offer_id, actor_pubkey=B, accept=True, rule_text=BLOCK_RULE))
    before = chain_state.get_tau_restore_plan()

    reloaded = _reload()

    assert chain_state.get_tau_restore_plan() == before
    assert reloaded.rule_offers.clause_for(B, TARGET) is not None
