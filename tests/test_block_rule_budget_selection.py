"""The block maker selects rule transactions within the rule budget.

Drives the real admission, block production and block check, with a mocked
and with the real Tau engine. The selection must count rows the same way as
the block check, so each round makes a block, and the rows above the budget
stay pending for the next block.
"""
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

import pytest
from py_ecc.bls import G2Basic as bls

import chain_state
import config
import db
import tau_defs
from block import Block
from commands import createblock, sendtx
from commands.sendtx import _get_signing_message_bytes
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from consensus.governance import DEFAULT_MAX_RULE_TXS_PER_BLOCK
from consensus.rule_offers import RuleOffer

MINER_PRIVKEY_HEX = "11cebd90117355080b392cb7ef2fbdeff1150a124d29058ae48b19bebecd4f09"
MINER = bls.SkToPk(int(MINER_PRIVKEY_HEX, 16)).hex()
RULE = (
    "always ( (i1[t]:bv[24] > { #x000000 }:bv[24]) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )."
)
EXPIRE_AT = 5000


def _key(tag):
    sk = bls.KeyGen(f"rule_budget_{tag}".encode().ljust(32, b"_"))
    return sk, bls.SkToPk(sk).hex()


class _MockNode(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        config.set_database_path(os.path.join(self._tmpdir, "node.sqlite"))
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        chain_state._balances = {}
        chain_state._sequence_numbers = {}
        db.init_db()
        chain_state.load_genesis("data/genesis.json")
        db.clear_mempool()
        self._start_engine()

        self._saved_privkey = config.MINER_PRIVKEY
        self._saved_pubkey = getattr(config, "MINER_PUBKEY", None)
        config.MINER_PRIVKEY = MINER_PRIVKEY_HEX
        config.MINER_PUBKEY = MINER
        lm = chain_state._lifecycle_manager
        self._saved_budget = lm.max_rule_txs_per_block
        lm.active_validators = {MINER}
        lm.recompute_approval_threshold()
        self.checked = []
        real_verify = TauConsensusEngine.verify_block_header

        def verify(engine, *args, **kwargs):
            ok = real_verify(engine, *args, **kwargs)
            self.checked.append(ok)
            return ok

        patch.object(TauConsensusEngine, "verify_block_header", verify).start()

    def _start_engine(self):
        def mock_tau(rule_text=None, target_output_stream_index=1,
                     input_stream_values=None, **kwargs):
            if target_output_stream_index == 0:
                return tau_defs.ACK_RULE_PROCESSED
            return tau_defs.TAU_VALUE_ONE

        def mock_tau_multi(input_stream_values=None, **kwargs):
            return {1: tau_defs.TAU_VALUE_ONE, 8: "0", 9: "0"}

        patch("tau_manager.communicate_with_tau", side_effect=mock_tau).start()
        patch("tau_manager.communicate_with_tau_multi",
              side_effect=mock_tau_multi).start()
        patch("tau_manager.is_force_test_enabled", return_value=True).start()
        ready = patch("tau_manager.tau_ready").start()
        ready.is_set.return_value = True
        ready.wait.return_value = True

    def tearDown(self):
        patch.stopall()
        chain_state._lifecycle_manager.max_rule_txs_per_block = self._saved_budget
        config.MINER_PRIVKEY = self._saved_privkey
        if self._saved_pubkey is not None:
            config.MINER_PUBKEY = self._saved_pubkey
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _fund(self, account):
        chain_state._balances[account] = 10_000
        # Admission reads the published head, so it must hold the new account.
        chain_state.publish_memory_view()

    def _submit(self, payload, sk):
        payload["expiration_time"] = 9999999999
        payload["fee_limit"] = "10"
        payload["expire_at_height"] = EXPIRE_AT
        payload.setdefault("sequence_number", chain_state.get_sequence_number(
            payload["sender_pubkey"]))
        digest = hashlib.sha256(_get_signing_message_bytes(payload)).digest()
        payload["signature"] = bls.Sign(sk, digest).hex()
        result = sendtx.queue_transaction(json.dumps(payload))
        self.assertTrue(result.get("ok"), result)

    def _offer(self, tag):
        sk, offerer = _key(f"offerer_{tag}")
        _, recipient = _key(f"recipient_{tag}")
        self._fund(offerer)
        self._submit({
            "tx_type": "rule_offer", "sender_pubkey": offerer,
            "recipient_pubkey": recipient, "rule_text": RULE,
        }, sk)
        return RuleOffer(offerer_pubkey=offerer, recipient_pubkey=recipient,
                         rule_text=RULE, expire_at_height=EXPIRE_AT).offer_id_hex

    def _reject(self, tag, offer_id):
        sk, recipient = _key(f"recipient_{tag}")
        self._fund(recipient)
        self._submit({
            "tx_type": "rule_offer_reject", "sender_pubkey": recipient,
            "offer_id": offer_id,
        }, sk)

    def _height(self):
        return db.get_canonical_head_block()["header"]["block_number"]

    def _mine(self):
        before = self._height()
        result = createblock.create_block_from_mempool(allow_empty=False)
        head = db.get_canonical_head_block()
        made = head["header"]["block_number"] == before + 1
        return result, head, made

    def _pending(self):
        return [json.loads(p) for p in db.get_mempool_txs()]

    def _offers_to_reject(self, count):
        ids = [self._offer(f"r{i}") for i in range(count)]
        _, _, made = self._mine()
        self.assertTrue(made)
        return ids

    def _counted(self, txs):
        return sum(
            1 for tx in txs
            if TauConsensusEngine._counts_against_rule_budget(tx))

    def _assert_rounds(self, budget, slow, rejects):
        ids = self._offers_to_reject(rejects)
        chain_state._lifecycle_manager.max_rule_txs_per_block = budget
        for i in range(slow):
            self._offer(f"s{i}")
        for i, offer_id in enumerate(ids):
            self._reject(f"r{i}", offer_id)
        total = slow + rejects

        result, head, made = self._mine()
        if not made:
            rounds = [result] + [self._mine()[0] for _ in range(2)]
            self.fail(f"rounds within the budget: {rounds}")
        self.assertEqual(self._counted(head["transactions"]), min(total, budget))
        self.assertEqual(len(self._pending()), max(0, total - budget))
        self.assertNotIn(False, self.checked)

        if total > budget:
            result, head, made = self._mine()
            self.assertTrue(made, result)
            self.assertEqual(self._counted(head["transactions"]), total - budget)
            self.assertEqual(self._pending(), [])

    def _sender_rows(self, tag, offer_ids):
        """Rejects at seq 0.. and then a transfer, all from one sender."""
        sk, sender = _key(f"recipient_{tag}")
        _, payee = _key(f"payee_{tag}")
        self._fund(sender)
        rows = []
        for seq, offer_id in enumerate(offer_ids):
            self._submit({
                "tx_type": "rule_offer_reject", "sender_pubkey": sender,
                "offer_id": offer_id, "sequence_number": seq,
            }, sk)
            rows.append((sender, seq))
        seq = len(offer_ids)
        self._submit({
            "tx_type": "user_tx", "sender_pubkey": sender,
            "sequence_number": seq,
            "operations": {"1": [[sender, payee, "1"]]},
        }, sk)
        rows.append((sender, seq))
        return rows

    def _assert_sender_rows_kept(self, budget, rejects_per_sender):
        offers = {
            tag: [self._offer_to(tag, n) for n in range(count)]
            for tag, count in rejects_per_sender
        }
        _, _, made = self._mine()
        self.assertTrue(made)
        chain_state._lifecycle_manager.max_rule_txs_per_block = budget
        rows = {tag: self._sender_rows(tag, offers[tag])
                for tag, _ in rejects_per_sender}

        blocks = []
        for _ in range(4):
            if not self._pending():
                break
            result, head, made = self._mine()
            self.assertTrue(made, result)
            blocks.append({(tx["sender_pubkey"], tx["sequence_number"])
                           for tx in head["transactions"]})
        committed = set().union(*blocks)
        for tag, sender_rows in rows.items():
            self.assertEqual(set(sender_rows) - committed, set(), tag)
            self.assertEqual(
                chain_state.get_sequence_number(sender_rows[0][0]),
                len(sender_rows), tag)
        self.assertEqual(self._pending(), [])
        self.assertNotIn(False, self.checked)
        return rows, blocks

    def _offer_to(self, tag, n):
        sk, offerer = _key(f"offerer_{tag}_{n}")
        _, recipient = _key(f"recipient_{tag}")
        self._fund(offerer)
        self._submit({
            "tx_type": "rule_offer", "sender_pubkey": offerer,
            "recipient_pubkey": recipient, "rule_text": RULE,
        }, sk)
        return RuleOffer(offerer_pubkey=offerer, recipient_pubkey=recipient,
                         rule_text=RULE, expire_at_height=EXPIRE_AT).offer_id_hex

    def _check_later_rows_of_a_deferred_sender(self):
        self._assert_sender_rows_kept(1, [("g1", 2)])

    def _check_other_sender_keeps_its_rows(self):
        rows, blocks = self._assert_sender_rows_kept(2, [("g2", 1), ("g1", 2)])
        self.assertLessEqual(set(rows["g2"]), blocks[0])


class TestSelectionWithinRuleBudget(_MockNode):
    def test_default_budget(self):
        self._assert_rounds(DEFAULT_MAX_RULE_TXS_PER_BLOCK,
                            DEFAULT_MAX_RULE_TXS_PER_BLOCK, 1)

    def test_lower_governance_budget(self):
        self._assert_rounds(3, 3, 1)

    def test_lower_budget_with_fast_rule_rows(self):
        self._assert_rounds(2, 0, 3)

    def test_mix_of_fast_and_slow_rule_rows(self):
        self._assert_rounds(3, 2, 2)

    def test_block_within_budget_keeps_all_rows(self):
        self._assert_rounds(DEFAULT_MAX_RULE_TXS_PER_BLOCK,
                            DEFAULT_MAX_RULE_TXS_PER_BLOCK - 1, 1)

    def test_reject_row_alone(self):
        self._assert_rounds(DEFAULT_MAX_RULE_TXS_PER_BLOCK, 0, 1)

    def test_later_rows_of_a_deferred_sender_wait_with_it(self):
        self._check_later_rows_of_a_deferred_sender()

    def test_other_sender_keeps_its_rows(self):
        self._check_other_sender_keeps_its_rows()


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _native_available(),
                    reason="native tau module not available")
class TestSelectionWithinRuleBudgetNative(_MockNode):
    """The same rounds on the real Tau interpreter and the real block check."""

    def _start_engine(self):
        import pathlib

        import tau_manager
        import tau_native
        from errors import TauEngineCrash

        try:
            iface = tau_native.TauInterface("genesis.tau")
        except TauEngineCrash:
            self.skipTest("native interpreter unavailable in this process")
        tau_manager.tau_direct_interface = iface
        tau_manager.tau_ready.set()
        self.addCleanup(setattr, tau_manager, "tau_direct_interface", None)
        self.addCleanup(tau_manager.tau_ready.clear)
        consensus = json.loads(
            pathlib.Path("data/genesis.json").read_text())["consensus_rules"]
        for label, text in (
            ("transfer-rule", pathlib.Path(
                "rules/04_handle_valid_transfer.tau").read_text()),
            ("genesis-consensus",
             chain_state._preprocess_tau_spec_text(consensus)),
        ):
            out = tau_manager.communicate_with_tau(
                rule_text=text, target_output_stream_index=0,
                apply_rules_update=False, source=f"seed-{label}")
            self.assertNotIn("error", str(out).lower(), out)
        patch.dict("os.environ", {"TAU_FORCE_TEST": "0"}).start()
        patch("commands.createblock._BLS_AVAILABLE", True).start()
        patch("block.bls_signing_available", return_value=True).start()
        patch.object(TauConsensusEngine, "query_eligibility",
                     return_value=True).start()

    def test_default_budget(self):
        self._assert_rounds(DEFAULT_MAX_RULE_TXS_PER_BLOCK,
                            DEFAULT_MAX_RULE_TXS_PER_BLOCK, 1)

    def test_lower_governance_budget(self):
        self._assert_rounds(2, 2, 1)

    def test_later_rows_of_a_deferred_sender_wait_with_it(self):
        self._check_later_rows_of_a_deferred_sender()

    def test_other_sender_keeps_its_rows(self):
        self._check_other_sender_keeps_its_rows()


# --- the shared count and the block check ---------------------------------

A = "aa" * 48


def _view(budget):
    return ActiveConsensusView(
        target_height=10,
        consensus_rules="always ( o6[t]:bv[16] = i10[t]:bv[16] ).",
        active_validators=[bytes.fromhex(A)],
        mechanism_specific_metadata={
            "poa": True, "eligibility_mode": "validator_set",
            "max_rule_txs_per_block": budget,
        },
    )


def _tx(kind, i):
    if kind == "transfer":
        return {"tx_id": f"t-{i}", "tx_type": "user_tx", "sender_pubkey": A,
                "operations": {"1": [[A, A, 1]]}}
    if kind == "rule":
        return {"tx_id": f"u-{i}", "tx_type": "user_tx", "sender_pubkey": A,
                "operations": {"0": RULE}}
    return {"tx_id": f"{kind}-{i}", "tx_type": kind, "sender_pubkey": A}


def _check(txs, budget):
    blk = Block.create(block_number=10, previous_hash="00" * 32,
                       transactions=txs, proposer_pubkey=A,
                       timestamp=1234567890)
    blk.consensus_proof = {"scheme": "bls_header_sig", "signature": "ab" * 48}
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi",
               return_value={6: "1", 7: "1"}), \
         patch("tau_manager.communicate_with_tau", return_value="1"), \
         patch("consensus.engine.normalize_validator_set", return_value={A}):
        ready.is_set.return_value = True
        return TauConsensusEngine().verify_block_header(
            _view(budget), blk, {"proof_ok": True})


MIXES = {
    "rejects": ["rule_offer_reject"] * 3,
    "slow and fast": ["rule_offer", "rule_offer_reject", "rule_offer_accept"],
    "all kinds": ["rule", "rule_change_request", "rule_offer",
                  "rule_offer_reject", "transfer", "rule_change_cancel",
                  "consensus_rule_update"],
}

# The block check result for each mix, at the budget of the counted rows
# and at one row less: unchanged by the shared count.
CHECK_RESULTS = {"rejects": 3, "slow and fast": 3, "all kinds": 4}


@pytest.mark.parametrize("mix", sorted(MIXES))
def test_block_check_result_is_unchanged(mix):
    txs = [_tx(kind, i) for i, kind in enumerate(MIXES[mix])]
    counted = CHECK_RESULTS[mix]
    assert _check(txs, counted) is True
    assert _check(txs, counted - 1) is False


@pytest.mark.parametrize("mix", sorted(MIXES))
@pytest.mark.parametrize("budget", [1, 2, 3, 8])
def test_selection_keeps_what_the_check_accepts(mix, budget):
    from consensus.rule_budget import (
        counts_against_rule_budget,
        split_at_rule_budget,
    )

    txs = [_tx(kind, i) for i, kind in enumerate(MIXES[mix])]
    kept, deferred = split_at_rule_budget(txs, budget)
    assert sorted(kept + deferred) == list(range(len(txs)))
    kept_txs = [txs[i] for i in kept]
    assert _check(kept_txs, budget) is True
    counted = sum(1 for tx in kept_txs if counts_against_rule_budget(tx))
    assert counted == min(budget, CHECK_RESULTS[mix])
    assert all(counts_against_rule_budget(txs[i]) for i in deferred)


def test_selection_has_no_limit_without_a_budget():
    from consensus.rule_budget import split_at_rule_budget

    txs = [_tx("rule_offer", i) for i in range(20)]
    assert split_at_rule_budget(txs, None) == (list(range(20)), [])
