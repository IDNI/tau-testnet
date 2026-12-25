"""What `reorg_to` puts back into the mempool from an orphaned branch.

Block building never verifies signatures, so whatever the restore puts back
can be mined as it stands: a forged transaction that rode in on a losing fork
must not get past `sendtx.readmit_orphaned_transactions`.

Mock engine throughout (TAU_FORCE_TEST=1 from conftest, header verification
patched the way test_reorg_deep_chain.py does it); signatures are real BLS.
"""
import contextlib
import hashlib
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import MagicMock, PropertyMock, patch

import pytest

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import config
import db
import chain_state
import tau_manager
import tau_shrink
from py_ecc.bls import G2Basic
from block import Block, compute_tx_hash
from commands import gettxstatus, sendtx
from bls_keys import signed_block
from consensus.lanes import LANE_FAST, LANE_SLOW
from consensus.tx_signing import signing_message_bytes
from bls_keys import ZERO_PUBKEY

BASE_TS = 1_700_000_000

SK_ALICE, SK_BOB, SK_STRANGER, SK_FUNDER = 11111, 22222, 55555, 77777
PROPOSER_A, PROPOSER_B = SK_STRANGER, 66666
ALICE = G2Basic.SkToPk(SK_ALICE).hex()
BOB = G2Basic.SkToPk(SK_BOB).hex()
CAROL = G2Basic.SkToPk(33333).hex()
MALLORY = G2Basic.SkToPk(66666).hex()
FUNDER = G2Basic.SkToPk(SK_FUNDER).hex()
FUNDING = 3000


def sign(tx, sk):
    tx["signature"] = G2Basic.Sign(sk, hashlib.sha256(signing_message_bytes(tx)).digest()).hex()
    return tx


def transfer(sk, to, amount, seq, *, signer=None, **overrides):
    """A transfer from the key `sk`'s account, signed by `signer` (default: `sk`)."""
    sender = G2Basic.SkToPk(sk).hex()
    tx = {
        "tx_type": "user_tx",
        "sender_pubkey": sender,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "operations": {"1": [[sender, to, str(amount)]]},
        "fee_limit": "0",
    }
    tx.update(overrides)
    return sign(tx, signer if signer is not None else sk)


def dummy_signed(sender, seq, to, amount):
    return {
        "sender_pubkey": sender,
        "sequence_number": seq,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "operations": {"1": [[sender, to, str(amount)]]},
        "fee_limit": "0",
        "signature": "dummy_signature_for_testing",
    }


RULE = "always (o30[t]:bv[24] = i31[t]:bv[24])."
COMPILE_ERROR = "Tau staging compile error: Incompatible type information in o30"
# Seconds for an event that has to come. Only a test that fails waits this long.
EVENT_LIMIT = 60


def with_rule(tx, rule):
    tx["operations"]["0"] = rule
    return sign(tx, {ALICE: SK_ALICE, BOB: SK_BOB}[tx["sender_pubkey"]])


def compile_mock(compile_result):
    """`compile_result` is the return value, the side effect or the list of
    side effects of the isolated compile."""
    if callable(compile_result) or isinstance(compile_result, list):
        return MagicMock(side_effect=compile_result)
    return MagicMock(return_value=compile_result)


@contextlib.contextmanager
def rule_checks(compile_result, *, ready=True):
    """The rule checks and the in-process Tau steps of a node with no test switch.
    With `ready` None, the test sets `tau_manager.tau_ready` itself."""
    import tau_native
    compile_ = (compile_result if isinstance(compile_result, MagicMock)
                else compile_mock(compile_result))
    with contextlib.ExitStack() as stack:
        if ready is not None:
            stack.enter_context(patch.object(tau_manager.tau_ready, "is_set", return_value=ready))
        stack.enter_context(patch.object(tau_manager, "is_force_test_enabled", return_value=False))
        stack.enter_context(patch.object(tau_manager, "communicate_with_tau_multi",
                                         side_effect=_echo_multi))
        stack.enter_context(patch.object(tau_native, "compile_revisions_isolated_subprocess",
                                         compile_))
        yield compile_


@contextlib.contextmanager
def journal_checks(compile_result):
    """The rule checks of a node with isolated admission: a user rule is
    checked on the journal, here with the result of the compile mock. A step
    gets the answer of `communicate_with_tau_multi`."""
    import tau_admission

    def revise(_self, rule_text):
        error = compile_(None, [rule_text], timeout=None)
        return {"accepted": error is None, "diagnostics": error}

    context = types.SimpleNamespace(
        step=lambda inputs, recheck: tau_manager.communicate_with_tau_multi(
            input_stream_values=inputs))

    with rule_checks(compile_result) as compile_, \
            patch.object(tau_admission, "enabled", return_value=True), \
            patch.object(sendtx._AdmissionTau, "_ctx", lambda _self: context), \
            patch.object(sendtx._AdmissionTau, "revise", revise):
        yield compile_


@contextlib.contextmanager
def restore_with_rule_checks(compile_result):
    """Only the restore runs with the rule checks: the mock rebuild of a
    reorg needs the test switch."""
    compile_ = compile_mock(compile_result)
    readmit = sendtx.readmit_orphaned_transactions

    def checked(txs, **kw):
        with rule_checks(compile_):
            return readmit(txs, **kw)

    with patch.object(sendtx, "readmit_orphaned_transactions", side_effect=checked):
        yield compile_


@contextlib.contextmanager
def quiet():
    with contextlib.redirect_stdout(io.StringIO()):
        yield


def _echo_multi(**kw):
    vals = kw.get("input_stream_values") or {}
    return {1: str(vals.get(1, "0")), 5: "1", 8: "0", 9: "0"}


#: The admission budget of the tests of the restore waits, in seconds.
BUDGET = 10.0


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeBases:
    """The restore base of a worker-backed node with no Tau worker. The
    admission slots are real. A fork answers each step with `step`."""

    def __init__(self):
        self.built = 0
        self.forks = 0
        self.alive = set()
        self.step = lambda inputs: _echo_multi(input_stream_values=inputs)

    def prepare(self, base):
        if id(base) not in self.alive:
            self.built += 1
            self.alive.add(id(base))

    def fork(self, base, *, candidate_rules=(), label="admission"):
        self.forks += 1
        bases = self

        class Fork:
            def evaluate(self, inputs, multi=True, record=False):
                return bases.step(inputs)

            def dispose(self):
                pass

        return Fork(), {"journal_head": "head", "journal_sequence": 1}, types.SimpleNamespace(width=8)

    def dispose(self, base):
        self.alive.discard(id(base))


@contextlib.contextmanager
def isolated_restore(bases, clock, *, ready=True):
    """The restore of a worker-backed node: real slots, `bases`, `clock`, and
    the budget BUDGET. Only the restore runs with the rule checks, and
    `ready` as in `rule_checks`."""
    import tau_admission
    readmit = sendtx.readmit_orphaned_transactions

    def checked(txs, **kw):
        with rule_checks(None, ready=ready):
            return readmit(txs, **kw)

    with patch.object(tau_admission, "enabled", return_value=True), \
            patch.object(tau_admission, "default_budget", return_value=BUDGET), \
            patch.object(tau_admission.ForkBase, "prepare", lambda b: bases.prepare(b)), \
            patch.object(tau_admission.ForkBase, "fork", lambda b, **kw: bases.fork(b, **kw)), \
            patch.object(tau_admission.ForkBase, "dispose", lambda b: bases.dispose(b)), \
            patch.object(sendtx, "_restore_clock", clock), \
            patch.object(chain_state, "RESTORE_WAIT_STEP_SECONDS", 0.01), \
            patch.object(sendtx, "readmit_orphaned_transactions", side_effect=checked):
        yield


class HeldSlots:
    """Admission slots that this test holds, as other requests would."""

    def __init__(self):
        import tau_admission
        self._slots = tau_admission._slots
        self.count = 0

    def take(self, n):
        for _ in range(n):
            assert self._slots.acquire(blocking=False), "a slot is held by someone else"
            self.count += 1

    def take_all(self):
        import tau_admission
        self.take(tau_admission.MAX_CONCURRENT - self.count)

    def free(self):
        while self.count:
            self.count -= 1
            self._slots.release()


def hashes(entries):
    return [e.tx_hash for e in entries]


def submit_orphans(worker, txs):
    """Give `txs` to the restore thread, with the hold of a reorg."""
    worker.submit(worker.hold(txs, [compute_tx_hash(tx) for tx in txs if isinstance(tx, dict)]))


MINER_PRIVKEY = "11cebd90117355080b392cb7ef2fbdeff1150a124d29058ae48b19bebecd4f09"


class ReorgRestoreTestCase(unittest.TestCase):
    """Block 1 funds ALICE and BOB from the genesis account (shared prefix).
    Block 2 is the one that gets orphaned; the winning branch is two blocks
    long, so the node ends up at #3 and the next block is #4."""

    @classmethod
    def setUpClass(cls):
        cls.genesis_dir = tempfile.TemporaryDirectory()
        cls.genesis_path = os.path.join(cls.genesis_dir.name, "genesis.json")
        subprocess.run(
            [sys.executable, os.path.join(project_root, "scripts", "gen_genesis.py"),
             "--validator-privkey", MINER_PRIVKEY, "--out", cls.genesis_path],
            check=True, capture_output=True, cwd=project_root,
        )

    @classmethod
    def tearDownClass(cls):
        cls.genesis_dir.cleanup()

    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix='.sqlite')
        os.close(fd)
        self.original_db_path = config.STRING_DB_PATH
        config.set_database_path(self.db_path)

        chain_state._balances.clear()
        chain_state._sequence_numbers.clear()
        db._db_conn = None
        db.init_db()
        db.clear_mempool()
        chain_state.load_genesis(self.genesis_path)
        chain_state._genesis_accounts_state = {FUNDER: chain_state.GENESIS_BALANCE}
        chain_state._balances[FUNDER] = chain_state.GENESIS_BALANCE

        self.original_miner = config.MINER_PRIVKEY
        config.MINER_PRIVKEY = MINER_PRIVKEY

        self.patches = [
            patch('consensus.engine.TauConsensusEngine.verify_block_header', return_value=True),
            patch('consensus.engine.TauConsensusEngine.query_eligibility', return_value=True),
            patch.object(tau_manager.tau_ready, 'wait', return_value=False),
            patch.object(chain_state, '_refused_blocks', {}),
        ]
        for p in self.patches:
            p.start()
        self.genesis_hash = db.get_genesis_hash()
        self.container = types.SimpleNamespace(db=db)

        self.prefix = self.block(1, self.genesis_hash, [
            transfer(SK_FUNDER, ALICE, FUNDING, 0),
            transfer(SK_FUNDER, BOB, FUNDING, 1),
        ], PROPOSER_A)
        self.ingest([self.prefix])

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        config.MINER_PRIVKEY = self.original_miner
        config.set_database_path(self.original_db_path)
        if getattr(db, '_db_conn', None) is not None:
            db._db_conn.close()
            db._db_conn = None
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    @staticmethod
    def block(number, prev, txs, proposer):
        return signed_block(proposer, block_number=number, previous_hash=prev,
                            transactions=txs, timestamp=BASE_TS + number)

    def ingest(self, blocks):
        for blk in blocks:
            self.assertEqual(chain_state.ingest_block(blk).status, 'added')

    def head(self):
        return db.get_canonical_head()['block_hash']

    def adopt_orphan_to_be(self, txs):
        """Make block 2, carrying `txs`, the canonical head."""
        self.orphan = self.block(2, self.prefix.block_hash, txs, PROPOSER_A)
        self.ingest([self.orphan])
        with quiet():
            self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), self.orphan.block_hash)

    def make_prefix_the_tip(self):
        # The restore checks the funds on the tip, as sendtx does.
        with quiet():
            self.assertTrue(chain_state.maybe_update_canonical_head())

    def win_with(self, txs_in_b2=()):
        """Fork off block 1 with a longer branch; the node reorgs onto it."""
        b2 = self.block(2, self.prefix.block_hash, list(txs_in_b2), PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        with quiet():
            self.assertTrue(chain_state.maybe_update_canonical_head())
        self.assertEqual(self.head(), b3.block_hash)

    def reorg(self, orphaned_txs, winning_txs=()):
        self.adopt_orphan_to_be(orphaned_txs)
        self.win_with(winning_txs)

    def mine(self):
        from commands import createblock
        mock_tau = MagicMock()
        mock_tau.tau_ready.is_set.return_value = True
        mock_tau.communicate_with_tau.return_value = "100"
        mock_tau.communicate_with_tau_multi.side_effect = _echo_multi
        # Whatever validator the genesis in use names; header proofs are patched.
        validators = sorted(chain_state._lifecycle_manager.active_validators)
        with patch("commands.createblock.tau_manager", mock_tau), \
                patch("consensus.engine.tau_manager", mock_tau), \
                patch("chain_state.tau_manager", mock_tau), \
                patch.object(config, "MINER_PUBKEY", validators[0] if validators else config.MINER_PUBKEY), \
                quiet():
            return createblock.create_block_from_mempool()

    def status(self, tx):
        raw = gettxstatus.execute(f"gettxstatus {compute_tx_hash(tx)}", self.container)
        resp = json.loads(raw)
        self.assertEqual(resp["status"], "ok", resp)
        return resp["data"]

    def in_mempool(self, tx):
        return db.get_mempool_entry(compute_tx_hash(tx)) is not None

    def row(self, tx):
        with db._db_lock:
            return db._db_conn.execute(
                "SELECT fee_limit, estimated_fee, lane, status FROM mempool WHERE tx_hash = ?",
                (compute_tx_hash(tx),),
            ).fetchone()


class TestOrphanedTransactionsAreReadmitted(ReorgRestoreTestCase):
    def test_forged_transaction_is_not_restored_or_mined(self):
        # ALICE's account, a stranger's signature.
        forged = transfer(SK_ALICE, MALLORY, 500, 0, signer=SK_STRANGER)
        self.reorg([forged])
        self.assertEqual(chain_state.get_balance(MALLORY), 0, "the reorg rolled the forgery back")

        self.assertFalse(self.in_mempool(forged), "a forged transaction came back through the reorg")
        status = self.status(forged)
        self.assertEqual(status["status"], "rejected")
        self.assertEqual(status["reason"], "INVALID_SIGNATURE")

        head_before = self.head()
        mined = self.mine()
        self.assertNotIn("block_hash", mined, mined)
        self.assertEqual(self.head(), head_before)
        self.assertEqual(chain_state.get_balance(MALLORY), 0)

    def test_genuine_transaction_is_restored_and_mined(self):
        genuine = transfer(SK_ALICE, CAROL, 5, 0)
        self.reorg([genuine])
        self.assertEqual(chain_state.get_balance(CAROL), 0)

        self.assertTrue(self.in_mempool(genuine))
        self.assertEqual(self.status(genuine)["status"], "queued")
        mined = self.mine()
        self.assertIn("block_hash", mined, mined)
        self.assertIn(compute_tx_hash(genuine), db.get_canonical_head()["tx_ids"])
        self.assertEqual(chain_state.get_balance(CAROL), 5)

    def test_transaction_that_is_also_on_the_winning_branch_is_not_restored(self):
        shared = transfer(SK_ALICE, CAROL, 5, 0)
        self.reorg([shared], winning_txs=[shared])
        self.assertEqual(chain_state.get_balance(CAROL), 5)
        self.assertFalse(self.in_mempool(shared))
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(shared)))
        self.assertEqual(self.status(shared)["status"], "confirmed")

    def test_sequence_the_winning_branch_used_is_stale(self):
        lost = transfer(SK_ALICE, CAROL, 5, 0)
        won = transfer(SK_ALICE, MALLORY, 7, 0)
        self.reorg([lost], winning_txs=[won])
        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)

        self.assertFalse(self.in_mempool(lost))
        status = self.status(lost)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "INVALID_SEQUENCE"))

    def test_orphaned_run_is_kept_behind_a_transaction_already_pending(self):
        t0, t1 = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_ALICE, CAROL, 2, 1)
        t2 = transfer(SK_ALICE, CAROL, 3, 2)
        self.adopt_orphan_to_be([t0, t1])
        # Admitted against the old chain, where ALICE's next sequence is 2.
        queued = sendtx.queue_transaction(json.dumps(t2), propagate=False)
        self.assertTrue(queued["ok"], queued)
        self.win_with()

        for tx in (t0, t1, t2):
            self.assertTrue(self.in_mempool(tx), f"seq {tx['sequence_number']} was dropped")
        mined = self.mine()
        self.assertIn("block_hash", mined, mined)
        self.assertEqual([tx["sequence_number"] for tx in db.get_canonical_head()["transactions"]],
                         [0, 1, 2])
        self.assertEqual(chain_state.get_balance(CAROL), 6)

    def test_forgery_in_front_of_a_genuine_transaction_takes_it_down_too(self):
        forged = transfer(SK_ALICE, MALLORY, 500, 0, signer=SK_STRANGER)
        behind = transfer(SK_ALICE, CAROL, 5, 1)
        self.reorg([forged, behind])

        self.assertFalse(self.in_mempool(forged))
        self.assertFalse(self.in_mempool(behind))
        self.assertEqual(self.status(forged)["reason"], "INVALID_SIGNATURE")
        status = self.status(behind)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "INVALID_SEQUENCE"))

    def test_transaction_past_its_height_deadline_is_dropped(self):
        # Valid while block 2 is the tip's child; dead once the next block is 4.
        late = transfer(SK_ALICE, CAROL, 5, 0, expire_at_height=4)
        self.adopt_orphan_to_be([late])
        self.assertEqual(chain_state.get_balance(CAROL), 5)
        self.win_with()

        self.assertFalse(self.in_mempool(late))
        status = self.status(late)
        self.assertEqual((status["status"], status["reason"]), ("expired", "TX_EXPIRED"))

    def test_transaction_past_its_wall_clock_deadline_is_dropped(self):
        # After the old block's timestamp, before now.
        stale = transfer(SK_ALICE, CAROL, 5, 0, expiration_time=1_750_000_000)
        self.reorg([stale])

        self.assertFalse(self.in_mempool(stale))
        status = self.status(stale)
        self.assertEqual((status["status"], status["reason"]), ("expired", "TX_EXPIRED"))

    def test_full_mempool_stops_the_restore_and_evicts_nothing(self):
        resident = dummy_signed("d" * 96, 0, CAROL, 1)
        resident_hash = compute_tx_hash(resident)
        a0, a1 = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_ALICE, CAROL, 2, 1)
        b0 = transfer(SK_BOB, CAROL, 3, 0)
        self.adopt_orphan_to_be([a0, a1, b0])
        db.add_mempool_tx(json.dumps(resident), resident_hash, int(time.time() * 1000))
        with patch.object(config, "MAX_MEMPOOL_TXS", 2):
            self.win_with()

        self.assertIsNotNone(db.get_mempool_entry(resident_hash), "restore evicted a resident row")
        self.assertTrue(self.in_mempool(a0))
        self.assertEqual(db.count_mempool_txs(), 2)
        for tx in (a1, b0):
            self.assertFalse(self.in_mempool(tx))
            status = self.status(tx)
            self.assertEqual((status["status"], status["reason"]), ("evicted", "MEMPOOL_FULL"))

    def test_only_the_first_few_orphaned_transactions_are_verified(self):
        txs = [transfer(SK_ALICE, CAROL, 1, seq) for seq in range(4)]
        self.adopt_orphan_to_be(txs)
        with patch.object(config, "REORG_RESTORE_MAX_VERIFY", 2), \
                patch.object(sendtx, "verify_tx_signature",
                             wraps=sendtx.verify_tx_signature) as verify:
            self.win_with()

        self.assertEqual(verify.call_count, 2)
        self.assertTrue(self.in_mempool(txs[0]) and self.in_mempool(txs[1]))
        for tx in txs[2:]:
            self.assertFalse(self.in_mempool(tx))
            status = self.status(tx)
            self.assertEqual((status["status"], status["reason"]), ("evicted", "RESTORE_LIMIT"))


class TestReadmitDirectly(ReorgRestoreTestCase):
    """The function `reorg_to` calls, with no fork around it."""

    def setUp(self):
        super().setUp()
        self.make_prefix_the_tip()

    def test_the_cap_keeps_the_first_sequences_of_each_sender(self):
        alice = [transfer(SK_ALICE, CAROL, 1, seq) for seq in range(2)]
        bob = [transfer(SK_BOB, CAROL, 1, seq) for seq in range(2)]
        with patch.object(config, "REORG_RESTORE_MAX_VERIFY", 3):
            result = sendtx.readmit_orphaned_transactions([bob[1], alice[1], bob[0], alice[0]])
        # The input starts with a transaction of BOB, so BOB comes first.
        self.assertEqual(result, {"restored": [compute_tx_hash(tx) for tx in bob + alice[:1]],
                                  "dropped": {compute_tx_hash(alice[1]): "RESTORE_LIMIT"},
                                  "deferred": []})

    def test_restore_drops_transfer_with_invalid_recipient_key(self):
        bad = transfer(SK_ALICE, ZERO_PUBKEY, 1, 0)
        good = transfer(SK_BOB, CAROL, 1, 0)
        result = sendtx.readmit_orphaned_transactions([bad, good])
        bad_hash = compute_tx_hash(bad)
        good_hash = compute_tx_hash(good)
        self.assertIn(bad_hash, result["dropped"])
        self.assertEqual(result["dropped"][bad_hash], "TX_INVALID")
        self.assertIn(good_hash, result["restored"])
        self.assertFalse(self.in_mempool(bad))
        self.assertTrue(self.in_mempool(good))

    def test_restored_rows_keep_their_fee_limit_and_lane(self):
        plain = transfer(SK_ALICE, CAROL, 1, 0, fee_limit="7")
        rule = transfer(SK_ALICE, CAROL, 1, 1, fee_limit="3")
        rule["operations"]["0"] = "always (o30[t]:bv[24] = i31[t]:bv[24])."
        sign(rule, SK_ALICE)

        result = sendtx.readmit_orphaned_transactions([plain, rule])

        self.assertEqual(result["dropped"], {})
        self.assertEqual(result["restored"], [compute_tx_hash(plain), compute_tx_hash(rule)])
        plain_row, rule_row = self.row(plain), self.row(rule)
        self.assertEqual((plain_row[0], plain_row[1], plain_row[2]), (7, 0, LANE_FAST))
        self.assertEqual((rule_row[0], rule_row[1], rule_row[2]), (3, 0, LANE_SLOW))

    def test_slow_lane_quota_is_honoured_without_evicting(self):
        resident_rule = transfer(SK_BOB, CAROL, 1, 0)
        resident_rule["operations"]["0"] = "always (o30[t]:bv[24] = i31[t]:bv[24])."
        sign(resident_rule, SK_BOB)
        db.add_mempool_tx(json.dumps(resident_rule), compute_tx_hash(resident_rule),
                          int(time.time() * 1000), lane=LANE_SLOW)
        rule = transfer(SK_ALICE, CAROL, 1, 0)
        rule["operations"]["0"] = "always (o32[t]:bv[24] = i33[t]:bv[24])."
        sign(rule, SK_ALICE)
        plain = transfer(SK_BOB, CAROL, 1, 1)

        # 10 slots leave the slow lane a quota of one, which the resident rule holds.
        with patch.object(config, "MAX_MEMPOOL_TXS", 10):
            result = sendtx.readmit_orphaned_transactions([rule, plain])

        self.assertEqual(result["dropped"], {compute_tx_hash(rule): "MEMPOOL_FULL"})
        self.assertEqual(result["restored"], [compute_tx_hash(plain)])
        self.assertTrue(self.in_mempool(resident_rule))
        self.assertFalse(self.in_mempool(rule))

    def test_non_transactions_are_skipped_and_nothing_raises(self):
        genuine = transfer(SK_ALICE, CAROL, 1, 0)
        result = sendtx.readmit_orphaned_transactions(
            ["a" * 64, None, {"sender_pubkey": 5}, {}, genuine])
        self.assertEqual(result["restored"], [compute_tx_hash(genuine)])
        self.assertEqual(len(result["dropped"]), 2)
        self.assertTrue(self.in_mempool(genuine))
        with self.assertNoLogs("commands.sendtx", level="WARNING"):
            result = sendtx.readmit_orphaned_transactions(["a" * 64, None, 7])
        self.assertEqual(result, {"restored": [], "dropped": {}, "deferred": []})

    def test_restore_compiles_a_consensus_revision_on_the_tip(self):
        """A consensus_rule_update gets the staging compile of sendtx."""
        update = {
            "tx_type": "consensus_rule_update",
            "sender_pubkey": ALICE,
            "sequence_number": 0,
            "expiration_time": 9999999999,
            "expire_at_height": 5000,
            "fee_limit": "0",
            "rule_revisions": ["always ( o6[t]:bv[16] = { 0 }:bv[16] )."],
            "activate_at_height": 1000,
        }
        sign(update, SK_ALICE)
        import tau_native
        import consensus.admission as admission
        with patch("consensus.admission._open_governance_admission", return_value=True), \
                patch.object(tau_manager.tau_ready, "is_set", return_value=True), \
                patch.object(tau_native, "compile_revisions_isolated_subprocess",
                             return_value=None) as compile_, \
                patch.object(admission, "validate_mempool_admission",
                             wraps=admission.validate_mempool_admission) as validate:
            result = sendtx.readmit_orphaned_transactions([update])

        self.assertEqual(result["dropped"], {})
        self.assertEqual(result["restored"], [compute_tx_hash(update)])
        compile_.assert_called_once()
        self.assertTrue(validate.called)
        self.assertEqual(self.row(update)[2], LANE_SLOW)

    def test_restore_while_tau_is_not_ready_waits_with_each_transaction(self):
        rule = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        plain = transfer(SK_BOB, CAROL, 1, 0)
        update = sign({
            "tx_type": "consensus_rule_update",
            "sender_pubkey": FUNDER,
            "sequence_number": 2,
            "expiration_time": 9999999999,
            "expire_at_height": 5000,
            "fee_limit": "0",
            "rule_revisions": ["always ( o6[t]:bv[16] = { 0 }:bv[16] )."],
            "activate_at_height": 1000,
        }, SK_FUNDER)
        clock = FakeClock()
        governance = patch("consensus.admission._open_governance_admission", return_value=True)
        with governance, patch.object(sendtx, "_restore_clock", clock), \
                rule_checks(None, ready=False) as compile_:
            result = sendtx.readmit_orphaned_transactions([rule, plain, update])

        # The rule meets a node that did no work: the pass ends there.
        compile_.assert_not_called()
        self.assertEqual((result["restored"], result["dropped"]), ([], {}))
        self.assertEqual(hashes(result["deferred"]),
                         [compute_tx_hash(tx) for tx in (rule, plain, update)])
        # Without isolated admission, each check needs Tau: all wait for it.
        self.assertEqual([(e.waits_for, e.tries) for e in result["deferred"]],
                         [("ready", 0)] * 3)
        self.assertFalse(self.in_mempool(rule) or self.in_mempool(plain))
        self.assertEqual(self.status(rule)["status"], "unknown")

        with governance, patch.object(sendtx, "_restore_clock", clock), \
                rule_checks(None) as compile_:
            result = sendtx.readmit_orphaned_transactions(result["deferred"])
        self.assertEqual(compile_.call_count, 2)
        self.assertEqual(result, {"restored": [compute_tx_hash(tx) for tx in (rule, plain, update)],
                                  "dropped": {}, "deferred": []})

    def test_restore_tries_a_rule_whose_compile_cannot_run_3_times(self):
        import tau_native
        lost = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        late = with_rule(transfer(SK_BOB, CAROL, 1, 0), RULE)
        failures = [tau_native.NativeTauUnavailable("spawn failed"),
                    tau_native.RuleCompileTimeout("budget spent")] * 3
        clock = FakeClock()
        import tau_admission
        with rule_checks(failures) as compile_, patch.object(sendtx, "_restore_clock", clock), \
                patch.object(tau_admission, "default_budget", return_value=BUDGET):
            result = sendtx.readmit_orphaned_transactions([lost, late])
            for tries in (1, 2):
                self.assertEqual((result["restored"], result["dropped"]), ([], {}))
                self.assertEqual([e.tries for e in result["deferred"]], [tries, tries])
                self.assertEqual({e.due for e in result["deferred"]}, {clock.now + BUDGET})
                # Before its time, no try.
                again = sendtx.readmit_orphaned_transactions(result["deferred"])
                self.assertEqual(compile_.call_count, 2 * tries)
                self.assertEqual(hashes(again["deferred"]), hashes(result["deferred"]))
                clock.advance(BUDGET)
                result = sendtx.readmit_orphaned_transactions(again["deferred"])

        self.assertEqual(compile_.call_count, 6)
        self.assertEqual(result, {"restored": [], "deferred": [], "dropped": {
            compute_tx_hash(lost): "ADMISSION_UNAVAILABLE",
            compute_tx_hash(late): "ADMISSION_TIMEOUT",
        }})
        self.assertEqual(self.status(late)["reason"], "ADMISSION_TIMEOUT")

    def test_restore_tries_a_clause_rule_whose_evaluator_is_lost_again(self):
        from consensus import sender_policy
        from tau_speculation import WorkerLost
        # An o5 rule registers a clause, and a clause rule carries no transfer.
        clause = transfer(SK_ALICE, CAROL, 1, 0)
        clause["operations"] = {}
        with_rule(clause, "always ( (o5[t]:bv[24] = { #x000000 }:bv[24]) ).")
        clock = FakeClock()
        with rule_checks(None), patch.object(sendtx, "_restore_clock", clock), \
                patch.object(sender_policy, "clause_builds",
                             side_effect=[WorkerLost("evaluator lost"), (True, None)]) as builds:
            result = sendtx.readmit_orphaned_transactions([clause])
            self.assertEqual(builds.call_count, 1, result)
            self.assertEqual((result["restored"], result["dropped"]), ([], {}))
            self.assertEqual([(e.tries, e.last[0]) for e in result["deferred"]],
                             [(1, "ADMISSION_UNAVAILABLE")])
            clock.advance(result["deferred"][0].due - clock.now)
            result = sendtx.readmit_orphaned_transactions(result["deferred"])

        self.assertEqual(result, {"restored": [compute_tx_hash(clause)], "dropped": {},
                                  "deferred": []})

    def test_restore_checks_again_when_the_head_moves(self):
        rule = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        heads = iter(["h1", "h2", "h2", "h2"])
        with rule_checks(None) as compile_, \
                patch.object(chain_state, "get_committed_head_hash",
                             side_effect=lambda: next(heads)):
            result = sendtx.readmit_orphaned_transactions([rule])

        self.assertEqual(compile_.call_count, 2)
        self.assertEqual(result, {"restored": [compute_tx_hash(rule)], "dropped": {}, "deferred": []})

    def test_a_moved_head_checks_only_the_open_transaction_again(self):
        first = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        second = with_rule(transfer(SK_BOB, CAROL, 1, 0), RULE)
        heads = iter(["h1", "h1", "h1", "h2", "h2", "h2"])
        with rule_checks(None) as compile_, \
                patch.object(chain_state, "get_committed_head_hash",
                             side_effect=lambda: next(heads)):
            result = sendtx.readmit_orphaned_transactions([first, second])

        self.assertEqual(compile_.call_count, 3)
        self.assertEqual(result["restored"], [compute_tx_hash(first), compute_tx_hash(second)])

    def test_restore_tries_again_later_on_a_head_that_keeps_moving(self):
        rule = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        plain = transfer(SK_BOB, CAROL, 1, 0)
        heads = itertools.count()
        clock = FakeClock()
        with rule_checks(None) as compile_, patch.object(sendtx, "_restore_clock", clock), \
                patch.object(chain_state, "get_committed_head_hash",
                             side_effect=lambda: f"h{next(heads)}"):
            result = sendtx.readmit_orphaned_transactions([rule, plain])

        self.assertEqual(compile_.call_count, sendtx._HEAD_ATTEMPTS)
        self.assertEqual((result["restored"], result["dropped"]), ([], {}))
        self.assertEqual([(e.tries, e.last[0]) for e in result["deferred"]],
                         [(1, "ADMISSION_UNAVAILABLE")] * 2)
        self.assertFalse(self.in_mempool(rule) or self.in_mempool(plain))

        with rule_checks(None), patch.object(sendtx, "_restore_clock", clock):
            clock.advance(max(e.due for e in result["deferred"]) - clock.now)
            result = sendtx.readmit_orphaned_transactions(result["deferred"])
        self.assertEqual(result["restored"], [compute_tx_hash(rule), compute_tx_hash(plain)])


def fee_steps(fee):
    """In-process Tau steps that charge `fee` on o9."""
    return patch.object(tau_manager, "communicate_with_tau_multi",
                        side_effect=lambda **kw: {**_echo_multi(**kw), 9: str(fee)})


class TestRestoreRunsTheStepsOfSendtx(ReorgRestoreTestCase):
    """Each orphan gets the evaluation steps of sendtx on the tip, and its code."""

    def setUp(self):
        super().setUp()
        self.make_prefix_the_tip()

    def judged_alike(self, tx, code):
        sent = sendtx.queue_transaction(json.dumps(tx), propagate=False, dry_run=True)
        result = sendtx.readmit_orphaned_transactions([tx])
        tx_hash = compute_tx_hash(tx)
        self.assertEqual(sent.get("code"), code, sent)
        self.assertEqual(result, {"restored": [], "dropped": {tx_hash: code}, "deferred": []})
        self.assertFalse(self.in_mempool(tx))
        self.assertEqual(self.status(tx)["reason"], code)

    def test_a_fee_above_the_fee_limit_is_dropped(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0, fee_limit="4")
        with rule_checks(None), fee_steps(5):
            self.judged_alike(tx, "FEE_LIMIT_TOO_LOW")

    def test_a_transfer_that_the_tip_balance_cannot_cover_is_dropped(self):
        self.judged_alike(transfer(SK_ALICE, CAROL, FUNDING + 1, 0), "INSUFFICIENT_FUNDS")

    def test_an_approval_request_that_needs_no_approval_is_dropped(self):
        from consensus import sender_policy
        from consensus.facade import TipAdmissionView
        from consensus.policy_mock import MockPolicyEvaluator
        request = sign({
            "tx_type": "approval_request",
            "sender_pubkey": ALICE,
            "sequence_number": 0,
            "expiration_time": 9999999999,
            "expire_at_height": 100,
            "fee_limit": "1000",
            "recipient_pubkey": CAROL,
            "amount": 500,
            "approvers": {"18": BOB},
            "custom_inputs": {},
        }, SK_ALICE)
        sender_policy.set_evaluator("admission", MockPolicyEvaluator(pool="admission"))
        self.addCleanup(sender_policy.set_evaluator, "admission", None)
        # o5 allows the transfer with no votes.
        with rule_checks(None), fee_steps(10), \
                patch.object(TipAdmissionView, "approval_slots_active",
                             new_callable=PropertyMock, return_value=True):
            self.judged_alike(request, "APPROVAL_NOT_NEEDED")

    def test_two_orphans_of_one_sender_are_judged_alone(self):
        # Each fits the balance alone, as sendtx sees it. The sum does not.
        first = transfer(SK_ALICE, CAROL, 1500, 0, fee_limit="10")
        second = transfer(SK_ALICE, CAROL, 1500, 1, fee_limit="10")
        with rule_checks(None), fee_steps(10):
            result = sendtx.readmit_orphaned_transactions([first, second])
        self.assertEqual(result, {"restored": [compute_tx_hash(first), compute_tx_hash(second)],
                                  "dropped": {}, "deferred": []})
        self.assertEqual([self.row(tx)[1] for tx in (first, second)], [10, 10])

    def test_a_tau_step_that_cannot_run_waits_or_drops_the_transfer(self):
        import tau_admission
        failures = [
            (tau_admission.AdmissionBusy("every admission context is busy"),
             "ADMISSION_UNAVAILABLE", "wait"),
            (tau_admission.AdmissionUnavailable("the worker is lost"), "ADMISSION_UNAVAILABLE",
             "again"),
            (tau_admission.AdmissionTimeout("the budget is used"), "ADMISSION_TIMEOUT", "again"),
            (tau_admission.NodeCannotJudge("only the shrunk evaluator refuses the step"),
             "ADMISSION_UNAVAILABLE", None),
            (tau_admission.WidthStep("the shrink width grows"), "ADMISSION_UNAVAILABLE", None),
            (tau_admission.StepRefused("the engine refuses the step"), "TX_REJECTED", None),
        ]
        for amount, (failure, code, retry) in enumerate(failures, start=1):
            tx = transfer(SK_ALICE, CAROL, amount, 0)
            with self.subTest(code=code, retry=retry), rule_checks(None), \
                    patch.object(tau_admission, "enabled", return_value=True), \
                    patch.object(tau_admission, "open_context", side_effect=failure):
                if retry is None:
                    self.judged_alike(tx, code)
                    continue
                sent = sendtx.queue_transaction(json.dumps(tx), propagate=False, dry_run=True)
                result = sendtx.readmit_orphaned_transactions([tx])
            self.assertEqual((sent["code"], sent["retry"]), (code, retry))
            self.assertNotIn("retry", sendtx.public_result(sent))
            self.assertEqual((result["restored"], result["dropped"]), ([], {}))
            (entry,) = result["deferred"]
            self.assertEqual((entry.last[0], entry.tries, entry.waits_for),
                             (code, int(retry == "again"), "wait" if retry == "wait" else None))
            self.assertEqual(self.status(tx)["status"], "unknown")

    def test_an_exception_before_the_steps_drops_the_transfer(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        with patch.object(sendtx, "_admission_timestamp", side_effect=RuntimeError("clock")), \
                self.assertLogs("commands.sendtx", level="ERROR"):
            result = sendtx.readmit_orphaned_transactions([tx])
        self.assertEqual(result, {"restored": [], "dropped": {compute_tx_hash(tx): "INTERNAL_ERROR"},
                                  "deferred": []})

    def test_a_moved_head_runs_the_transfer_step_again(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        heads = iter(["h1", "h2", "h2", "h2"])
        with rule_checks(None), \
                patch.object(tau_manager, "communicate_with_tau_multi",
                             side_effect=_echo_multi) as steps, \
                patch.object(chain_state, "get_committed_head_hash",
                             side_effect=lambda: next(heads)):
            result = sendtx.readmit_orphaned_transactions([tx])
        self.assertEqual(steps.call_count, 2)
        self.assertEqual(result, {"restored": [compute_tx_hash(tx)], "dropped": {}, "deferred": []})

    def test_the_restored_row_has_the_estimated_fee_of_sendtx(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0, fee_limit="7")
        with rule_checks(None), fee_steps(3):
            sent = sendtx.queue_transaction(json.dumps(tx), propagate=False, dry_run=True)
            result = sendtx.readmit_orphaned_transactions([tx])
        self.assertEqual(result["restored"], [compute_tx_hash(tx)])
        self.assertEqual(sent["estimated_fee"], "3")
        self.assertEqual(tuple(self.row(tx)[:3]), (7, 3, LANE_FAST))

    def test_a_second_retract_for_one_entry_is_dropped(self):
        from consensus.retractable import parse_retractable_transfer
        park = {
            "tx_type": "retractable_transfer", "sender_pubkey": ALICE,
            "sequence_number": 5, "expiration_time": 9999999999,
            "expire_at_height": 50, "fee_limit": "10", "recipient_pubkey": CAROL,
            "amount": 100, "release_at_height": 60,
        }
        entry = parse_retractable_transfer(park)
        rid = entry.retractable_id.hex()
        with db._db_lock, db._db_conn:
            db._db_conn.execute(
                "INSERT INTO retractable_transfers_v1 (retractable_id, sender_pubkey, "
                "recipient_pubkey, amount, sequence_number, release_kind, release_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rid, entry.sender_pubkey, entry.recipient_pubkey, entry.amount,
                 entry.sequence_number, entry.kind, entry.release_at))

        def retract(seq, expiration_time):
            return sign({
                "tx_type": "retract_transfer", "sender_pubkey": ALICE,
                "sequence_number": seq, "expiration_time": expiration_time,
                "expire_at_height": 50, "fee_limit": "0", "retractable_id": rid,
            }, SK_ALICE)

        rival = sendtx.queue_transaction(json.dumps(retract(0, 9999999999)), propagate=False)
        self.assertTrue(rival["ok"], rival)
        self.judged_alike(retract(1, 9999999998), "DUPLICATE_RETRACT")
        self.assertEqual(db.count_mempool_txs(), 1)


def fail_for(name, key):
    """Make `db.<name>` raise when its first argument is `key`."""
    import sqlite3
    real = getattr(db, name)

    def call(first, *args, **kwargs):
        if first == key:
            raise sqlite3.OperationalError(f"disk I/O error in {name}")
        return real(first, *args, **kwargs)
    return patch.object(db, name, side_effect=call)


def park_retractable(sender, sequence):
    """A retractable entry of `sender` in the store; gives its id."""
    from consensus.retractable import parse_retractable_transfer
    entry = parse_retractable_transfer({
        "tx_type": "retractable_transfer", "sender_pubkey": sender,
        "sequence_number": sequence, "expiration_time": 9999999999,
        "expire_at_height": 50, "fee_limit": "10", "recipient_pubkey": CAROL,
        "amount": 100, "release_at_height": 60,
    })
    rid = entry.retractable_id.hex()
    with db._db_lock, db._db_conn:
        db._db_conn.execute(
            "INSERT INTO retractable_transfers_v1 (retractable_id, sender_pubkey, "
            "recipient_pubkey, amount, sequence_number, release_kind, release_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (rid, entry.sender_pubkey, entry.recipient_pubkey, entry.amount,
             entry.sequence_number, entry.kind, entry.release_at))
    return rid


def retract(sk, sequence):
    """A retract of a stored entry. It pays no fee, so it runs no Tau step."""
    sender = G2Basic.SkToPk(sk).hex()
    return sign({"tx_type": "retract_transfer", "sender_pubkey": sender,
                 "sequence_number": sequence, "expiration_time": 9999999999,
                 "expire_at_height": 50, "fee_limit": "0",
                 "retractable_id": park_retractable(sender, 5)}, sk)


class TestOneFailureKeepsTheRestoreGoing(ReorgRestoreTestCase):
    """An exception of one orphan drops only that orphan."""

    def setUp(self):
        super().setUp()
        self.make_prefix_the_tip()

    def restore(self, txs):
        with rule_checks(None), quiet():
            return sendtx.readmit_orphaned_transactions(txs)

    def assert_only_first_dropped(self, result, first, *others):
        self.assertEqual(result, {"restored": [compute_tx_hash(tx) for tx in others],
                                  "dropped": {compute_tx_hash(first): "INTERNAL_ERROR"},
                                  "deferred": []})
        self.assertFalse(self.in_mempool(first))
        self.assertEqual(self.status(first)["reason"], "INTERNAL_ERROR")
        self.assertTrue(all(self.in_mempool(tx) for tx in others))

    def test_an_error_of_the_retract_read_drops_only_that_orphan(self):
        retracts = [
            sign({"tx_type": "retract_transfer", "sender_pubkey": sender,
                  "sequence_number": 0, "expiration_time": 9999999999,
                  "expire_at_height": 50, "fee_limit": "0",
                  "retractable_id": park_retractable(sender, 5)}, sk)
            for sender, sk in ((ALICE, SK_ALICE), (BOB, SK_BOB))
        ]
        with fail_for("pending_retract_tx_hashes", ALICE):
            result = self.restore(retracts)
        self.assert_only_first_dropped(result, *retracts)

    def test_an_error_of_the_chain_location_read_drops_only_that_orphan(self):
        txs = [transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0),
               transfer(SK_FUNDER, CAROL, 3, 2)]
        for position in range(len(txs)):
            failing = txs[position]
            others = [tx for tx in txs if tx is not failing]
            with self.subTest(position=position):
                db.clear_mempool()
                with fail_for("get_canonical_tx_location", compute_tx_hash(failing)):
                    result = self.restore(txs)
                self.assert_only_first_dropped(result, failing, *others)

    def test_an_error_of_a_read_in_the_window_drops_only_that_orphan(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        with fail_for("get_pending_sequences", ALICE), \
                self.assertLogs("commands.sendtx", level="ERROR") as logs:
            result = self.restore([first, second])
        self.assert_only_first_dropped(result, first, second)
        [record] = [r for r in logs.records if r.getMessage().startswith("Reorg restore of")]
        self.assertEqual(record.getMessage(), f"Reorg restore of {compute_tx_hash(first)} failed: "
                                              "disk I/O error in get_pending_sequences")
        self.assertIsNotNone(record.exc_info)

    def test_an_error_of_the_insert_drops_only_that_orphan(self):
        import sqlite3
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        original = db.add_mempool_tx
        first_hash = compute_tx_hash(first)

        def add_or_fail(blob, tx_hash, *args, **kwargs):
            if tx_hash == first_hash:
                raise sqlite3.OperationalError("disk I/O error in add_mempool_tx")
            return original(blob, tx_hash, *args, **kwargs)
        with patch.object(db, "add_mempool_tx", side_effect=add_or_fail):
            result = self.restore([first, second])
        self.assert_only_first_dropped(result, first, second)

    def test_a_failed_orphan_leaves_the_next_of_its_sender_to_the_sequence_check(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_ALICE, CAROL, 2, 1)
        with fail_for("get_canonical_tx_location", compute_tx_hash(first)):
            result = self.restore([first, second])
        self.assertEqual(result, {"restored": [], "dropped": {
            compute_tx_hash(first): "INTERNAL_ERROR",
            compute_tx_hash(second): "INVALID_SEQUENCE",
        }, "deferred": []})

    def test_a_moved_head_does_not_change_the_drop_of_a_failed_orphan(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        heads = iter(["h1"])
        with fail_for("get_canonical_tx_location", compute_tx_hash(first)), \
                patch.object(chain_state, "get_committed_head_hash",
                             side_effect=lambda: next(heads, "h2")):
            result = self.restore([first, second])
        self.assert_only_first_dropped(result, first, second)

    def test_an_error_after_the_verdict_keeps_that_verdict(self):
        import sqlite3
        window = chain_state.admission_window

        @contextlib.contextmanager
        def window_that_fails_on_exit():
            with window():
                yield
            raise sqlite3.OperationalError("disk I/O error at the window exit")

        kept, refused = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, FUNDING + 1, 0)
        with patch.object(chain_state, "admission_window", window_that_fails_on_exit):
            result = self.restore([kept, refused])
        self.assertEqual(result, {"restored": [compute_tx_hash(kept)],
                                  "dropped": {compute_tx_hash(refused): "INSUFFICIENT_FUNDS"},
                                  "deferred": []})
        self.assertTrue(self.in_mempool(kept))

    def test_an_error_with_a_queued_row_counts_it_as_restored(self):
        import sqlite3
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        tx_hash = compute_tx_hash(tx)
        real = db.get_mempool_entry
        reads = []

        def second_read_fails(h):
            if h == tx_hash:
                reads.append(h)
                if len(reads) == 2:
                    raise sqlite3.OperationalError("disk I/O error in get_mempool_entry")
            return real(h)

        def sendtx_comes_first(*_args):
            queued = sendtx.queue_transaction(json.dumps(tx), propagate=False)
            self.assertTrue(queued["ok"], queued)
            return {"ok": False, "code": "TX_REJECTED", "message": "refused on the tip"}

        with patch.object(db, "get_mempool_entry", side_effect=second_read_fails), \
                patch.object(sendtx, "_restore_verdict", side_effect=sendtx_comes_first):
            result = self.restore([tx])
        self.assertEqual(result, {"restored": [tx_hash], "dropped": {}, "deferred": []})
        self.assertEqual(len(reads), 3, "the check, the window, the read after the error")
        self.assertIsNone(db.get_dropped_tx(tx_hash))

    def test_an_unreadable_mempool_row_gets_no_drop_record(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        with fail_for("get_mempool_entry", compute_tx_hash(first)):
            result = self.restore([first, second])
        self.assertEqual(result, {"restored": [compute_tx_hash(second)], "dropped": {}, "deferred": []})
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(first)))

    def test_an_error_of_the_drop_record_still_returns_the_verdicts(self):
        tx = transfer(SK_ALICE, CAROL, FUNDING + 1, 0)
        with patch.object(db, "record_dropped_txs", side_effect=RuntimeError("disk")), \
                self.assertLogs("commands.sendtx", level="ERROR") as logs:
            result = self.restore([tx])
        self.assertEqual(result, {"restored": [], "dropped": {compute_tx_hash(tx): "INSUFFICIENT_FUNDS"},
                                  "deferred": []})
        self.assertIn("Could not record dropped orphaned transactions", "\n".join(logs.output))

    def test_the_log_of_an_unexpected_error_names_the_restore_and_the_hash(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        tx_hash = compute_tx_hash(tx)
        # The rule step is the first step in the try of the evaluation.
        with patch.object(sendtx, "_rule_refusal", side_effect=RuntimeError("rule")):
            with self.assertLogs("commands.sendtx", level="ERROR") as restore_logs:
                sendtx.readmit_orphaned_transactions([tx])
            with self.assertLogs("commands.sendtx", level="ERROR") as sendtx_logs:
                sent = sendtx.queue_transaction(json.dumps(tx), propagate=False)
        restore_record = next(r for r in restore_logs.records
                              if r.getMessage().startswith("An unexpected error"))
        self.assertEqual(restore_record.getMessage(),
                         f"An unexpected error occurred in the reorg restore of {tx_hash}: rule")
        self.assertIsNotNone(restore_record.exc_info)
        self.assertEqual([r.getMessage() for r in sendtx_logs.records],
                         ["An unexpected error occurred in queue_transaction: rule"])
        self.assertEqual(sent["code"], "INTERNAL_ERROR")

    def test_the_log_of_an_error_before_the_steps_names_the_restore_and_the_hash(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        with patch.object(sendtx, "_admission_timestamp", side_effect=RuntimeError("clock")), \
                self.assertLogs("commands.sendtx", level="ERROR") as logs:
            sendtx.readmit_orphaned_transactions([tx])
        self.assertIn(f"An unexpected error occurred in the reorg restore of "
                      f"{compute_tx_hash(tx)}: clock",
                      [r.getMessage() for r in logs.records])


class TestRestoreSkipsAQueuedRow(ReorgRestoreTestCase):
    """A row that is already in the mempool costs no Tau context and no drop."""

    def setUp(self):
        super().setUp()
        self.make_prefix_the_tip()

    def queue(self, tx):
        queued = sendtx.queue_transaction(json.dumps(tx), propagate=False)
        self.assertTrue(queued["ok"], queued)

    def test_a_queued_orphan_is_not_judged_again(self):
        from consensus.facade import TipAdmissionView
        funded = chain_state.get_balance(ALICE)
        for amount, name in enumerate(("valid", "refused"), start=5):
            with self.subTest(verdict=name):
                db.clear_mempool()
                with chain_state._balance_lock:
                    chain_state._balances[ALICE] = funded
                tx = transfer(SK_ALICE, CAROL, amount, 0)
                self.queue(tx)
                if name == "refused":
                    # The tip balance is below the transfer that sendtx queued.
                    with chain_state._balance_lock:
                        chain_state._balances[ALICE] = amount - 1
                verdict = sendtx._restore_verdict(compute_tx_hash(tx), tx, TipAdmissionView())
                if name == "refused":
                    self.assertEqual(verdict.get("code"), "INSUFFICIENT_FUNDS", verdict)
                else:
                    self.assertNotIsInstance(verdict, dict, verdict)
                with patch.object(sendtx, "_restore_verdict",
                                  wraps=sendtx._restore_verdict) as judge:
                    result = sendtx.readmit_orphaned_transactions([tx])
                judge.assert_not_called()
                self.assertEqual(result, {"restored": [compute_tx_hash(tx)], "dropped": {}, "deferred": []})
                self.assertIsNone(db.get_dropped_tx(compute_tx_hash(tx)))
                self.assertTrue(self.in_mempool(tx))

    def test_a_row_queued_during_the_check_gets_no_drop(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)

        def sendtx_comes_first(*_args):
            self.queue(tx)
            return {"ok": False, "code": "TX_REJECTED", "message": "refused on the tip"}

        with patch.object(sendtx, "_restore_verdict", side_effect=sendtx_comes_first) as judge:
            result = sendtx.readmit_orphaned_transactions([tx])
        judge.assert_called_once()
        self.assertEqual(result, {"restored": [compute_tx_hash(tx)], "dropped": {}, "deferred": []})
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(tx)))
        self.assertTrue(self.in_mempool(tx))

    def test_a_stale_row_of_an_owed_sweep_is_left_to_the_sweep(self):
        import sqlite3
        from test_sweep_failed_commit import failed_sweeps
        self.enterContext(patch.object(chain_state, "_sweep_owed", False, create=True))
        lost, won = transfer(SK_ALICE, CAROL, 5, 0), transfer(SK_ALICE, MALLORY, 7, 0)
        lost_hash = compute_tx_hash(lost)
        self.queue(lost)
        self.orphan = self.block(2, self.prefix.block_hash, [lost], PROPOSER_A)
        self.ingest([self.orphan])
        with quiet(), failed_sweeps(), self.assertRaises(sqlite3.OperationalError):
            chain_state.maybe_update_canonical_head()
        self.assertEqual(self.head(), self.orphan.block_hash)

        results = []
        readmit = sendtx.readmit_orphaned_transactions

        def recorded(txs, **kw):
            results.append(readmit(txs, **kw))
            return results[-1]

        b2 = self.block(2, self.prefix.block_hash, [won], PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        with quiet(), failed_sweeps(), \
                patch.object(sendtx, "readmit_orphaned_transactions", side_effect=recorded), \
                self.assertRaises(sqlite3.OperationalError):
            chain_state.maybe_update_canonical_head()
        self.assertEqual(self.head(), b3.block_hash)
        self.assertEqual(chain_state.get_sequence_number(ALICE), 1)
        self.assertTrue(chain_state._sweep_owed)

        self.assertEqual(results, [{"restored": [lost_hash], "dropped": {}, "deferred": []}])
        self.assertIsNone(db.get_dropped_tx(lost_hash))
        self.assertTrue(self.in_mempool(lost))

        with chain_state.admission_window():
            self.assertTrue(chain_state.settle_owed_sweep())
        self.assertFalse(self.in_mempool(lost))
        self.assertEqual(db.get_dropped_tx(lost_hash)["reason"], "evicted")


class TestRestoreWaitsForABusyNode(ReorgRestoreTestCase):
    """One pass at a time, on a worker-backed node, with a fake clock."""

    def setUp(self):
        super().setUp()
        self.make_prefix_the_tip()
        self.bases, self.clock, self.slots = FakeBases(), FakeClock(), HeldSlots()
        self.enterContext(isolated_restore(self.bases, self.clock))
        self.addCleanup(self.slots.free)

    def readmit(self, txs, **kw):
        return sendtx.readmit_orphaned_transactions(txs, **kw)

    def test_a_busy_node_ends_the_pass_with_no_base_and_no_later_check(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        self.slots.take_all()
        with patch.object(sendtx, "_restore_verdict", wraps=sendtx._restore_verdict) as checks, \
                self.assertLogs("commands.sendtx", level="INFO") as logs:
            result = self.readmit([first, second])
        self.assertIn("checks 2 orphaned transactions again later", "\n".join(logs.output))
        self.assertEqual(checks.call_count, 1)
        self.assertEqual((self.bases.built, self.bases.forks), (0, 0))
        self.assertEqual((result["restored"], result["dropped"]), ([], {}))
        self.assertEqual([(e.tries, e.waits_for, e.last[0]) for e in result["deferred"]],
                         [(0, "wait", "ADMISSION_UNAVAILABLE")] * 2)
        self.assertEqual(sendtx.restore_next_pass(result["deferred"]),
                         (sendtx.RESTORE_WAIT_BUDGETS * BUDGET, "wait"))

        self.slots.free()
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [compute_tx_hash(first), compute_tx_hash(second)],
                                  "dropped": {}, "deferred": []})
        self.assertEqual((self.bases.built, self.bases.forks, self.bases.alive), (1, 2, set()))

    def test_the_later_transactions_of_a_sender_wait_with_its_first(self):
        first, second = transfer(SK_ALICE, CAROL, 7, 0), transfer(SK_ALICE, CAROL, 1, 1)
        other = transfer(SK_BOB, CAROL, 2, 0)
        lost = []

        def step(inputs):
            if inputs.get(1) == "7" and not lost:
                lost.append(inputs)
                raise RuntimeError("the fork child is lost")
            return _echo_multi(input_stream_values=inputs)

        self.bases.step = step
        with patch.object(sendtx, "_restore_verdict", wraps=sendtx._restore_verdict) as checks:
            result = self.readmit([first, second, other])
        self.assertEqual(checks.call_count, 2)
        self.assertEqual(result["restored"], [compute_tx_hash(other)])
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(first), compute_tx_hash(second)])
        self.assertEqual([(e.tries, e.due, e.last[0]) for e in result["deferred"]],
                         [(1, self.clock.now + BUDGET, "ADMISSION_UNAVAILABLE"),
                          (0, self.clock.now + BUDGET, "ADMISSION_UNAVAILABLE")])
        self.assertEqual(sendtx.restore_next_pass(result["deferred"]), (BUDGET, None))

        self.clock.advance(BUDGET)
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [compute_tx_hash(first), compute_tx_hash(second)],
                                  "dropped": {}, "deferred": []})

    def test_a_first_transaction_dropped_at_the_limit_leaves_a_gap_to_the_next(self):
        first, second = transfer(SK_ALICE, CAROL, 7, 0), transfer(SK_ALICE, CAROL, 1, 1)

        def step(inputs):
            if inputs.get(1) == "7":
                raise RuntimeError("the fork child is lost")
            return _echo_multi(input_stream_values=inputs)

        self.bases.step = step
        result = self.readmit([first, second])
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET)
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [], "deferred": [], "dropped": {
            compute_tx_hash(first): "ADMISSION_UNAVAILABLE",
            compute_tx_hash(second): "INVALID_SEQUENCE",
        }})

    def test_a_node_that_stays_busy_drops_at_the_limit_with_the_last_code(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.slots.take_all()
        result = self.readmit([tx])
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET - 1)
        result = self.readmit(result["deferred"])
        self.assertEqual((result["dropped"], hashes(result["deferred"])), ({}, [compute_tx_hash(tx)]))
        self.clock.advance(1)
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [], "deferred": [],
                                  "dropped": {compute_tx_hash(tx): "ADMISSION_UNAVAILABLE"}})
        status = self.status(tx)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "ADMISSION_UNAVAILABLE"))
        self.assertEqual(self.bases.built, 0)

    def test_a_transaction_behind_the_end_of_a_pass_is_dropped_at_its_limit(self):
        old, new = transfer(SK_BOB, CAROL, 2, 0), transfer(SK_ALICE, CAROL, 1, 0)
        self.slots.take_all()
        result = self.readmit([old])
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET - 5)
        # The new orphan comes first in the pass and ends it.
        result = self.readmit([new] + result["deferred"])
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(new), compute_tx_hash(old)])
        self.clock.advance(10)
        result = self.readmit(result["deferred"])
        self.assertEqual(result["dropped"], {compute_tx_hash(old): "ADMISSION_UNAVAILABLE"})
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(new)])

        self.slots.free()
        result = self.readmit(result["deferred"])
        self.assertEqual(result["restored"], [compute_tx_hash(new)])

    def test_a_transaction_kept_at_its_limit_is_dropped_with_its_own_last_code(self):
        import tau_admission
        late, busy = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        with patch.object(tau_admission, "open_context",
                          side_effect=tau_admission.AdmissionTimeout("the budget is used")):
            (entry,) = self.readmit([late])["deferred"]
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET)
        # The new orphan of BOB comes first and ends the pass on a busy node.
        self.slots.take_all()
        result = self.readmit([busy, entry])
        self.assertEqual(result["dropped"], {compute_tx_hash(late): "ADMISSION_TIMEOUT"})
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(busy)])

    def test_a_transaction_that_expires_during_the_wait_is_dropped(self):
        # Valid while the next block is 2; dead once it is 3.
        late = transfer(SK_ALICE, CAROL, 1, 0, expire_at_height=3)
        self.slots.take_all()
        result = self.readmit([late])
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(late)])
        self.ingest([self.block(2, self.prefix.block_hash, [], PROPOSER_B)])
        self.make_prefix_the_tip()
        self.slots.free()
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [], "deferred": [],
                                  "dropped": {compute_tx_hash(late): "TX_EXPIRED"}})
        self.assertEqual(self.status(late)["status"], "expired")

    def test_a_client_that_sends_the_transaction_again_restores_it(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.slots.take_all()
        result = self.readmit([tx])
        db.add_mempool_tx(json.dumps(tx), compute_tx_hash(tx), int(time.time() * 1000))
        self.slots.free()
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [compute_tx_hash(tx)], "dropped": {}, "deferred": []})
        self.assertEqual(self.bases.forks, 0)

    def test_a_queued_transaction_with_the_same_sequence_drops_the_orphan(self):
        orphan, later = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_ALICE, CAROL, 2, 1)
        rival = transfer(SK_ALICE, CAROL, 9, 0)
        self.slots.take_all()
        result = self.readmit([orphan, later])
        db.add_mempool_tx(json.dumps(rival), compute_tx_hash(rival), int(time.time() * 1000))
        self.slots.free()
        result = self.readmit(result["deferred"])
        # The later sequence of the sender follows the new row.
        self.assertEqual(result, {"restored": [compute_tx_hash(later)], "deferred": [],
                                  "dropped": {compute_tx_hash(orphan): "INVALID_SEQUENCE"}})
        self.assertTrue(self.in_mempool(rival) and self.in_mempool(later))
        self.assertFalse(self.in_mempool(orphan))
        status = self.status(orphan)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "INVALID_SEQUENCE"))
        self.assertIn("Another transaction with sequence 0", status["detail"])

    def test_a_transaction_with_the_sequence_of_a_restored_orphan_is_refused(self):
        orphan, rival = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_ALICE, CAROL, 9, 0)
        self.assertEqual(self.readmit([orphan])["restored"], [compute_tx_hash(orphan)])
        answer = sendtx.queue_transaction(json.dumps(rival), propagate=False)
        self.assertEqual(answer["code"], "INVALID_SEQUENCE")
        self.assertTrue(self.in_mempool(orphan))
        self.assertFalse(self.in_mempool(rival))

    def test_a_block_that_takes_the_new_row_during_the_wait_drops_the_orphan(self):
        orphan, rival = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_ALICE, CAROL, 9, 0)
        self.slots.take_all()
        result = self.readmit([orphan])
        db.add_mempool_tx(json.dumps(rival), compute_tx_hash(rival), int(time.time() * 1000))
        self.ingest([self.block(2, self.prefix.block_hash, [rival], PROPOSER_B)])
        self.make_prefix_the_tip()
        self.slots.free()
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [], "deferred": [],
                                  "dropped": {compute_tx_hash(orphan): "INVALID_SEQUENCE"}})
        self.assertIn("was used on the winning branch",
                      db.get_dropped_tx(compute_tx_hash(orphan))["reject_detail"])

    def test_a_pass_with_the_transactions_of_two_reorgs(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        self.slots.take_all()
        (entry,) = self.readmit([first])["deferred"]
        limit = entry.limit
        self.clock.advance(5)
        result = self.readmit([entry, second, first])
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(first), compute_tx_hash(second)])
        self.assertIs(result["deferred"][0], entry)
        self.assertEqual([e.limit for e in result["deferred"]], [limit, limit + 5])
        self.slots.free()
        result = self.readmit(result["deferred"])
        self.assertEqual(result["restored"], [compute_tx_hash(first), compute_tx_hash(second)])

    def test_the_cap_of_a_reorg_counts_only_its_own_transactions(self):
        cap = 2
        self.enterContext(patch.object(config, "REORG_RESTORE_MAX_VERIFY", cap))
        first = [transfer(SK_ALICE, CAROL, 1, seq) for seq in range(cap)]
        second = [transfer(SK_BOB, CAROL, 1, seq) for seq in range(cap + 1)]
        self.slots.take_all()
        waiting = self.readmit(first)["deferred"]
        self.assertEqual(len(waiting), cap)
        self.clock.advance(5)
        # The second reorg brings the transactions of the first one again.
        result = self.readmit(waiting + first + second)
        self.assertEqual(result["dropped"], {compute_tx_hash(second[-1]): "RESTORE_LIMIT"})
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(tx) for tx in first + second[:-1]])
        self.assertEqual(result["deferred"][:cap], waiting)
        self.assertEqual({e.limit for e in result["deferred"][cap:]}, {waiting[0].limit + 5})

        self.slots.free()
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [compute_tx_hash(tx) for tx in first + second[:-1]],
                                  "dropped": {}, "deferred": []})

    def test_a_checked_transaction_gets_no_new_check_at_its_limit(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.slots.take_all()
        result = self.readmit([tx])
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET)
        self.slots.free()
        with patch.object(sendtx, "_restore_verdict", wraps=sendtx._restore_verdict) as checks:
            result = self.readmit(result["deferred"])
        self.assertEqual(checks.call_count, 0)
        self.assertEqual(result, {"restored": [], "deferred": [],
                                  "dropped": {compute_tx_hash(tx): "ADMISSION_UNAVAILABLE"}})

    def test_the_limit_counts_from_the_reorg(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.slots.take_all()
        (entry,) = self.readmit([tx], arrival=self.clock.now - 5)["deferred"]
        self.assertEqual(entry.limit, self.clock.now - 5 + sendtx.RESTORE_WAIT_BUDGETS * BUDGET)

    def test_a_transaction_of_a_late_pass_gets_one_check_after_its_limit(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        late = self.clock.now - sendtx.RESTORE_WAIT_BUDGETS * BUDGET - 1
        self.assertEqual(self.readmit([tx], arrival=late),
                         {"restored": [compute_tx_hash(tx)], "dropped": {}, "deferred": []})

        other = transfer(SK_BOB, CAROL, 1, 0)
        self.slots.take_all()
        with patch.object(sendtx, "_restore_verdict", wraps=sendtx._restore_verdict) as checks:
            result = self.readmit([other], arrival=late)
        self.assertEqual(checks.call_count, 1)
        self.assertEqual(result, {"restored": [], "deferred": [],
                                  "dropped": {compute_tx_hash(other): "ADMISSION_UNAVAILABLE"}})

    def test_a_waiting_transaction_that_the_client_sent_again_is_restored_at_its_limit(self):
        busy, kept = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        new = transfer(SK_FUNDER, CAROL, 3, 2)
        self.slots.take_all()
        result = self.readmit([busy, kept])
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(busy), compute_tx_hash(kept)])
        db.add_mempool_tx(json.dumps(kept), compute_tx_hash(kept), int(time.time() * 1000))
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET - 5)
        # The orphan of a new reorg comes first and ends each later pass.
        result = self.readmit([new] + result["deferred"])
        self.clock.advance(5)
        result = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [compute_tx_hash(kept)],
                                  "dropped": {compute_tx_hash(busy): "ADMISSION_UNAVAILABLE"},
                                  "deferred": result["deferred"]})
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(new)])
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(kept)))
        self.assertEqual(self.status(kept)["status"], "queued")

    def test_a_request_on_a_base_takes_its_slot_before_the_base_and_its_budget(self):
        import tau_admission
        calls = []
        take, deadline = tau_admission._take_slot, tau_admission._Deadline
        with patch.object(tau_admission, "_take_slot",
                          side_effect=lambda t: calls.append(("slot", t)) or take(t)), \
                patch.object(tau_admission, "_Deadline",
                             side_effect=lambda s: calls.append(("budget", s)) or deadline(s)), \
                patch.object(tau_admission.ForkBase, "prepare", lambda b: calls.append("base")):
            context = tau_admission.open_context(
                base=tau_admission.ForkBase(), budget=5, precheck=lambda: calls.append("precheck"))
            context.dispose()
        self.assertEqual(calls, [("slot", 0.0), "precheck", "base", ("budget", 5)])

        # A second reserve keeps the one slot, and a release gives it back.
        self.addCleanup(tau_admission.release_reserved_slot)
        self.assertTrue(tau_admission.reserve_slot(0))
        self.assertTrue(tau_admission.reserve_slot(0))
        tau_admission.release_reserved_slot()
        tau_admission.release_reserved_slot()
        self.slots.take_all()
        self.assertFalse(tau_admission.reserve_slot(0))
        self.slots.free()

        # A reserved slot serves the next request of its thread, once.
        self.assertTrue(tau_admission.reserve_slot(0))
        self.slots.take(tau_admission.MAX_CONCURRENT - 1)
        tau_admission.open_context(base=tau_admission.ForkBase()).dispose()
        self.slots.take(1)
        with self.assertRaises(tau_admission.AdmissionBusy):
            tau_admission.open_context(base=tau_admission.ForkBase())

    def width_step_after_two_waits(self, on_reexec, during=contextlib.nullcontext):
        """A pass, in the context `during()`, in which the first transaction of
        ALICE needs a wider shrink width. BOB and FUNDER each have a transaction
        that waits one budget: the one of BOB is in the pass before the width
        step, and the one of FUNDER after it. Returns the transactions, the
        result of the pass and the entry of BOB."""
        first, second = transfer(SK_ALICE, CAROL, 7, 0), transfer(SK_ALICE, CAROL, 1, 1)
        old_bob, old_funder = transfer(SK_BOB, CAROL, 5, 0), transfer(SK_FUNDER, CAROL, 5, 2)
        on_chain, queued = transfer(SK_FUNDER, ALICE, FUNDING, 0), transfer(SK_FUNDER, CAROL, 1, 3)
        width_reexec_on(self, on_reexec)
        lost = overflowing_step(7)

        def step(inputs):
            if inputs.get(1) == "5":
                raise RuntimeError("the fork child is lost")
            return lost(inputs)

        self.bases.step = step
        bob_entry, funder_entry = self.readmit([old_bob, old_funder])["deferred"]
        db.add_mempool_tx(json.dumps(queued), compute_tx_hash(queued), int(time.time() * 1000))
        forks = self.bases.forks
        with during():
            result = self.readmit([bob_entry, first, second, funder_entry, on_chain, queued])
        # Only the first transaction of ALICE got a check.
        self.assertEqual(self.bases.forks, forks + 1)
        txs = types.SimpleNamespace(first=first, second=second, old_bob=old_bob,
                                    old_funder=old_funder, on_chain=on_chain, queued=queued)
        return txs, result, bob_entry

    def test_a_width_step_drops_its_transaction_and_records_the_others_with_no_check(self):
        reexecs = []
        txs, result, bob_entry = self.width_step_after_two_waits(
            lambda exc: reexecs.append(drop_codes(txs.first, txs.second, txs.old_bob,
                                                  txs.old_funder)))
        dropped = (txs.first, txs.second, txs.old_bob, txs.old_funder)
        # The transaction on the chain gets no record, and the queued one stays.
        self.assertEqual(result, {"restored": [compute_tx_hash(txs.queued)], "deferred": [],
                                  "dropped": {compute_tx_hash(tx): "ADMISSION_UNAVAILABLE"
                                              for tx in dropped}})
        self.assertEqual(self.status(txs.second)["reason"], "ADMISSION_UNAVAILABLE")
        # BOB waited before the width step and gets the text of the restart.
        self.assertIn("restarts to grow its shrink width",
                      db.get_dropped_tx(compute_tx_hash(txs.old_bob))["reject_detail"])
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(txs.on_chain)))
        self.assertEqual(sendtx.restore_next_pass([bob_entry]), (0.0, None))
        # This thread owns the claim of the width step: it ends the wait.
        self.assertEqual(reexecs, [])
        sendtx.restore_give_back_restart()
        self.assertEqual(reexecs, [{compute_tx_hash(tx): "ADMISSION_UNAVAILABLE"
                                    for tx in dropped}])
        sendtx.restore_give_back_restart()
        self.assertEqual(len(reexecs), 1)

    def test_an_error_of_a_read_before_the_restart_drops_only_that_orphan(self):
        bob = compute_tx_hash(transfer(SK_BOB, CAROL, 5, 0))
        with self.assertLogs("commands.sendtx", level="ERROR"):
            txs, result, _entry = self.width_step_after_two_waits(
                lambda exc: None, lambda: fail_for("get_canonical_tx_location", bob))
        self.assertEqual(result["dropped"][bob], "INTERNAL_ERROR")
        self.assertEqual(result["dropped"][compute_tx_hash(txs.old_funder)],
                         "ADMISSION_UNAVAILABLE")


class RestoreThreadChecks:
    """Waits of a test on the restore thread of `chain_state`."""

    def tearDown(self):
        # A pass that runs again and again must fail its test, not read the
        # database that the tearDown closes.
        self.assertTrue(chain_state.stop_mempool_restore(timeout=5))
        super().tearDown()

    def wait_for(self, check, what):
        end = time.monotonic() + 10
        while not check():
            if time.monotonic() > end:
                self.fail(f"no {what} in 10 s")
            time.sleep(0.01)

    def deferred(self, count):
        worker = chain_state._restore_worker
        self.wait_for(lambda: len(worker._deferred) == count and not worker._busy,
                      f"{count} deferred transactions")
        return {e.tx_hash: e for e in worker._deferred}


def overflowing_step(amount):
    """A fork step that needs a wider shrink width for a transfer of `amount`."""
    def step(inputs):
        if inputs.get(1) == str(amount):
            raise tau_shrink.ShrinkWidthOverflow("id 255 exceeds bv[8]", required_id=255)
        return _echo_multi(input_stream_values=inputs)
    return step


def width_reexec_on(test, on_reexec):
    """A node that re-execs for a width step, with no timer. The re-exec only
    calls `on_reexec`."""
    test.enterContext(patch.object(tau_manager, "tau_test_mode", False))
    test.enterContext(patch.dict(os.environ, {"TAU_NO_WIDTH_REEXEC": "0"}))
    test.enterContext(patch.object(tau_manager, "WIDTH_REEXEC_GRACE", 3600.0))
    test.enterContext(patch.object(tau_manager, "_handle_width_overflow", side_effect=on_reexec))
    test.addCleanup(tau_manager.reset_deferred_width_reexec)


def drop_codes(*txs):
    return {compute_tx_hash(tx): (db.get_dropped_tx(compute_tx_hash(tx)) or {}).get("reject_code")
            for tx in txs}


def consensus_update(sequence):
    return sign({
        "tx_type": "consensus_rule_update",
        "sender_pubkey": FUNDER,
        "sequence_number": sequence,
        "expiration_time": 9999999999,
        "expire_at_height": 5000,
        "fee_limit": "0",
        "rule_revisions": ["always ( o6[t]:bv[16] = { 0 }:bv[16] )."],
        "activate_at_height": 1000,
    }, SK_FUNDER)


def tau_not_ready_node(test):
    """A worker-backed node whose in-process Tau is not ready: `test.ready` is
    `tau_manager.tau_ready`, clear, and the admission slots are free."""
    test.ready = threading.Event()
    test.enterContext(patch.object(tau_manager, "tau_ready", test.ready))
    test.bases, test.clock, test.slots = FakeBases(), FakeClock(), HeldSlots()
    test.enterContext(isolated_restore(test.bases, test.clock, ready=None))
    test.enterContext(patch("consensus.admission._open_governance_admission", return_value=True))
    test.addCleanup(test.slots.free)


class TestRestoreWaitsForTau(ReorgRestoreTestCase):
    """One pass at a time, on a worker-backed node whose Tau is not ready."""

    def setUp(self):
        super().setUp()
        self.make_prefix_the_tip()
        tau_not_ready_node(self)

    def readmit(self, txs):
        with patch.object(sendtx, "_restore_verdict", wraps=sendtx._restore_verdict) as checks:
            result = sendtx.readmit_orphaned_transactions(txs)
        return result, checks.call_count

    def test_a_rule_that_waits_for_tau_holds_only_its_sender(self):
        update, later = consensus_update(2), transfer(SK_FUNDER, CAROL, 1, 3)
        plain = transfer(SK_BOB, CAROL, 2, 0)
        result, checks = self.readmit([update, later, plain])
        # The transfer of BOB forks the committed journal and needs no Tau.
        self.assertEqual(checks, 2)
        self.assertEqual((result["restored"], result["dropped"]), ([compute_tx_hash(plain)], {}))
        self.assertEqual([(e.tx_hash, e.waits_for, e.tries, e.last[0]) for e in result["deferred"]],
                         [(compute_tx_hash(update), "ready", 0, "ADMISSION_UNAVAILABLE"),
                          (compute_tx_hash(later), "ready", 0, "ADMISSION_UNAVAILABLE")])
        self.assertEqual(sendtx.restore_next_pass(result["deferred"]),
                         (sendtx.RESTORE_WAIT_BUDGETS * BUDGET, "ready"))

        # Tau is still not ready at this pass: no check, and one more wait.
        result, checks = self.readmit(result["deferred"])
        self.assertEqual((checks, result["restored"], result["dropped"]), (0, [], {}))
        self.assertEqual(hashes(result["deferred"]), [compute_tx_hash(update), compute_tx_hash(later)])

        self.ready.set()
        result, checks = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [compute_tx_hash(update), compute_tx_hash(later)],
                                  "dropped": {}, "deferred": []})

    def test_a_rule_that_waits_for_tau_is_dropped_at_its_limit_with_its_code(self):
        update = consensus_update(2)
        result, _checks = self.readmit([update])
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET)
        result, checks = self.readmit(result["deferred"])
        self.assertEqual(result, {"restored": [], "deferred": [],
                                  "dropped": {compute_tx_hash(update): "ADMISSION_UNAVAILABLE"}})
        self.assertEqual(checks, 0)
        self.assertEqual(self.status(update)["reason"], "ADMISSION_UNAVAILABLE")

    def test_the_wait_for_tau_holds_no_slot_and_a_free_slot_serves_first(self):
        import tau_admission

        def waiting(wait_for):
            return sendtx.RestoreEntry(tx_hash=wait_for, tx={}, blob="", limit=self.clock.now + 50,
                                       due=self.clock.now, waits_for=wait_for)

        self.assertEqual(sendtx.restore_next_pass([waiting("ready"), waiting("wait")]),
                         (50, "wait"))
        self.assertEqual(sendtx.restore_next_pass([waiting("ready")]), (50, "ready"))
        started = time.monotonic()
        self.assertFalse(sendtx.restore_wait_for_node(0.05, "ready"))
        self.assertGreaterEqual(time.monotonic() - started, 0.04)
        self.slots.take_all()
        self.ready.set()
        # Tau is ready, and no slot is free.
        self.assertFalse(sendtx.restore_wait_for_node(0.05, "ready"))
        self.slots.free()
        self.assertTrue(sendtx.restore_wait_for_node(0.05, "ready"))
        self.slots.take(tau_admission.MAX_CONCURRENT - 1)
        self.assertFalse(tau_admission._slots.acquire(blocking=False))
        sendtx.restore_release_node()
        self.slots.take(1)
        # Without isolated admission, the wait is for Tau only.
        self.ready.clear()
        with patch.object(tau_admission, "enabled", return_value=False):
            self.assertFalse(sendtx.restore_wait_for_node(0.01, "wait"))
            self.ready.set()
            self.assertTrue(sendtx.restore_wait_for_node(0.01, "wait"))


@pytest.mark.restore_thread
class TestRestoreThreadWaitsForTau(RestoreThreadChecks, ReorgRestoreTestCase):
    """The restore thread waits for Tau, as a node runs it."""

    def setUp(self):
        super().setUp()
        self.make_prefix_the_tip()
        tau_not_ready_node(self)
        self.worker = chain_state._restore_worker

    @staticmethod
    def passes():
        return sendtx.readmit_orphaned_transactions.call_count

    def test_a_rule_that_waits_for_tau_runs_one_pass_until_tau_is_ready(self):
        update = consensus_update(2)
        submit_orphans(self.worker, [update])
        self.deferred(1)
        passes = self.passes()
        # 30 steps of the wait for Tau.
        time.sleep(0.3)
        self.assertEqual(self.passes(), passes)
        # The wait holds no slot.
        self.slots.take_all()
        self.slots.free()
        self.ready.set()
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertEqual(self.passes(), passes + 1)
        self.assertTrue(self.in_mempool(update))

    def test_a_rule_that_waits_for_tau_is_dropped_at_its_limit(self):
        update = consensus_update(2)
        submit_orphans(self.worker, [update])
        self.deferred(1)
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET)
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        status = self.status(update)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "ADMISSION_UNAVAILABLE"))

    def test_a_new_reorg_and_a_stop_end_the_wait_for_tau(self):
        update, plain = consensus_update(2), transfer(SK_BOB, CAROL, 2, 0)
        submit_orphans(self.worker, [update])
        self.deferred(1)
        passes = self.passes()
        submit_orphans(self.worker, [plain])
        self.wait_for(lambda: self.in_mempool(plain), "restore of the new reorg")
        self.deferred(1)
        self.assertEqual(self.passes(), passes + 1)
        self.assertEqual(self.status(update)["status"], "restoring")
        started = time.monotonic()
        with self.assertLogs("chain_state", level="WARNING") as logs:
            self.assertTrue(chain_state.stop_mempool_restore(timeout=1))
        self.assertLess(time.monotonic() - started, 1)
        self.assertIn("1 orphaned transactions are not restored", "\n".join(logs.output))
        self.assertEqual(self.status(update)["status"], "unknown")


class TestRetryStaysOnTheNode(ReorgRestoreTestCase):
    def test_no_answer_to_a_client_carries_the_retry_key(self):
        from commands import checktx
        rule = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        payload = json.dumps(rule)
        with rule_checks(None, ready=False):
            queued = sendtx.queue_transaction(payload, propagate=False)
            sent = sendtx.execute(f"sendtx {payload}", self.container)
            checked = checktx.execute(f"checktx {payload}", self.container)
        self.assertEqual((queued["code"], queued["retry"]), ("ADMISSION_UNAVAILABLE", "ready"))
        self.assertNotIn("retry", sendtx.public_result(queued))
        for answer in (sent, checked):
            self.assertIn("ADMISSION_UNAVAILABLE", answer)
            self.assertNotIn("retry", answer)


@pytest.mark.restore_thread
class TestRestoreThreadWaits(RestoreThreadChecks, ReorgRestoreTestCase):
    """The restore thread waits for a busy node, as a node runs it."""

    def setUp(self):
        super().setUp()
        self.bases, self.clock, self.slots = FakeBases(), FakeClock(), HeldSlots()
        self.enterContext(isolated_restore(self.bases, self.clock))
        self.addCleanup(self.slots.free)
        self.worker = chain_state._restore_worker

    def test_a_width_step_restarts_the_node_after_the_records_of_the_restore(self):
        first, plain = transfer(SK_ALICE, CAROL, 7, 0), transfer(SK_BOB, CAROL, 2, 0)
        records = []
        width_reexec_on(self, lambda exc: records.append(drop_codes(first, plain)))
        self.bases.step = overflowing_step(7)
        self.reorg([first, plain])
        self.wait_for(lambda: records, "width re-exec")
        # The restore checked only the first transaction, and the restart came
        # after both records, from the restore thread and not from the timer.
        self.assertEqual(records, [{compute_tx_hash(first): "ADMISSION_UNAVAILABLE",
                                    compute_tx_hash(plain): "ADMISSION_UNAVAILABLE"}])
        self.assertEqual(self.bases.forks, 1)
        self.assertFalse(tau_manager.width_reexec_pending())
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertFalse(self.in_mempool(first) or self.in_mempool(plain))

    def test_a_width_step_of_another_request_records_the_waiting_transactions(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        reexecs = []
        width_reexec_on(self, reexecs.append)
        self.slots.take_all()
        self.reorg([tx])
        self.deferred(1)
        # A sendtx on this thread meets a width step and owes its answer.
        tau_manager.defer_width_reexec(
            tau_shrink.ShrinkWidthOverflow("id 255 exceeds bv[8]", required_id=255))
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        status = self.status(tx)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "ADMISSION_UNAVAILABLE"))
        self.assertEqual((reexecs, self.bases.forks), ([], 0))
        tau_manager.give_back_width_reexec_claim()
        self.assertEqual(len(reexecs), 1)

    def test_all_slots_busy_and_then_free(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        self.slots.take_all()
        self.reorg([first, second])
        self.deferred(2)
        self.assertEqual((self.bases.built, self.bases.forks), (0, 0))
        self.slots.free()
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertTrue(self.in_mempool(first) and self.in_mempool(second))
        self.assertEqual((self.bases.built, self.bases.forks, self.bases.alive), (1, 2, set()))

    def test_all_slots_busy_until_the_limit(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.slots.take_all()
        self.reorg([tx])
        self.deferred(1)
        self.assertFalse(chain_state.wait_for_mempool_restore(timeout=0.05))
        self.clock.advance(sendtx.RESTORE_WAIT_BUDGETS * BUDGET)
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        status = self.status(tx)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "ADMISSION_UNAVAILABLE"))
        self.assertEqual(self.bases.built, 0)

    def test_the_wait_holds_nothing_and_a_block_with_the_transaction_ends_it(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        steps = []

        def lost_once(inputs):
            steps.append(inputs)
            if len(steps) == 1:
                raise RuntimeError("the fork child is lost")
            return _echo_multi(input_stream_values=inputs)

        self.bases.step = lost_once
        self.reorg([tx])
        self.assertEqual(self.deferred(1)[compute_tx_hash(tx)].tries, 1)
        self.assertEqual((self.bases.built, self.bases.alive), (1, set()))
        # sendtx gets each slot, and a block applies, while the restore waits.
        self.slots.take_all()
        self.slots.free()
        self.assertTrue(chain_state._chain_lock.acquire(timeout=0))
        chain_state._chain_lock.release()
        with chain_state.admission_window():
            pass
        self.ingest([self.block(4, self.head(), [tx], PROPOSER_B)])
        with quiet():
            chain_state.maybe_update_canonical_head()
        self.assertEqual(self.status(tx)["status"], "confirmed")

        self.clock.advance(BUDGET)
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertEqual(len(steps), 1)
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(tx)))
        self.assertFalse(self.in_mempool(tx))

    def test_a_node_stop_during_the_wait_loses_the_transactions(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.slots.take_all()
        self.reorg([tx])
        self.deferred(1)
        self.assertEqual(self.status(tx)["status"], "restoring")
        started = time.monotonic()
        with self.assertLogs("chain_state", level="WARNING") as logs:
            self.assertTrue(chain_state.stop_mempool_restore(timeout=1))
        self.assertLess(time.monotonic() - started, 1)
        self.assertIn("1 orphaned transactions are not restored", "\n".join(logs.output))
        self.assertEqual(self.worker._deferred, [])
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(tx)))
        # The hold is only in memory, so the stopped worker holds it no more.
        self.assertEqual(self.status(tx)["status"], "unknown")
        self.assertFalse(self.worker.holds(compute_tx_hash(tx)))

    def test_a_new_reorg_during_the_wait_joins_it(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        self.slots.take_all()
        self.reorg([first])
        limit = self.deferred(1)[compute_tx_hash(first)].limit
        self.clock.advance(5)
        submit_orphans(self.worker, [second, first])
        entries = self.deferred(2)
        self.assertEqual([entries[compute_tx_hash(tx)].limit for tx in (first, second)],
                         [limit, limit + 5])
        self.slots.free()
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertTrue(self.in_mempool(first) and self.in_mempool(second))

    def behind_a_long_pass(self, first, second, seconds):
        """Submit `second` while the pass of `first` runs, at the clock time
        that this returns. The pass ends `seconds` later."""
        restore, started, go = chain_state._restore_orphaned, threading.Event(), threading.Event()

        def long_pass(pending, *args):
            if not started.is_set():
                started.set()
                go.wait(10)
            return restore(pending, *args)

        self.make_prefix_the_tip()
        self.enterContext(patch.object(chain_state, "_restore_orphaned", side_effect=long_pass))
        submit_orphans(self.worker, [first])
        self.assertTrue(started.wait(10))
        submitted = self.clock.now
        submit_orphans(self.worker, [second])
        self.clock.advance(seconds)
        go.set()
        return submitted

    def test_the_limit_counts_from_the_submit_of_the_reorg(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        self.slots.take_all()
        submitted = self.behind_a_long_pass(first, second, 5)
        entries = self.deferred(2)
        self.assertEqual(entries[compute_tx_hash(second)].limit,
                         submitted + sendtx.RESTORE_WAIT_BUDGETS * BUDGET)

    def test_a_reorg_behind_a_pass_longer_than_its_limit_gets_one_check(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        self.behind_a_long_pass(first, second, sendtx.RESTORE_WAIT_BUDGETS * BUDGET + 1)
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertTrue(self.in_mempool(first) and self.in_mempool(second))


@pytest.mark.restore_thread
class TestTheStatusRestoring(RestoreThreadChecks, ReorgRestoreTestCase):
    """`gettxstatus` gives `restoring` while the restore holds a transaction."""

    def setUp(self):
        super().setUp()
        self.bases, self.clock, self.slots = FakeBases(), FakeClock(), HeldSlots()
        self.enterContext(isolated_restore(self.bases, self.clock))
        self.addCleanup(self.slots.free)
        self.worker = chain_state._restore_worker

    def test_a_reorg_holds_its_orphans_from_its_commit(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.adopt_orphan_to_be([tx])
        with chain_state._chain_lock:
            self.win_with()
            # The restore starts only after the release of the chain lock.
            self.assertEqual(self.status(tx), {"tx_hash": compute_tx_hash(tx),
                                               "status": "restoring"})
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertEqual(self.status(tx)["status"], "queued")
        self.assertFalse(self.worker.holds(compute_tx_hash(tx)))

    def test_a_reorg_that_does_not_commit_holds_nothing(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        self.adopt_orphan_to_be([tx])
        b2 = self.block(2, self.prefix.block_hash, [], PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        with patch.object(chain_state, "_rebuild_and_commit", return_value=False):
            self.assertFalse(chain_state.reorg_to(b3.block_hash))
        with patch.object(chain_state, "_rebuild_and_commit", side_effect=RuntimeError("x")):
            with self.assertRaises(RuntimeError):
                chain_state.reorg_to(b3.block_hash)
        self.assertFalse(self.worker.holds(compute_tx_hash(tx)))
        self.assertEqual(self.status(tx)["status"], "confirmed")
        self.assertEqual(self.status(transfer(SK_BOB, CAROL, 1, 7))["status"], "unknown")

    def test_a_queued_job_and_a_running_pass_answer_at_once(self):
        first, second = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_BOB, CAROL, 2, 0)
        restore, started, go = chain_state._restore_orphaned, threading.Event(), threading.Event()

        def long_pass(pending, *args):
            if not started.is_set():
                started.set()
                go.wait(10)
            return restore(pending, *args)

        self.make_prefix_the_tip()
        self.enterContext(patch.object(chain_state, "_restore_orphaned", side_effect=long_pass))
        submit_orphans(self.worker, [first])
        self.assertTrue(started.wait(10))
        submit_orphans(self.worker, [second])
        # Another thread holds the chain lock and the admission window.
        held, done = threading.Event(), threading.Event()

        def hold():
            with chain_state._chain_lock, chain_state.admission_window():
                held.set()
                done.wait(10)

        holder = threading.Thread(target=hold)
        holder.start()
        self.addCleanup(holder.join, 10)
        self.addCleanup(done.set)
        self.assertTrue(held.wait(10))
        began = time.monotonic()
        self.assertEqual([self.status(tx)["status"] for tx in (first, second)],
                         ["restoring", "restoring"])
        self.assertLess(time.monotonic() - began, 1)
        done.set()
        go.set()
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertEqual([self.status(tx)["status"] for tx in (first, second)],
                         ["queued", "queued"])

    def test_a_waiting_transaction_comes_before_its_old_drop_record(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        tx_hash = compute_tx_hash(tx)
        db.record_dropped_txs([tx_hash], "rejected",
                              details={tx_hash: ("ADMISSION_UNAVAILABLE", "busy")})
        self.slots.take_all()
        self.reorg([tx])
        self.deferred(1)
        self.assertEqual(self.status(tx), {"tx_hash": tx_hash, "status": "restoring"})
        self.slots.free()
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertEqual(self.status(tx)["status"], "queued")

    def test_a_dropped_transaction_is_restoring_until_its_record(self):
        orphan, rival = transfer(SK_ALICE, CAROL, 1, 0), transfer(SK_ALICE, CAROL, 9, 0)
        seen = []
        record = db.record_dropped_txs

        def recording(tx_hashes, reason, **kw):
            seen.append(self.status(orphan)["status"])
            return record(tx_hashes, reason, **kw)

        self.enterContext(patch.object(db, "record_dropped_txs", side_effect=recording))
        self.reorg([orphan], [rival])
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertEqual(seen, ["restoring"])
        status = self.status(orphan)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "INVALID_SEQUENCE"))
        self.assertFalse(self.worker.holds(compute_tx_hash(orphan)))


class TestRestoreAfterTheChainLock(ReorgRestoreTestCase):
    """The restore compiles rules, so no chain lock is held while it runs."""

    def test_restore_runs_after_the_outermost_release(self):
        genuine = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([genuine])
        seen = []

        def readmit(txs, **kw):
            other = []
            probe = threading.Thread(target=lambda: other.append(
                chain_state._chain_lock.acquire(timeout=0) and
                chain_state._chain_lock.release() is None))
            probe.start()
            probe.join(EVENT_LIMIT)
            seen.append((chain_state._chain_lock.held(), other))

        with patch.object(sendtx, "readmit_orphaned_transactions", side_effect=readmit):
            with chain_state._chain_lock:
                self.win_with()
                self.assertEqual(seen, [], "the restore ran under the chain lock")
        self.assertEqual(seen, [(False, [True])])

    def test_restore_after_a_reorg_without_a_held_lock_runs_at_once(self):
        genuine = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([genuine])
        b2 = self.block(2, self.prefix.block_hash, [], PROPOSER_B)
        b3 = self.block(3, b2.block_hash, [], PROPOSER_B)
        self.ingest([b2, b3])
        with quiet():
            self.assertTrue(chain_state.reorg_to(b3.block_hash))
        self.assertTrue(self.in_mempool(genuine))

    def test_restore_checks_a_rule_against_the_new_tip(self):
        rule = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        self.adopt_orphan_to_be([rule])
        old_head = self.head()

        def compile_on_tip(_prior_spec, _revisions, timeout):
            return None if self.head() == old_head else COMPILE_ERROR

        from consensus.facade import TipAdmissionView
        with rule_checks(compile_on_tip) as compile_:
            self.assertIsInstance(sendtx._restore_verdict(compute_tx_hash(rule), rule,
                                                          TipAdmissionView()),
                                  sendtx._Evaluation, "the rule is valid on the old tip")
        compile_.assert_called_once()
        with restore_with_rule_checks(compile_on_tip) as compile_:
            self.win_with()

        compile_.assert_called_once()
        self.assertFalse(self.in_mempool(rule))
        status = self.status(rule)
        self.assertEqual((status["status"], status["reason"]), ("rejected", "TX_REJECTED"))

    def test_two_reorgs_in_one_hold_skip_a_transaction_back_on_the_chain(self):
        shared = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([shared])
        a3 = self.block(3, self.orphan.block_hash, [], PROPOSER_A)
        a4 = self.block(4, a3.block_hash, [], PROPOSER_A)
        with self.assertNoLogs("commands.sendtx", level="WARNING"):
            with chain_state._chain_lock:
                self.win_with()
                self.ingest([a3, a4])
                with quiet():
                    self.assertTrue(chain_state.maybe_update_canonical_head())
                self.assertEqual(self.head(), a4.block_hash)

        self.assertFalse(self.in_mempool(shared))
        self.assertIsNone(db.get_dropped_tx(compute_tx_hash(shared)))
        self.assertEqual(self.status(shared)["status"], "confirmed")

    def test_rule_that_is_valid_on_the_new_tip_comes_back(self):
        rule = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)
        self.adopt_orphan_to_be([rule])
        with restore_with_rule_checks(None) as compile_:
            self.win_with()
        compile_.assert_called_once()
        self.assertTrue(self.in_mempool(rule))
        self.assertEqual(self.status(rule)["status"], "queued")


class TestReorgDuringARuleCheck(ReorgRestoreTestCase):
    def test_a_reorg_that_aborts_starts_a_second_check(self):
        """The head stays equal, but the check can read a half-replayed journal."""
        self.adopt_orphan_to_be([])
        head = self.head()
        b2 = self.block(2, self.prefix.block_hash, [], PROPOSER_B)
        wrong_state = signed_block(PROPOSER_B, block_number=3, previous_hash=b2.block_hash,
                                   transactions=[], timestamp=BASE_TS + 3, state_hash="f" * 64)
        self.ingest([b2, wrong_state])
        advanced = []

        def compile_during_a_reorg(_prior_spec, _revisions, timeout):
            if not advanced:
                # The mock rebuild needs the test switch.
                with patch.object(tau_manager, "is_force_test_enabled", return_value=True), \
                        patch.object(tau_manager.tau_ready, "is_set", return_value=False), quiet():
                    advanced.append(chain_state.reorg_to(wrong_state.block_hash))
            return None

        rule = transfer(SK_ALICE, CAROL, 1, 0, operations={"0": RULE})
        with rule_checks(compile_during_a_reorg) as compile_:
            sent = sendtx.queue_transaction(json.dumps(rule), propagate=False)
        self.assertEqual(advanced, [False], "the reorg aborts")
        self.assertEqual((self.head(), chain_state.get_committed_head_hash()), (head, head))
        self.assertTrue(sent["ok"], sent)
        self.assertEqual(compile_.call_count, 2)
        self.assertTrue(self.in_mempool(rule))


@pytest.mark.restore_thread
class TestRebuildDuringTheRestore(RestoreThreadChecks, ReorgRestoreTestCase):
    """A second reorg replays the chain while the restore of the first one runs."""

    def setUp(self):
        import tau_admission
        super().setUp()
        self.make_prefix_the_tip()
        self.holds, self.clock = [], FakeClock()
        self.addCleanup(self.end_all)
        self.enterContext(patch.object(sendtx, "_restore_clock", self.clock))
        self.enterContext(patch.object(tau_admission, "default_budget", return_value=BUDGET))
        self.limit = sendtx.RESTORE_WAIT_BUDGETS * BUDGET
        self.worker = chain_state._restore_worker
        self.rule = with_rule(transfer(SK_ALICE, CAROL, 1, 0), RULE)

    def replay(self):
        """Start a rebuild that did not swap yet."""
        self.holds.append(chain_state._committed_state_held())
        self.holds[-1].__enter__()

    def start(self):
        """Start a rebuild that is in its swap."""
        self.replay()
        chain_state._block_rule_checks()

    def end_all(self):
        while self.holds:
            self.holds.pop().__exit__(None, None, None)

    @contextlib.contextmanager
    def restoring(self, txs, steps, checks=journal_checks):
        """The restore of `txs` on the restore thread. Yields (compile mock,
        results). The end of the context ends each rebuild, and `results` gets
        one result for all passes."""
        results, passes, readmit = [], [], sendtx.readmit_orphaned_transactions

        def recorded(pending, **kw):
            passes.append(readmit(pending, **kw))
            return passes[-1]

        with checks(steps) as compile_, \
                patch.object(tau_manager.tau_ready, "wait", return_value=True), \
                patch.object(sendtx, "readmit_orphaned_transactions", side_effect=recorded):
            submit_orphans(self.worker, txs)
            try:
                yield compile_, results
            finally:
                self.end_all()
                self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
            results.append({
                "restored": [h for done in passes for h in done["restored"]],
                "dropped": {h: code for done in passes for h, code in done["dropped"].items()}})

    def assert_waits(self, count=1):
        """`count` transactions wait for the end of the rebuild. They used no
        try, and the thread runs no pass and holds no lock and no slot."""
        entries = self.deferred(count)
        self.assertEqual({(e.waits_for, e.tries) for e in entries.values()}, {("rebuild", 0)})
        passes = sendtx.readmit_orphaned_transactions.call_count
        for tx_hash in entries:
            answer = json.loads(gettxstatus.execute(f"gettxstatus {tx_hash}", self.container))
            self.assertEqual(answer["data"], {"tx_hash": tx_hash, "status": "restoring"})
        slots = HeldSlots()
        slots.take_all()
        slots.free()
        for lock in (chain_state._chain_lock, chain_state._admission_lock,
                     chain_state._sequence_lock):
            self.assertTrue(lock.acquire(timeout=EVENT_LIMIT))
            lock.release()
        time.sleep(0.05)
        self.assertEqual(sendtx.readmit_orphaned_transactions.call_count, passes)

    def step(self, error, started):
        def run(_prior_spec, _revisions, timeout):
            self.start()
            started.set()
            return error
        return run

    def test_a_replay_before_its_swap_does_not_delay_the_check(self):
        """The stored journal stays at the held head until the swap."""
        with journal_checks(None) as compile_:
            self.replay()
            result = sendtx.readmit_orphaned_transactions([self.rule])
        self.assertEqual(result, {"restored": [compute_tx_hash(self.rule)], "dropped": {},
                                  "deferred": []})
        compile_.assert_called_once()

    def test_a_rebuild_before_the_check_delays_the_check(self):
        self.start()
        with self.restoring([self.rule], None) as (compile_, results):
            self.assert_waits()
            compile_.assert_not_called()
        self.assertEqual(results, [{"restored": [compute_tx_hash(self.rule)], "dropped": {}}])
        compile_.assert_called_once()

    def test_a_rebuild_delays_the_preflight_on_the_in_process_engine(self):
        """The replay itself runs on that engine, so no swap is needed. The
        compile on the held text does not wait, and its refusal counts."""
        compiled = threading.Event()
        self.replay()
        with self.restoring([self.rule], lambda *_a, **_kw: compiled.set(),
                            checks=rule_checks) as (compile_, results):
            self.assertTrue(compiled.wait(EVENT_LIMIT))
            self.assert_waits()
            compile_.assert_called_once()
        self.assertEqual(results, [{"restored": [compute_tx_hash(self.rule)], "dropped": {}}])
        self.assertEqual(compile_.call_count, 2)

        db.clear_mempool()
        self.start()
        with rule_checks(COMPILE_ERROR):
            result = sendtx.readmit_orphaned_transactions([self.rule])
        self.assertEqual(result["dropped"], {compute_tx_hash(self.rule): "TX_REJECTED"})

    def test_a_rebuild_that_starts_during_the_check_starts_a_second_check(self):
        for first, second in ((None, None), (COMPILE_ERROR, None),
                              (None, COMPILE_ERROR), (COMPILE_ERROR, COMPILE_ERROR)):
            with self.subTest(first=first, second=second):
                db.clear_mempool()
                started = threading.Event()
                verdicts = [self.step(first, started), lambda *_a, **_kw: second]
                calls = iter(verdicts)
                with self.restoring([self.rule], lambda *a, **kw: next(calls)(*a, **kw)) \
                        as (compile_, results):
                    self.assertTrue(started.wait(EVENT_LIMIT))
                    self.assert_waits()
                self.assertEqual(compile_.call_count, 2)
                tx_hash = compute_tx_hash(self.rule)
                self.assertEqual(results, [
                    {"restored": [tx_hash], "dropped": {}} if second is None
                    else {"restored": [], "dropped": {tx_hash: "TX_REJECTED"}}])
                self.assertEqual(self.in_mempool(self.rule), second is None)

    def test_only_an_abort_on_the_in_process_engine_starts_a_second_check(self):
        """An aborted staged replay wrote nothing that the check reads."""
        head = self.head()
        b2 = self.block(2, self.prefix.block_hash, [], PROPOSER_B)
        wrong_state = signed_block(PROPOSER_B, block_number=3, previous_hash=b2.block_hash,
                                   transactions=[], timestamp=BASE_TS + 3, state_hash="f" * 64)
        self.ingest([b2, wrong_state])
        for checks, second, count in ((rule_checks, None, 2), (rule_checks, COMPILE_ERROR, 2),
                                      (journal_checks, COMPILE_ERROR, 1)):
            with self.subTest(checks=checks.__name__, second=second):
                db.clear_mempool()
                advanced = []

                def compile_during_a_reorg(_prior_spec, _revisions, timeout):
                    if advanced:
                        return second
                    with patch.object(tau_manager, "is_force_test_enabled", return_value=True), \
                            patch.object(tau_manager.tau_ready, "is_set", return_value=False), \
                            quiet():
                        advanced.append(chain_state.reorg_to(wrong_state.block_hash))
                    return None

                with checks(compile_during_a_reorg) as compile_:
                    result = sendtx.readmit_orphaned_transactions([self.rule])
                    # On the in-process engine, the rebuild ended before the
                    # first read of that engine. So the check used no try.
                    self.assertEqual([(e.waits_for, e.tries) for e in result["deferred"]],
                                     [("rebuild", 0)] * (count - 1))
                    result = sendtx.readmit_orphaned_transactions(result["deferred"])
                self.assertEqual(result["deferred"], [])
                self.assertEqual(advanced, [False], "the reorg aborts")
                self.assertEqual(chain_state.get_committed_head_hash(), head)
                self.assertEqual(compile_.call_count, count)
                self.assertEqual(self.in_mempool(self.rule), count == 1 or second is None, result)

    def test_a_rebuild_at_each_check_ends_the_restore(self):
        def across(_prior_spec, _revisions, timeout):
            self.start()
            self.end_all()

        pending = [self.rule]
        with journal_checks(across) as compile_:
            for tries in range(1, sendtx.RESTORE_TRIES + 1):
                result = sendtx.readmit_orphaned_transactions(pending)
                self.assertEqual(compile_.call_count, tries * sendtx._HEAD_ATTEMPTS)
                pending = result["deferred"]
                if pending:
                    self.assertEqual([(e.tries, e.waits_for, e.due) for e in pending],
                                     [(tries, None, self.clock.now + BUDGET)])
                    self.clock.advance(BUDGET)
        self.assertEqual(result, {"restored": [], "deferred": [], "dropped": {
            compute_tx_hash(self.rule): "ADMISSION_UNAVAILABLE"}})

    def test_a_wait_for_a_rebuild_keeps_the_count_of_the_checks(self):
        """Each check starts a rebuild that outlives it."""
        pending = [self.rule]
        with journal_checks(self.step(None, threading.Event())) as compile_:
            for checks in range(1, sendtx._HEAD_ATTEMPTS):
                pending = sendtx.readmit_orphaned_transactions(pending)["deferred"]
                self.assertEqual([(e.waits_for, e.tries, e.overtaken) for e in pending],
                                 [("rebuild", 0, checks)])
                self.end_all()
            pending = sendtx.readmit_orphaned_transactions(pending)["deferred"]
        self.assertEqual([(e.waits_for, e.tries, e.overtaken) for e in pending], [(None, 1, 0)])
        self.assertEqual(compile_.call_count, sendtx._HEAD_ATTEMPTS)

    def test_a_rebuild_that_stops_a_later_step_counts_its_check(self):
        """The rule check read the journal, and the rebuild ends before the fee query."""
        real, ended = sendtx._TauFacts.start_journal_read, []

        def start(facts):
            if facts.journal_reads == 1 and len(ended) < 2:
                self.start()
                self.end_all()
                ended.append(True)
            real(facts)

        with journal_checks(None) as compile_, \
                patch.object(sendtx._TauFacts, "start_journal_read", start):
            result = sendtx.readmit_orphaned_transactions([self.rule])
        self.assertEqual(result, {"restored": [compute_tx_hash(self.rule)], "dropped": {},
                                  "deferred": []})
        self.assertEqual((len(ended), compile_.call_count), (2, 3))

    def test_a_check_with_a_verdict_starts_a_new_count(self):
        """A busy node after an overtaken check: the next pass has 3 checks again."""
        import tau_admission
        busy = tau_admission.AdmissionBusy("every admission context is busy")
        steps = iter([self.step(None, threading.Event()), busy])

        def step(*args, **kw):
            following = next(steps)
            if isinstance(following, Exception):
                raise following
            return following(*args, **kw)

        with journal_checks(step):
            (entry,) = sendtx.readmit_orphaned_transactions([self.rule])["deferred"]
            self.end_all()
            self.assertEqual((entry.waits_for, entry.overtaken), ("rebuild", 1))
            (entry,) = sendtx.readmit_orphaned_transactions([entry])["deferred"]
        self.assertEqual((entry.waits_for, entry.overtaken), ("wait", 0))

    def test_a_transaction_with_no_tau_step_is_restored_while_a_rebuild_runs(self):
        plain, behind = retract(SK_BOB, 0), retract(SK_ALICE, 1)
        self.start()
        with self.restoring([self.rule, behind, plain], None) as (compile_, results):
            self.assert_waits(2)
            self.assertTrue(self.in_mempool(plain))
            self.assertFalse(self.in_mempool(self.rule) or self.in_mempool(behind))
            compile_.assert_not_called()
        self.assertEqual(results, [{"dropped": {}, "restored": [
            compute_tx_hash(tx) for tx in (plain, self.rule, behind)]}])

    def test_the_end_of_a_rebuild_wakes_the_thread_at_once(self):
        self.enterContext(patch.object(chain_state, "RESTORE_WAIT_STEP_SECONDS", 3600.0))
        self.start()
        with self.restoring([self.rule], None):
            self.assert_waits()
            self.end_all()
            self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT / 2))
            self.assertTrue(self.in_mempool(self.rule))

    def test_a_second_reorg_joins_the_wait_for_a_rebuild(self):
        late, plain = with_rule(transfer(SK_BOB, CAROL, 1, 0), RULE), retract(SK_FUNDER, 2)
        self.start()
        with self.restoring([self.rule], None) as (_compile, results):
            self.assert_waits()
            self.clock.advance(5)
            submit_orphans(self.worker, [late, plain])
            entries = self.deferred(2)
            self.assertEqual([entries[compute_tx_hash(tx)].limit for tx in (self.rule, late)],
                             [self.clock.now - 5 + self.limit, self.clock.now + self.limit])
            self.assertTrue(self.in_mempool(plain))
            self.assert_waits(2)
        self.assertEqual(results, [{"dropped": {}, "restored": [
            compute_tx_hash(tx) for tx in (plain, self.rule, late)]}])

    def test_the_pass_gives_its_slot_back_at_a_rebuild(self):
        import tau_admission
        slots, real, free = HeldSlots(), sendtx._restore_verdict, []
        plain = retract(SK_BOB, 0)

        def judge(tx_hash, *args):
            if tx_hash == compute_tx_hash(plain):
                slots.take_all()
                free.append(slots.count)
                slots.free()
            return real(tx_hash, *args)

        self.start()
        self.addCleanup(tau_admission.release_reserved_slot)
        with journal_checks(None), patch.object(sendtx, "_restore_verdict", side_effect=judge):
            self.assertTrue(tau_admission.reserve_slot(0))
            result = sendtx.readmit_orphaned_transactions([self.rule, plain])
        self.assertEqual(free, [tau_admission.MAX_CONCURRENT])
        self.assertEqual(result["restored"], [compute_tx_hash(plain)])

    def test_the_wait_for_a_rebuild_and_the_other_waits(self):
        import tau_admission

        def waiting(*kinds):
            return [sendtx.RestoreEntry(tx_hash=kind, tx={}, blob="", limit=self.clock.now + 50,
                                        due=self.clock.now, waits_for=kind) for kind in kinds]

        slots, ready = HeldSlots(), threading.Event()
        self.addCleanup(slots.free)
        self.enterContext(patch.object(tau_manager, "tau_ready", ready))
        for tau, kinds, wait in ((False, ("rebuild",), "rebuild"),
                                 (True, ("rebuild",), "rebuild"),
                                 (False, ("ready", "rebuild"), "rebuild"),
                                 (True, ("ready", "rebuild"), "ready"),
                                 (True, ("ready", "rebuild", "wait"), "wait")):
            with self.subTest(tau=tau, kinds=kinds):
                (ready.set if tau else ready.clear)()
                self.assertEqual(sendtx.restore_next_pass(waiting(*kinds)), (50, wait))

        ready.clear()
        with patch.object(tau_admission, "enabled", return_value=True):
            self.start()
            self.assertFalse(sendtx.restore_wait_for_node(0.01, "rebuild"))
            slots.take_all()
            self.end_all()
            self.assertFalse(sendtx.restore_wait_for_node(0.01, "rebuild"), "no slot is free")
            slots.free()
            # The isolated checks need no ready Tau.
            self.assertTrue(sendtx.restore_wait_for_node(0.01, "rebuild"))
            sendtx.restore_release_node()
        with patch.object(tau_admission, "enabled", return_value=False):
            self.assertFalse(sendtx.restore_wait_for_node(0.01, "rebuild"))
            ready.set()
            self.assertTrue(sendtx.restore_wait_for_node(0.01, "rebuild"))

    def test_a_transaction_with_no_journal_check_does_not_wait(self):
        """The replay starts the live sequence numbers again at 0."""
        chain_state._sequence_numbers[ALICE] = 1
        first, second = retract(SK_ALICE, 1), retract(SK_BOB, 0)
        self.start()
        chain_state._sequence_numbers[ALICE] = 0
        with journal_checks(None), \
                patch.object(chain_state, "wait_for_rebuild") as wait:
            result = sendtx.readmit_orphaned_transactions([first, second])
        wait.assert_not_called()
        self.assertEqual(result, {
            "restored": [compute_tx_hash(first), compute_tx_hash(second)], "dropped": {},
            "deferred": []})

    def tau_step_txs(self):
        """One transaction for each evaluation step that reads the journal."""
        return {
            "transfer": transfer(SK_ALICE, CAROL, 1, 0, fee_limit="7"),
            "custom input": transfer(SK_ALICE, CAROL, 1, 0, fee_limit="7",
                                     operations={"17": "7"}),
            "fee only": transfer(SK_ALICE, CAROL, 1, 0, fee_limit="7", operations={}),
            "clause": transfer(SK_ALICE, CAROL, 1, 0, fee_limit="7", operations={
                "0": "always ( (o5[t]:bv[24] = { #x000000 }:bv[24]) )."}),
        }

    @contextlib.contextmanager
    def tau_steps(self, answer):
        """Each Tau step calls `answer` with the count of the steps before it."""
        from consensus import sender_policy
        count = itertools.count()
        with patch.object(tau_manager, "communicate_with_tau_multi",
                          side_effect=lambda **kw: {**_echo_multi(**kw), **answer(next(count))}) \
                as steps, \
                patch.object(sender_policy, "clause_builds", return_value=(True, "")):
            yield steps

    def test_a_rebuild_before_a_tau_step_delays_the_step(self):
        for name, tx in self.tau_step_txs().items():
            with self.subTest(name):
                db.clear_mempool()
                self.start()
                with self.restoring([tx], None) as (_compile, results), \
                        self.tau_steps(lambda _n: {9: "3"}) as steps:
                    self.assert_waits()
                    steps.assert_not_called()
                    self.end_all()
                    self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
                self.assertEqual(results, [{"restored": [compute_tx_hash(tx)], "dropped": {}}])
                self.assertEqual(tuple(self.row(tx)[:2]), (7, 3))

    def test_a_rebuild_during_a_tau_step_starts_a_second_check(self):
        """The verdict and the fee of the row come from the last check."""
        refusals = {"3": None, "8": "FEE_LIMIT_TOO_LOW"}
        for name, tx in self.tau_step_txs().items():
            for first, last in (("2", "3"), ("8", "3"), ("2", "8")):
                with self.subTest(name, first=first, last=last):
                    db.clear_mempool()
                    ended = []

                    def answer(_count):
                        if ended:
                            return {9: last}
                        self.start()
                        self.end_all()
                        ended.append(True)
                        return {9: first}

                    with journal_checks(None), self.tau_steps(answer):
                        result = sendtx.readmit_orphaned_transactions([tx])
                    tx_hash, code = compute_tx_hash(tx), refusals[last]
                    self.assertEqual(result, {
                        "restored": [] if code else [tx_hash],
                        "dropped": {tx_hash: code} if code else {}, "deferred": []})
                    if code is None:
                        self.assertEqual(tuple(self.row(tx)[:2]), (7, 3))

    def test_a_rebuild_delays_the_custom_input_step_of_the_in_process_engine(self):
        tx = self.tau_step_txs()["custom input"]
        self.replay()
        with patch.object(tau_manager, "communicate_with_tau", return_value="ok") as step, \
                self.restoring([tx], None, checks=rule_checks) as (_compile, results):
            self.assert_waits()
            step.assert_not_called()
        self.assertEqual(results, [{"restored": [compute_tx_hash(tx)], "dropped": {}}])
        step.assert_called_once()

    def test_a_row_queued_during_the_wait_gets_no_drop(self):
        tx = transfer(SK_ALICE, CAROL, 1, 0)
        for at_limit in (False, True):
            with self.subTest(at_limit=at_limit):
                db.clear_mempool()
                self.start()
                with journal_checks(None):
                    pending = sendtx.readmit_orphaned_transactions([tx])["deferred"]
                    self.queue(tx)
                    self.clock.advance(self.limit if at_limit else 0)
                    result = sendtx.readmit_orphaned_transactions(pending)
                    self.end_all()
                    if not at_limit:
                        # The rebuild still blocked the check.
                        self.assertEqual(result["deferred"], pending)
                        result = sendtx.readmit_orphaned_transactions(pending)
                self.assertEqual(result, {"restored": [compute_tx_hash(tx)], "dropped": {},
                                          "deferred": []})
                self.assertIsNone(db.get_dropped_tx(compute_tx_hash(tx)))

    def queue(self, tx):
        db.add_mempool_tx(json.dumps(tx), compute_tx_hash(tx), 1, fee_limit=0,
                          estimated_fee=0, lane=LANE_FAST)

    def test_a_row_queued_after_the_last_check_gets_no_drop(self):
        """The last look of the check at the row came before the client sent it."""
        import tau_admission
        tx = transfer(SK_ALICE, CAROL, 1, 0)

        def judge(entry, *_args):
            self.queue(tx)
            return {"ok": False, "code": "ADMISSION_UNAVAILABLE", "message": "lost",
                    "retry": retry}

        for retry, tries, limit in ((tau_admission.RETRY_AGAIN, sendtx.RESTORE_TRIES - 1, 50),
                                    (tau_admission.RETRY_REBUILD, 0, 0)):
            with self.subTest(retry):
                db.clear_mempool()
                entry = sendtx.RestoreEntry(
                    tx_hash=compute_tx_hash(tx), tx=tx, blob=json.dumps(tx), tries=tries,
                    limit=self.clock.now + limit)
                with patch.object(sendtx, "_restore_one", side_effect=judge):
                    result = sendtx.readmit_orphaned_transactions([entry])
                self.assertEqual(result, {"restored": [compute_tx_hash(tx)], "dropped": {},
                                          "deferred": []})
                self.assertIsNone(db.get_dropped_tx(compute_tx_hash(tx)))

    def test_the_wait_for_a_rebuild_has_a_bound(self):
        plain = retract(SK_BOB, 0)
        self.start()
        with self.restoring([self.rule, plain], None) as (compile_, results):
            self.assert_waits()
            self.clock.advance(self.limit)
            self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
            self.assertTrue(chain_state.rule_checks_blocked())
        compile_.assert_not_called()
        self.assertEqual(results, [{
            "restored": [compute_tx_hash(plain)],
            "dropped": {compute_tx_hash(self.rule): "ADMISSION_UNAVAILABLE"}}])
        self.assertEqual(self.status(self.rule)["reason"], "ADMISSION_UNAVAILABLE")

    def test_the_drop_at_the_limit_has_the_code_of_the_last_check(self):
        import tau_admission
        with journal_checks(tau_admission.AdmissionTimeout("the budget is used")) as compile_:
            compile_.side_effect = tau_admission.AdmissionTimeout("the budget is used")
            pending = sendtx.readmit_orphaned_transactions([self.rule])["deferred"]
            self.clock.advance(BUDGET)
            self.start()
            pending = sendtx.readmit_orphaned_transactions(pending)["deferred"]
            self.assertEqual([(e.waits_for, e.tries) for e in pending], [("rebuild", 1)])
            self.clock.advance(self.limit)
            result = sendtx.readmit_orphaned_transactions(pending)
        self.assertEqual(result["dropped"], {compute_tx_hash(self.rule): "ADMISSION_TIMEOUT"})
        compile_.assert_called_once()

    def test_a_slow_check_leaves_one_check_to_the_next_transaction(self):
        """The time of the checks counts in the limit."""
        late = with_rule(transfer(SK_BOB, CAROL, 1, 0), RULE)
        for rebuild in (False, True):
            with self.subTest(rebuild=rebuild):
                db.clear_mempool()

                def slow(*_a, **_kw):
                    self.clock.advance(self.limit)
                    if rebuild:
                        self.start()

                steps = iter([slow, lambda *_a, **_kw: None, lambda *_a, **_kw: None])
                with journal_checks(lambda *a, **kw: next(steps)(*a, **kw)) as compile_:
                    result = sendtx.readmit_orphaned_transactions([self.rule, late])
                self.end_all()
                both = [compute_tx_hash(self.rule), compute_tx_hash(late)]
                self.assertEqual(result, {
                    "restored": [] if rebuild else both, "deferred": [],
                    "dropped": dict.fromkeys(both, "ADMISSION_UNAVAILABLE") if rebuild else {}})
                self.assertEqual(compile_.call_count, 1 if rebuild else 2)

    def test_the_waits_for_two_rebuilds_share_one_limit(self):
        second = with_rule(transfer(SK_ALICE, CAROL, 1, 1), RULE)
        third = with_rule(transfer(SK_BOB, CAROL, 1, 0), RULE)
        steps = iter([lambda *_a, **_kw: None, self.step(None, threading.Event())])
        self.start()
        with journal_checks(lambda *a, **kw: next(steps)(*a, **kw)):
            pending = sendtx.readmit_orphaned_transactions([self.rule, second, third])["deferred"]
            self.assertEqual(len(pending), 3)
            self.clock.advance(self.limit - 5)
            self.end_all()
            result = sendtx.readmit_orphaned_transactions(pending)
            self.assertEqual(result["restored"], [compute_tx_hash(self.rule)])
            self.assertEqual(sendtx.restore_next_pass(result["deferred"]), (5, "rebuild"))
            self.clock.advance(5)
            result = sendtx.readmit_orphaned_transactions(result["deferred"])
        self.assertEqual(result, {"restored": [], "deferred": [], "dropped": {
            compute_tx_hash(second): "ADMISSION_UNAVAILABLE",
            compute_tx_hash(third): "ADMISSION_UNAVAILABLE"}})

    def test_a_wait_of_no_time_tells_if_a_rebuild_runs(self):
        self.assertTrue(chain_state.wait_for_rebuild(0))
        self.start()
        self.assertFalse(chain_state.wait_for_rebuild(0))
        self.end_all()
        self.assertTrue(chain_state.wait_for_rebuild(0))

    def test_the_stop_of_the_node_ends_the_wait(self):
        """A stop loses the waiting transactions, as in each other wait."""
        other = with_rule(transfer(SK_BOB, CAROL, 1, 0), RULE)
        self.enterContext(patch.object(chain_state, "RESTORE_WAIT_STEP_SECONDS", 3600.0))
        self.start()
        with self.restoring([self.rule, other], None) as (compile_, _results):
            self.assert_waits(2)
            thread = self.worker._thread
            self.assertTrue(chain_state.stop_mempool_restore(timeout=EVENT_LIMIT, final=True))
        self.assertFalse(thread.is_alive())
        compile_.assert_not_called()
        for tx in (self.rule, other):
            self.assertFalse(self.in_mempool(tx))
            self.assertEqual(self.status(tx)["status"], "unknown")


@pytest.mark.restore_thread
class TestRestoreThread(ReorgRestoreTestCase):
    """A restore with Tau compiles must not stop the sync or the miner thread."""

    def test_reorg_returns_while_the_restore_runs_on_its_thread(self):
        genuine = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([genuine])
        started, go, names = threading.Event(), threading.Event(), []
        readmit = sendtx.readmit_orphaned_transactions

        def slow(txs, **kw):
            names.append(threading.current_thread().name)
            started.set()
            go.wait(EVENT_LIMIT)
            return readmit(txs, **kw)

        with patch.object(sendtx, "readmit_orphaned_transactions", side_effect=slow):
            self.win_with()
            self.assertTrue(started.wait(EVENT_LIMIT))
            self.assertFalse(self.in_mempool(genuine))
            go.set()
            self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
        self.assertEqual(names, ["reorg-mempool-restore"])
        self.assertTrue(self.in_mempool(genuine))

    def test_reorg_after_the_final_stop_starts_no_thread(self):
        genuine = transfer(SK_ALICE, CAROL, 5, 0)
        self.adopt_orphan_to_be([genuine])
        self.assertTrue(chain_state.stop_mempool_restore(timeout=1, final=True))
        with self.assertLogs("chain_state", level="WARNING") as logs:
            self.win_with()
        restore_logs = [line for line in logs.output if "are not restored" in line]
        self.assertEqual(len(restore_logs), 1, logs.output)
        self.assertIsNone(chain_state._restore_worker._thread)
        self.assertFalse(self.in_mempool(genuine))
        self.assertEqual(self.status(genuine)["status"], "unknown")


@pytest.mark.restore_thread
class TestRestoreWorker(unittest.TestCase):
    def setUp(self):
        self.worker = chain_state._restore_worker
        self.ran = []
        self.go, self.started = threading.Event(), threading.Event()
        self.enterContext(patch.object(chain_state, "_restore_orphaned", side_effect=self.job))

    def job(self, orphaned, arrival=None):
        if orphaned == ["blocks"]:
            self.started.set()
            self.go.wait(EVENT_LIMIT)
        self.ran.append(orphaned[0])

    def test_jobs_run_one_at_a_time_in_order(self):
        active, peak = [], []

        def job(orphaned, arrival=None):
            active.append(orphaned)
            peak.append(len(active))
            time.sleep(0.01)
            self.ran.append(orphaned[0])
            active.remove(orphaned)

        with patch.object(chain_state, "_restore_orphaned", side_effect=job):
            for i in range(5):
                submit_orphans(self.worker, [i])
            self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
        self.assertEqual(self.ran, [0, 1, 2, 3, 4])
        self.assertEqual(max(peak), 1)

    def test_stop_drops_the_waiting_jobs_and_ends_the_thread(self):
        submit_orphans(self.worker, ["blocks"])
        submit_orphans(self.worker, ["waits"])
        self.assertTrue(self.started.wait(EVENT_LIMIT))
        thread = self.worker._thread
        stopped = []
        stopper = threading.Thread(
            target=lambda: stopped.append(chain_state.stop_mempool_restore(timeout=EVENT_LIMIT)))
        hook = self.enterContext(patch.object(threading, "excepthook"))
        stopper.start()
        deadline = time.monotonic() + EVENT_LIMIT
        while not self.worker._stopping and time.monotonic() < deadline:
            time.sleep(0.01)
        with self.assertLogs("chain_state", level="WARNING"):
            submit_orphans(self.worker, ["late"])
        with self.assertLogs("chain_state", level="WARNING") as logs:
            self.go.set()
            stopper.join(EVENT_LIMIT)
        self.assertIn("1 orphaned transactions are not restored", logs.output[0])

        self.assertEqual(stopped, [True])
        self.assertFalse(thread.is_alive())
        hook.assert_not_called()
        self.assertEqual(self.ran, ["blocks"])
        submit_orphans(self.worker, ["after"])
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
        self.assertEqual(self.ran, ["blocks", "after"])

    def test_stop_reports_a_job_that_does_not_end(self):
        submit_orphans(self.worker, ["blocks"])
        self.assertTrue(self.started.wait(EVENT_LIMIT))
        self.assertFalse(chain_state.wait_for_mempool_restore(timeout=0.05))
        self.assertFalse(chain_state.stop_mempool_restore(timeout=0.05))
        self.go.set()
        self.assertTrue(chain_state.stop_mempool_restore(timeout=EVENT_LIMIT))
        submit_orphans(self.worker, ["after"])
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
        self.assertEqual(self.ran, ["blocks", "after"])

    def test_jobs_after_a_thread_that_dies_still_run(self):
        class Fatal(BaseException):
            pass

        def job(orphaned, arrival=None):
            if orphaned == ["dies"]:
                self.started.set()
                self.go.wait(EVENT_LIMIT)
                raise Fatal()
            self.ran.append(orphaned[0])

        hook = self.enterContext(patch.object(threading, "excepthook"))
        with patch.object(chain_state, "_restore_orphaned", side_effect=job):
            submit_orphans(self.worker, ["dies"])
            self.assertTrue(self.started.wait(EVENT_LIMIT))
            first = self.worker._thread
            submit_orphans(self.worker, ["next"])
            with self.assertLogs("chain_state", level="WARNING") as logs:
                self.go.set()
                first.join(EVENT_LIMIT)
            self.assertTrue(chain_state.wait_for_mempool_restore(timeout=EVENT_LIMIT))
        self.assertFalse(first.is_alive())
        self.assertEqual(self.ran, ["next"])
        self.assertIn("a new thread runs the open jobs", logs.output[0])
        self.assertIs(hook.call_args.args[0].exc_type, Fatal)

    def test_a_thread_that_dies_in_a_wait_leaves_the_deferred_to_a_new_thread(self):
        class Fatal(BaseException):
            pass

        passes = []

        def job(orphaned, arrival=None):
            passes.append(list(orphaned))
            return ["kept"] if len(passes) == 1 else []

        waits = iter([Fatal(), True])

        def wait(timeout, wait_for):
            answer = next(waits)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        hook = self.enterContext(patch.object(threading, "excepthook"))
        with patch.object(chain_state, "_restore_orphaned", side_effect=job), \
                patch.object(sendtx, "restore_next_pass", return_value=(1.0, "wait")), \
                patch.object(sendtx, "restore_wait_for_node", side_effect=wait), \
                self.assertLogs("chain_state", level="WARNING") as logs:
            submit_orphans(self.worker, ["new"])
            self.assertTrue(chain_state.wait_for_mempool_restore(timeout=10))
        self.assertEqual(passes, [["new"], ["kept"]])
        self.assertIn("a new thread runs the open jobs", "\n".join(logs.output))
        self.assertIs(hook.call_args.args[0].exc_type, Fatal)

    def test_a_stop_after_the_slot_wait_gives_the_slot_back(self):
        passes, released = [], []

        def job(orphaned, arrival=None):
            passes.append(list(orphaned))
            return ["kept"]

        def wait(timeout, wait_for):
            with self.worker._cond:
                self.worker._stopping = True
            return True

        with patch.object(chain_state, "_restore_orphaned", side_effect=job), \
                patch.object(sendtx, "restore_next_pass", return_value=(1.0, "wait")), \
                patch.object(sendtx, "restore_wait_for_node", side_effect=wait), \
                patch.object(sendtx, "restore_release_node",
                             side_effect=lambda: released.append(len(passes))), \
                self.assertLogs("chain_state", level="WARNING") as logs:
            submit_orphans(self.worker, ["new"])
            thread = self.worker._thread
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(passes, [["new"]])
        # Once after the pass, and once for the slot of the wait.
        self.assertEqual(released, [1, 1])
        self.assertIn("1 orphaned transactions are not restored", "\n".join(logs.output))
        self.assertTrue(chain_state.stop_mempool_restore(timeout=1))

    def test_stop_without_a_thread(self):
        self.assertTrue(chain_state.stop_mempool_restore(timeout=1))
        self.assertTrue(chain_state.stop_mempool_restore(timeout=1))

    def test_stop_drops_jobs_that_no_thread_runs(self):
        self.assertTrue(chain_state.stop_mempool_restore(timeout=1))
        self.worker._jobs.append((0.0, self.worker.hold(["a", "b"], ["ab" * 32])))
        self.assertFalse(chain_state.wait_for_mempool_restore(timeout=0.05))
        with self.assertLogs("chain_state", level="WARNING") as logs:
            self.assertTrue(chain_state.stop_mempool_restore(timeout=1))
        self.assertIn("2 orphaned transactions are not restored", logs.output[0])
        self.assertFalse(self.worker.holds("ab" * 32))
        self.assertTrue(chain_state.wait_for_mempool_restore(timeout=1))
        self.assertEqual(self.ran, [])


class TestServerStopsTheRestore(unittest.TestCase):
    def _stop(self, chain):
        import server
        container = types.SimpleNamespace(chain_state=chain)
        with self.assertLogs("tau.server", level="WARNING") as logs:
            server._stop_mempool_restore(container)
        chain.stop_mempool_restore.assert_called_once_with(
            timeout=config.SHUTDOWN_TIMEOUT, final=True)
        return logs.output

    def test_node_stop_warns_when_the_restore_does_not_end(self):
        output = self._stop(MagicMock(**{"stop_mempool_restore.return_value": False}))
        self.assertIn("did not exit cleanly", output[0])

    def test_node_stop_survives_a_failed_restore_stop(self):
        output = self._stop(MagicMock(**{"stop_mempool_restore.side_effect": RuntimeError("x")}))
        self.assertIn("Error stopping the reorg mempool restore", output[0])

    def test_node_stop_is_quiet_when_the_restore_ends(self):
        import server
        chain = MagicMock(**{"stop_mempool_restore.return_value": True})
        with self.assertNoLogs("tau.server", level="WARNING"):
            server._stop_mempool_restore(types.SimpleNamespace(chain_state=chain))


class TestChainLockAfterRelease(unittest.TestCase):
    def test_job_runs_at_once_without_a_hold(self):
        ran = []
        chain_state._chain_lock.after_release(lambda: ran.append(True))
        self.assertEqual(ran, [True])

    def test_job_waits_for_the_outermost_release(self):
        ran = []
        with chain_state._chain_lock:
            with chain_state._chain_lock:
                chain_state._chain_lock.after_release(lambda: ran.append(True))
            self.assertEqual(ran, [])
        self.assertEqual(ran, [True])
        self.assertFalse(chain_state._chain_lock.held())

    def test_two_jobs_of_one_hold_both_run_in_order(self):
        ran = []
        with chain_state._chain_lock:
            chain_state._chain_lock.after_release(lambda: ran.append(1))
            chain_state._chain_lock.after_release(lambda: ran.append(2))
        self.assertEqual(ran, [1, 2])

    def test_first_hold_of_a_new_thread_keeps_its_job(self):
        ran = []

        def hold():
            with chain_state._chain_lock:
                chain_state._chain_lock.after_release(lambda: ran.append(True))

        holder = threading.Thread(target=hold)
        holder.start()
        holder.join(EVENT_LIMIT)
        self.assertEqual(ran, [True])

    def test_failed_job_does_not_drop_the_next_job(self):
        ran = []

        def fail():
            raise RuntimeError("job failed")

        with self.assertLogs("chain_state", level="ERROR") as logs:
            with chain_state._chain_lock:
                chain_state._chain_lock.after_release(fail)
                chain_state._chain_lock.after_release(lambda: ran.append(2))
        self.assertEqual(ran, [2])
        self.assertIsNotNone(logs.records[0].exc_info, "the log has no traceback")
        self.assertIn("job failed", logs.output[0])

    def test_failed_job_keeps_the_exception_of_the_body(self):
        def fail():
            raise RuntimeError("job failed")

        with self.assertLogs("chain_state", level="ERROR"):
            with self.assertRaisesRegex(ValueError, "body failed"):
                with chain_state._chain_lock:
                    chain_state._chain_lock.after_release(fail)
                    raise ValueError("body failed")
        self.assertFalse(chain_state._chain_lock.held())

    def test_failed_acquire_counts_no_hold(self):
        holder_in, holder_out = threading.Event(), threading.Event()

        def hold():
            with chain_state._chain_lock:
                holder_in.set()
                holder_out.wait(EVENT_LIMIT)

        holder = threading.Thread(target=hold)
        holder.start()
        try:
            self.assertTrue(holder_in.wait(EVENT_LIMIT))
            self.assertFalse(chain_state._chain_lock.acquire(timeout=0))
            self.assertFalse(chain_state._chain_lock.held())
        finally:
            holder_out.set()
            holder.join(EVENT_LIMIT)


class TestAdmissionCompile(unittest.TestCase):
    def _admission(self):
        from consensus.admission import validate_mempool_admission, TipAdmissionView
        view = MagicMock(spec=TipAdmissionView)
        view.active_validators = {"a" * 96}
        view.next_block_height = 50
        view.current_consensus_rules = "o6\no7\n"
        view.host_contract = {}
        view.get_update_lifecycle_state.return_value = None
        tx = {
            "tx_type": "consensus_rule_update",
            "expire_at_height": 5000,
            "sender_pubkey": "a" * 96,
            "rule_revisions": ["always ( o6[t]:bv[16] = { 0 }:bv[16] )."],
            "activate_at_height": 100,
        }
        return validate_mempool_admission(tx, view)

    def test_consensus_revision_gets_the_isolated_compile(self):
        import tau_native
        with patch.object(tau_manager.tau_ready, "is_set", return_value=True), \
                patch.object(tau_native, "compile_revisions_isolated_subprocess",
                             return_value=None) as compile_:
            self.assertTrue(self._admission().is_valid)
        compile_.assert_called_once()


if __name__ == '__main__':
    unittest.main()
