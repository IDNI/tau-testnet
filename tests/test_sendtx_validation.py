

import shutil, tempfile
import unittest, os, sys, json, time, hashlib, importlib
from unittest.mock import patch
from py_ecc.bls import G2Basic as bls

# Add project root
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

# Removed os.environ["TAU_DB_PATH"] override to prevent global pollution

import config
from commands import sendtx
import chain_state, db, tau_defs, utils
from commands.sendtx import _get_signing_message_bytes

GENESIS = chain_state.GENESIS_ADDRESS
# Use stub BLS keys for test addresses
ADDR_A = bls.SkToPk(bls.KeyGen(b"validation_seed_A")).hex()
ADDR_B = bls.SkToPk(bls.KeyGen(b"validation_seed_B")).hex()
# Real signing key for the default sender (signatures are verified for real now).
SK_SENDER = bls.KeyGen(b"validation_sender")
SENDER = bls.SkToPk(SK_SENDER).hex()
INVALID_ADDR_SHORT = "short"
INVALID_ADDR_NON_HEX = "000...g"


def _sign_tx(tx_dict, sk=SK_SENDER):
    """Sign a tx dict in place with a real BLS signature and return its JSON."""
    msg_hash = hashlib.sha256(_get_signing_message_bytes(tx_dict)).digest()
    tx_dict["signature"] = bls.Sign(sk, msg_hash).hex()
    return json.dumps(tx_dict)

class TestSendTxValidation(unittest.TestCase):
    def setUp(self):
        importlib.reload(sendtx)
        self._tmpdir = tempfile.mkdtemp()
        self.test_db = os.path.join(self._tmpdir, "test_tau_string_db.sqlite")
        self.original_db_path = config.STRING_DB_PATH
        config.set_database_path(self.test_db)
        
        if db._db_conn:
            db._db_conn.close(); db._db_conn = None
        chain_state._balances.clear(); chain_state._sequence_numbers.clear()
        db.init_db(); chain_state.load_genesis("data/genesis.json")
        db.clear_mempool()  # Clear mempool for test isolation
        def mock_tau_response(rule_text, target_output_stream_index=1, input_stream_values=None, **kwargs):
            # New bitvector model: return boolean on o1
            if target_output_stream_index == 0:
                return tau_defs.ACK_RULE_PROCESSED
            parts = rule_text.strip().split('\n') if rule_text else []

            def _resolve(idx, default):
                value_str = None
                if input_stream_values and idx in input_stream_values:
                    stream_value = input_stream_values[idx]
                    if isinstance(stream_value, (list, tuple)):
                        stream_value = stream_value[0] if stream_value else None
                    if stream_value is not None:
                        value_str = str(stream_value)
                elif len(parts) >= idx:
                    value_str = parts[idx - 1]
                if value_str is None or value_str == "":
                    return default
                return int(value_str)

            try:
                amount = _resolve(1, 0)
                balance = _resolve(2, 0)
                from_id = _resolve(3, -1)
                to_id = _resolve(4, -2)
            except (TypeError, ValueError):
                return tau_defs.TAU_VALUE_ZERO
            if amount <= 0:
                return tau_defs.TAU_VALUE_ZERO
            if from_id == to_id:
                return tau_defs.TAU_VALUE_ZERO
            if amount > balance:
                return tau_defs.TAU_VALUE_ZERO
            return tau_defs.TAU_VALUE_ONE
        self.mock_tau = patch('commands.sendtx.tau_manager.communicate_with_tau', mock_tau_response).start()
        # Multi-output mock wraps the same logic but returns dict[int, str]
        def mock_tau_multi(input_stream_values=None, **kwargs):
            o1_val = mock_tau_response(input_stream_values=input_stream_values, target_output_stream_index=1)
            return {1: o1_val}
        patch('commands.sendtx.tau_manager.communicate_with_tau_multi', side_effect=mock_tau_multi).start()
        # Signatures are verified for real; fund the signing sender.
        chain_state._balances[SENDER] = 1000
        # Patch pubkey validation to bypass format checks for basic validation tests
        patch('commands.sendtx.validate_bls_pubkey', return_value=None).start()

    def tearDown(self):
        patch.stopall()
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        shutil.rmtree(self._tmpdir, ignore_errors=True)
        config.set_database_path(self.original_db_path)

    def _create_tx(self, transfers, sender_pubkey=None):
        ops = {"1": transfers}
        pk_hex = sender_pubkey or SENDER
        tx_dict = {
            "tx_type": "user_tx",
            "sender_pubkey": pk_hex,
            "sequence_number": chain_state.get_sequence_number(pk_hex),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "operations": ops,
            "fee_limit": "0",
        }
        return _sign_tx(tx_dict)

    def test_fail_amount_too_large_python(self):
        chain_state._balances[SENDER] = 10
        amount_to_send = 16
        tx_json = self._create_tx([[SENDER, ADDR_A, str(amount_to_send)]])
        # Temporarily enable validation by patching os.environ
        with patch.dict(os.environ, {"TAU_FORCE_TEST": "0"}):
             result = sendtx.queue_transaction(tx_json)
        self.assertFalse(result["ok"], f"Expected failure, got: {result}")
        self.assertEqual(chain_state.get_balance(SENDER), 10)
        self.assertEqual(len(db.get_mempool_txs()), 0)

    def test_fail_invalid_from_address_format_python(self):
        # Sender signs validly; the transfer's from-address is malformed.
        tx_json = self._create_tx([[INVALID_ADDR_SHORT, ADDR_A, "10"]])
        result = sendtx.queue_transaction(tx_json)
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "TX_INVALID")
        self.assertIn("Transaction invalid.", result["message"])

    def test_fail_invalid_to_address_format_python(self):
        tx_json = self._create_tx([[SENDER, INVALID_ADDR_NON_HEX, "10"]])
        result = sendtx.queue_transaction(tx_json)
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "TX_INVALID")

    def test_no_transfers_key_success(self):
        tx = {
            "tx_type": "user_tx",
            "sender_pubkey": SENDER,
            "sequence_number": chain_state.get_sequence_number(SENDER),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            "operations": {"0": "always ( o13[t]:bv[24] = i1[t]:bv[24] )."},
            "fee_limit": "0",
        }
        tx_json = _sign_tx(tx)
        result = sendtx.queue_transaction(tx_json)
        self.assertTrue(result["ok"], msg=f"queue_transaction failed: {result}")
        mempool = db.get_mempool_txs()
        self.assertEqual(len(mempool), 1)
        self.assertEqual(json.loads(mempool[0]), json.loads(tx_json))

    def test_empty_transfers_list_success(self):
        tx_json = self._create_tx([])
        result = sendtx.queue_transaction(tx_json)
        self.assertTrue(result["ok"], msg=f"queue_transaction failed: {result}")
        # self.assertIn("empty transfer list", result) # Doesn't necessarily return this message
        mempool = db.get_mempool_txs()
        self.assertEqual(len(mempool), 1)
        self.assertEqual(json.loads(mempool[0]), json.loads(tx_json))

    def test_transfers_key_type_verdict_matches_apply(self):
        from consensus.tx_checks import apply_tx_error

        missing = object()
        refused = "transfers (key '1') must be a list"
        cases = (
            (missing, "Transaction queued."),
            (None, "Transaction queued (empty transfer list)."),
            ([], "Transaction queued (empty transfer list)."),
            ([[SENDER, ADDR_A, "10"]], "Transaction queued."),
            (0, None), (False, None), ("", None), ({}, None),
            ("x", None), (1, None), ({"a": 1}, None),
            (True, None), (0.0, None), (1.5, None),
        )
        for value, queued in cases:
            with self.subTest(value=value):
                db.clear_mempool()
                tx = json.loads(self._create_tx([]))
                if value is missing:
                    tx["operations"] = {}
                else:
                    tx["operations"] = {"1": value}
                tx_json = _sign_tx(tx)
                result = sendtx.queue_transaction(tx_json)
                if queued is None:
                    self.assertFalse(result["ok"], result)
                    self.assertEqual(result["code"], "TX_INVALID")
                    self.assertEqual(result["message"],
                                     f"Transaction invalid. {refused}")
                    self.assertEqual(len(db.get_mempool_txs()), 0)
                else:
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(result["message"], queued)
                    self.assertEqual(len(db.get_mempool_txs()), 1)
                apply_err = apply_tx_error(json.loads(tx_json))
                self.assertEqual(apply_err is None, queued is not None)

    def test_fail_non_string_rule_operation_returns_clean_failure(self):
        """Regression: a non-string at operations['0'] used to raise
        AttributeError ('list' object has no attribute 'strip') because the
        rule branch called .strip() unconditionally. It should now return a
        FAILURE message identifying the offending key.
        """
        tx = {
            "tx_type": "user_tx",
            "sender_pubkey": SENDER,
            "sequence_number": chain_state.get_sequence_number(SENDER),
            "expiration_time": int(time.time()) + 1000,
            "expire_at_height": 5000,
            # operations['0'] is a list — invalid; the server must not crash.
            "operations": {"0": ["always."]},
            "fee_limit": "0",
        }
        tx_json = _sign_tx(tx)
        result = sendtx.queue_transaction(tx_json)
        self.assertFalse(result["ok"], f"expected failure, got {result!r}")
        self.assertEqual(result["code"], "TX_INVALID")
        self.assertIn("operation '0'", result["message"])
        self.assertIn("string", result["message"])

    def test_fail_amount_above_max_transfer_value_matches_apply(self):
        from consensus.tx_checks import APPLY_REASON_TRANSFER, apply_tx_error

        chain_state._balances[SENDER] = tau_defs.MAX_TRANSFER_VALUE + 1000
        for amount in (str(tau_defs.MAX_TRANSFER_VALUE + 1), "16777221"):
            tx_json = self._create_tx([[SENDER, ADDR_B, amount]])
            result = sendtx.queue_transaction(tx_json)
            self.assertFalse(result["ok"], f"expected failure for {amount}, got {result!r}")
            self.assertEqual(result["code"], "TX_INVALID")
            self.assertIn(str(tau_defs.MAX_TRANSFER_VALUE), result["message"])
            apply_err = apply_tx_error(json.loads(tx_json))
            self.assertIsNotNone(apply_err)
            self.assertEqual(apply_err[0], APPLY_REASON_TRANSFER)
            self.assertIn(str(tau_defs.MAX_TRANSFER_VALUE), apply_err[1])

    def test_balance_decides_only_whether_the_transfer_is_covered(self):
        cases = (
            (0, "INSUFFICIENT_FUNDS"),
            (10, None),
            (tau_defs.MAX_TRANSFER_VALUE, None),
            (tau_defs.MAX_TRANSFER_VALUE + 1, None),
            (10**30, None),
        )
        for balance, code in cases:
            with self.subTest(balance=balance):
                db.clear_mempool()
                chain_state._balances[SENDER] = balance
                result = sendtx.queue_transaction(
                    self._create_tx([[SENDER, ADDR_A, "10"]]))
                self.assertEqual(result["ok"], code is None, result)
                self.assertEqual(result.get("code"), code)
                self.assertEqual(len(db.get_mempool_txs()), 1 if code is None else 0)

    def test_two_transfers_at_the_ceiling_need_both_amounts_and_the_fee(self):
        fee = 10
        ceiling = tau_defs.MAX_TRANSFER_VALUE
        needed = 2 * ceiling + 2 * fee
        steps = []

        def tau_multi(input_stream_values=None, **kwargs):
            steps.append(dict(input_stream_values))
            return {1: input_stream_values[1], 9: str(fee)}

        tx = json.loads(self._create_tx(
            [[SENDER, ADDR_A, str(ceiling)], [SENDER, ADDR_B, str(ceiling)]]))
        tx["fee_limit"] = str(2 * fee)
        tx_json = _sign_tx(tx)
        with patch.dict(os.environ, {"TAU_FORCE_TEST": "0"}), \
                patch('commands.sendtx.tau_manager.communicate_with_tau_multi', tau_multi):
            chain_state._balances[SENDER] = needed - 1
            result = sendtx.queue_transaction(tx_json)
            self.assertFalse(result["ok"], result)
            self.assertEqual(result["code"], "INSUFFICIENT_FUNDS")
            self.assertEqual(result["details"], {"balance": needed - 1, "required": needed})
            self.assertEqual(len(db.get_mempool_txs()), 0)

            steps.clear()
            chain_state._balances[SENDER] = needed
            result = sendtx.queue_transaction(tx_json)
            self.assertTrue(result["ok"], result)
            self.assertEqual(len(db.get_mempool_txs()), 1)
        self.assertEqual([step[2] for step in steps], [str(ceiling)] * 2)


class TestTransferValueCeiling(unittest.TestCase):
    """The host must not accept a transfer value the shipped rules cannot hold.

    rules/01|03|04 type i1 (amount) and i2 (balance) as bv[24], so 16777215 is
    the ceiling. The host used to range-check against bv[64], so a value in
    between was admitted here and then truncated mod 2^24 inside Tau.
    """

    def test_ceiling_matches_the_width_the_rules_declare(self):
        import tau_defs
        self.assertEqual(tau_defs.TRANSFER_VALUE_BV_WIDTH, 24)
        self.assertEqual(tau_defs.MAX_TRANSFER_VALUE, 16777215)

    def test_amount_at_the_ceiling_is_accepted(self):
        from consensus.tx_checks import check_transfer
        self.assertIsNone(check_transfer([SENDER, ADDR_A, 16777215], SENDER))

    def test_amount_above_the_ceiling_is_rejected(self):
        from consensus.tx_checks import check_transfer
        error = check_transfer([SENDER, ADDR_A, 16777216], SENDER)
        self.assertIn("at most 16777215", str(error))

    def test_wallet_client_uses_the_same_ceiling(self):
        import wallet
        import tau_defs
        self.assertEqual(wallet.MAX_TAU_TRANSFER_AMOUNT, tau_defs.MAX_TRANSFER_VALUE)
        with self.assertRaises(ValueError):
            wallet._validate_transfer_amount(tau_defs.MAX_TRANSFER_VALUE + 1)

    def test_wallet_client_refuses_an_amount_the_node_refuses(self):
        import wallet
        from consensus.tx_checks import check_transfer
        for amount in (-1, 0, wallet.MAX_TAU_TRANSFER_AMOUNT + 1):
            with self.subTest(amount=amount):
                self.assertIn("amount must be positive",
                              check_transfer([SENDER, ADDR_A, amount], SENDER))
                with self.assertRaisesRegex(ValueError, "between 1 and 16777215"):
                    wallet._validate_transfer_amount(amount)
        for amount in (1, wallet.MAX_TAU_TRANSFER_AMOUNT):
            with self.subTest(amount=amount):
                self.assertIsNone(check_transfer([SENDER, ADDR_A, amount], SENDER))
                wallet._validate_transfer_amount(amount)
