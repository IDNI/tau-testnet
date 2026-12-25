
import unittest
from unittest.mock import MagicMock, patch
import json
import builtins
import sys
import os
import re

sys.path.append(os.getcwd())
import tau_defs
import wallet
from py_ecc.bls import G2Basic as RealG2Basic

# The keys of private keys 1 (the sender in setUp) and 2.
SENDER = RealG2Basic.SkToPk(1).hex()
RECIPIENT = RealG2Basic.SkToPk(2).hex()
BAD_FORM = "Invalid 'to' address: must be a 96-character hex BLS12-381 public key."
BAD_KEY = "Invalid 'to' address: not a valid BLS12-381 public key."

class TestWalletConsole(unittest.TestCase):
    def setUp(self):
        # Mock basics
        self.mock_args = MagicMock()
        self.mock_args.host = "localhost"
        self.mock_args.port = 65432
        self.mock_args.fee = 100
        self.mock_args.expiry = 10
        # What the parser defaults it to; a MagicMock would int() to 1.
        self.mock_args.expire_in_blocks = tau_defs.DEFAULT_TX_EXPIRY_BLOCKS
        
        # Valid key for signing
        # Int: 1
        self.priv_int = 1
        self.priv_hex = "00"*31 + "01"
        self.mock_args.privkey = self.priv_hex
        self.sender_pk = "a491..." # checking logic doesn't require actual PK unless we validate sig

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign')
    def test_cmd_send_with_custom_inputs(self, mock_sign, mock_rpc):
        # Setup specific args for this test
        self.mock_args.to = None
        self.mock_args.amount = None
        self.mock_args.rule = None
        self.mock_args.transfer = None
        self.mock_args.operation = ["100:test_val", "200:test_val_2"]
        self.mock_args.operations_json = None
        
        mock_rpc.return_value = "SUCCESS" # Mock sequence fetch and send result
        # Note: rpc_command is called twice: getsequence, then sendtx
        # We need to handle that.
        
        def rpc_side_effect(cmd, host, port):
            if "getsequence" in cmd:
                # tip_height rides along with the sequence; the wallet needs it
                # to set expire_at_height and refuses to send without one.
                return ('{"status":"ok","command":"getsequence","data":'
                        '{"address":"x","sequence_number":5,"tip_height":7}}')
            if "sendtx" in cmd:
                return '{"status":"ok","command":"sendtx","data":{"message":"Transaction queued.","tx_hash":"txid"}}'
            return '{"status":"error","command":"","error":{"code":"UNKNOWN_COMMAND","message":"Unknown"}}'
        
        mock_rpc.side_effect = rpc_side_effect
        mock_sign.return_value = b"\x00"*96 # Mock signature
        
        # Capture print output to verify payload logging
        with patch('builtins.print') as mock_print:
            wallet.cmd_send(self.mock_args)
            
            # Verify rpc called with correct payload
            # The second call to rpc_command is the sendtx one
            self.assertEqual(mock_rpc.call_count, 2)
            
            # Get variable args from second call
            call_args = mock_rpc.call_args_list[1]
            cmd_sent = call_args[0][0] # first arg is cmd string "sendtx '{...}'\r\n"
            
            # Extract JSON
            # Format: sendtx '{JSON}'\r\n
            # Remove "sendtx '" offset 8 (7 for "sendtx " + 1 for "'")
            # And remove trailing "'\r\n"
            start_idx = cmd_sent.find("'{") + 1
            end_idx = cmd_sent.rfind("}'") + 1
            if start_idx == 0 or end_idx == 0:
                 # Fallback/Debug
                 print(f"DEBUG: cmd_sent={cmd_sent}")
                 json_part = cmd_sent[8:-3] # rough guess: sendtx '...'\r\n
            else:
                 json_part = cmd_sent[start_idx:end_idx]
            
            data = json.loads(json_part)
            
            ops = data["operations"]
            self.assertIn("100", ops)
            self.assertEqual(ops["100"], "test_val")
            self.assertIn("200", ops)
            self.assertEqual(ops["200"], "test_val_2")
            self.assertEqual(data["sequence_number"], 5)
            # Counted from the tip the node reported, not from nothing.
            self.assertEqual(data["expire_at_height"],
                             7 + 1 + tau_defs.DEFAULT_TX_EXPIRY_BLOCKS)

    def _send_with_expire_in(self, mock_rpc, expire_in_blocks):
        self.mock_args.to = None
        self.mock_args.amount = None
        self.mock_args.rule = None
        self.mock_args.transfer = None
        self.mock_args.operation = ["100:x"]
        self.mock_args.operations_json = None
        self.mock_args.expire_in_blocks = expire_in_blocks

        def rpc_side_effect(cmd, host, port):
            if "getsequence" in cmd:
                return ('{"status":"ok","command":"getsequence","data":'
                        '{"address":"x","sequence_number":5,"tip_height":7}}')
            return '{"status":"ok","command":"sendtx","data":{"tx_hash":"txid"}}'

        mock_rpc.side_effect = rpc_side_effect
        with patch('builtins.print'):
            wallet.cmd_send(self.mock_args)
        return [c[0][0] for c in mock_rpc.call_args_list]

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_expire_in_one_leaves_the_next_block(self, _sign, mock_rpc):
        """Admission refuses expire_at_height <= tip + 1: one block is the
        smallest window, and it must still be a block the tx can land in."""
        sent = self._send_with_expire_in(mock_rpc, 1)
        sendtx = sent[1]
        data = json.loads(sendtx[sendtx.find("'{") + 1:sendtx.rfind("}'") + 1])
        self.assertEqual(data["expire_at_height"], 7 + 1 + 1)

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_expire_in_zero_is_refused_not_defaulted(self, _sign, mock_rpc):
        sent = self._send_with_expire_in(mock_rpc, 0)
        self.assertFalse(any("sendtx" in c for c in sent))

    def _send_transfer(self, mock_rpc, amount=None, transfer=None, to=RECIPIENT,
                       operations_json=None):
        self.mock_args.to = to if amount is not None else None
        self.mock_args.amount = amount
        self.mock_args.rule = None
        self.mock_args.transfer = transfer
        self.mock_args.operation = None
        self.mock_args.operations_json = operations_json

        def rpc_side_effect(cmd, host, port):
            if "getsequence" in cmd:
                return ('{"status":"ok","command":"getsequence","data":'
                        '{"address":"x","sequence_number":5,"tip_height":7}}')
            return '{"status":"ok","command":"sendtx","data":{"tx_hash":"txid"}}'

        mock_rpc.side_effect = rpc_side_effect
        with patch('builtins.print'):
            wallet.cmd_send(self.mock_args)
        return [c[0][0] for c in mock_rpc.call_args_list]

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_amount_zero_is_refused_before_the_sign(self, mock_sign, mock_rpc):
        for kwargs in ({"amount": 0}, {"transfer": [RECIPIENT + ":0"]}):
            with self.subTest(**kwargs):
                mock_rpc.reset_mock()
                with self.assertRaises(ValueError):
                    self._send_transfer(mock_rpc, **kwargs)
                mock_sign.assert_not_called()
                self.assertFalse(
                    any("sendtx" in c[0][0] for c in mock_rpc.call_args_list))

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_transfer_out_of_range_shows_the_range(self, mock_sign, mock_rpc):
        for amount in ("0", str(tau_defs.MAX_TRANSFER_VALUE + 1)):
            with self.subTest(amount=amount):
                with self.assertRaisesRegex(ValueError, "Amount must be between 1 and"):
                    self._send_transfer(mock_rpc, transfer=[RECIPIENT + ":" + amount])
                mock_sign.assert_not_called()

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_transfer_with_no_separator_shows_the_format(self, mock_sign, mock_rpc):
        transfer = RECIPIENT
        with self.assertRaisesRegex(
                ValueError,
                re.escape(f"Invalid transfer format '{transfer}'. Use 'to_address:amount'")):
            self._send_transfer(mock_rpc, transfer=[transfer])
        mock_sign.assert_not_called()

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_transfer_amount_that_is_no_whole_number_shows_the_amount(self, mock_sign, mock_rpc):
        for amount in ("abc", "", "1.5", "1e3"):
            transfer = RECIPIENT + ":" + amount
            with self.subTest(amount=amount):
                with self.assertRaisesRegex(
                        ValueError,
                        re.escape(f"Amount '{amount}' in transfer '{transfer}' is not a whole number.")):
                    self._send_transfer(mock_rpc, transfer=[transfer])
                mock_sign.assert_not_called()

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_amount_one_is_sent(self, mock_sign, mock_rpc):
        for kwargs in ({"amount": 1}, {"transfer": [RECIPIENT + ":1"]}):
            with self.subTest(**kwargs):
                mock_rpc.reset_mock()
                sendtx = self._send_transfer(mock_rpc, **kwargs)[1]
                data = json.loads(sendtx[sendtx.find("'{") + 1:sendtx.rfind("}'") + 1])
                self.assertEqual(data["operations"]["1"][0][2], "1")

    def _send_to(self, mock_rpc, form, to):
        if form == "to":
            return self._send_transfer(mock_rpc, amount=5, to=to)
        if form == "transfer":
            return self._send_transfer(mock_rpc, transfer=[to + ":5"])
        ops = json.dumps({"1": [[SENDER, to, "5"]]})
        return self._send_transfer(mock_rpc, operations_json=ops)

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_bad_recipient_is_refused_with_the_node_text(self, mock_sign, mock_rpc):
        cases = (
            (RECIPIENT[:40], BAD_FORM),
            ("z" * 96, BAD_FORM),
            ("b" * 96, BAD_KEY),
            ("c0" + "00" * 47, BAD_KEY),
            (SENDER, "'to' address is the sender"),
            (SENDER.upper(), "'to' address is the sender"),
        )
        for form in ("to", "transfer", "operations_json"):
            for to, error in cases:
                with self.subTest(form=form, to=to):
                    mock_rpc.reset_mock()
                    with self.assertRaisesRegex(ValueError, "^" + re.escape(error) + "$"):
                        self._send_to(mock_rpc, form, to)
                    mock_sign.assert_not_called()
                    self.assertFalse(
                        any("sendtx" in c[0][0] for c in mock_rpc.call_args_list))

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_transfer_value_that_is_no_list_is_refused(self, mock_sign, mock_rpc):
        for transfers in ({"a": 1}, "x", 0, False):
            with self.subTest(transfers=transfers):
                mock_rpc.reset_mock()
                with self.assertRaisesRegex(
                        ValueError, "^" + re.escape("transfers (key '1') must be a list") + "$"):
                    self._send_transfer(mock_rpc, operations_json=json.dumps({"1": transfers}))
                mock_sign.assert_not_called()
                self.assertFalse(
                    any("sendtx" in c[0][0] for c in mock_rpc.call_args_list))

    @patch('wallet.rpc_command')
    @patch('wallet.G2Basic.Sign', return_value=b"\x00" * 96)
    def test_valid_recipient_is_sent(self, mock_sign, mock_rpc):
        for form in ("to", "transfer", "operations_json"):
            for to in (RECIPIENT, RECIPIENT.upper()):
                with self.subTest(form=form, to=to):
                    mock_rpc.reset_mock()
                    sendtx = self._send_to(mock_rpc, form, to)[1]
                    data = json.loads(sendtx[sendtx.find("'{") + 1:sendtx.rfind("}'") + 1])
                    self.assertEqual(data["operations"]["1"][0][1], to)


if __name__ == '__main__':
    unittest.main()
