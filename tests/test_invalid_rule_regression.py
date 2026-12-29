
import os
import sys
import json
import unittest
from unittest.mock import MagicMock, patch
import importlib

# Add project root to path
sys.path.append(os.getcwd())

import tau_manager
from bls_keys import SK_ALICE, pubkey_hex, sign_payload

import commands.sendtx


class TestInvalidRuleRegression(unittest.TestCase):
    def setUp(self):
        # Drive the op-"0" isolated-subprocess validation path: engine ready,
        # not in test mode. (Rule validation runs only via that killable
        # subprocess -- there is no in-process live fallback.)
        tau_manager.tau_process = MagicMock()
        tau_manager.tau_process_ready.set()
        tau_manager.tau_ready.set()
        tau_manager.tau_test_mode = False

    def tearDown(self):
        # Don't leak the global readiness events into other tests.
        tau_manager.tau_ready.clear()
        tau_manager.tau_process_ready.clear()
        # This test reloads commands.sendtx while sys.modules holds mocks for
        # chain_state/db/py_ecc. patch.dict restores sys.modules on exit, but
        # the already-reloaded module object keeps its bound MOCK references
        # forever, so every later test that drives the real sendtx path saw a
        # MagicMock chain_state (its balance check then raised TypeError).
        # Reload once more, now against the real modules, to rebind them.
        importlib.reload(commands.sendtx)

    def test_sendtx_with_invalid_rule_fails(self):
        # Mock dependencies that would otherwise trigger DB/Network/crypto work.
        with patch.dict(sys.modules, {
            'chain_state': MagicMock(),
            'network': MagicMock(),
            'network.bus': MagicMock(),
            'db': MagicMock(),
            'py_ecc': MagicMock(),
            'py_ecc.bls': MagicMock()
        }):
            # Re-import commands.sendtx so it binds the MOCKED modules.
            import commands.sendtx
            importlib.reload(commands.sendtx)

            genesis_hash = b"\x33" * 32
            sys.modules['chain_state'].get_genesis_hash_bytes.return_value = genesis_hash
            with patch.dict('os.environ', {'TAU_FORCE_TEST': '0'}):
                payload = sign_payload({
                    "sender_pubkey": pubkey_hex(SK_ALICE),
                    "sequence_number": 0,
                    "expiration_time": 9999999999,
                    "expire_at_height": 5000,
                    "operations": {
                        "0": "always ( o12[t]:bv[24] = i1[t]:bv[24] )."
                    },
                    "fee_limit": "0",
                }, SK_ALICE, genesis_hash)

                # Run alone, admission reads the tip height from this mocked db.
                sys.modules['db'].get_canonical_head_block.return_value = None
                sys.modules['chain_state'].get_committed_sequence_number.return_value = 0
                sys.modules['db'].get_pending_sequence.return_value = None
                sys.modules['chain_state'].get_committed_rules_state.return_value = None

                import tau_native
                # The isolated compile reports the rule as invalid (non-None
                # error string) -> queue_transaction returns TX_REJECTED.
                with patch('commands.sendtx.validate_bls_pubkey', return_value=None), \
                     patch.object(
                         tau_native,
                         'compile_revisions_isolated_subprocess',
                         return_value="(Error) Syntax Error",
                     ):
                    result = commands.sendtx.queue_transaction(
                        json.dumps(payload), propagate=False
                    )

                    print(f"Result: {result}")
                    self.assertFalse(result["ok"])
                    self.assertEqual(result["code"], "TX_REJECTED")
                    self.assertIn("Transaction rejected by Tau", result["message"])


if __name__ == '__main__':
    unittest.main()
