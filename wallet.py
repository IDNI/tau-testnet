#!/usr/bin/env python3
"""
Simple console wallet for Tau Testnet Alpha.

Features:
- Generate a new BLS keypair
- Send signed transactions
- Query account balance
- List the queued transactions of an account
"""

import argparse
import json
import time
import secrets
import hashlib
import sys
from py_ecc.bls import G2Basic
from py_ecc.optimized_bls12_381 import curve_order
from commands.sendtx import _get_signing_message_bytes
from consensus.tx_checks import _HEX_DIGITS
from tau_testnet_cli import rpc
from tau_testnet_cli.pubkey import normalize_typed_pubkey

# Matches the genesis consensus fee rule (o9); keep in sync with the
# network's active fee rule. See README: Transaction Fees.
DEFAULT_FEE_LIMIT = 10
import config
import tau_defs


def rpc_command(cmd_str, host, port):
    """Send one command and return the server's full response.

    Delegates to the CLI's RPC client, which sends, half-closes the write side
    and then reads until the server closes. The single ``recv(65536)`` this
    replaced truncated any larger response mid-payload — a `getgovernance` with
    a few scheduled proposals, or a `history` on a busy account, came back as
    unparseable JSON (issue #24).
    """
    return rpc.send_command(cmd_str, host, port)


# The shipped rules type i1/i2 as bv[24]; the node enforces the same ceiling at
# admission. Checking here too just fails faster and with a clearer message.
MAX_TAU_TRANSFER_AMOUNT = tau_defs.MAX_TRANSFER_VALUE


def _validate_transfer_amount(amount: int) -> None:
    # The range of consensus.tx_checks.check_transfer, so the node accepts it.
    if not 1 <= amount <= MAX_TAU_TRANSFER_AMOUNT:
        raise ValueError(
            f"Amount must be between 1 and {MAX_TAU_TRANSFER_AMOUNT} "
            f"(bv[{tau_defs.TRANSFER_VALUE_BV_WIDTH}])."
        )


def _normalize_sk_material(sk) -> tuple[int, bytes]:
    """
    Normalize py_ecc KeyGen output to (int, 32-byte big-endian bytes).
    Some py_ecc versions return int, others may return bytes-like values.
    """
    if isinstance(sk, int):
        if sk < 0 or sk >= (1 << 256):
            raise ValueError("Generated private key integer is out of 32-byte range.")
        sk_int = sk
        return sk_int, sk_int.to_bytes(32, "big")

    if isinstance(sk, (bytes, bytearray)):
        raw = bytes(sk)
        if len(raw) > 32:
            raise ValueError(f"Generated private key length too large: {len(raw)} bytes.")
        sk_int = int.from_bytes(raw, "big")
        return sk_int, sk_int.to_bytes(32, "big")

    raise TypeError(f"Unsupported private key material type: {type(sk).__name__}")


def _parse_privkey(sk_str: str) -> bytes:
    """
    Parse a private key string in decimal or hex format into raw private key bytes (32 bytes).
    Accepts:
      - Hex string of exactly 64 hex digits, with or without '0x' prefix.
      - Decimal integer string.
    The key must be from 1 to the BLS12-381 curve order minus 1.
    """
    s = sk_str.strip()
    # Hex if '0x' prefix or contains hex letters
    if s.lower().startswith('0x') or any(c in s for c in 'abcdefABCDEF'):
        h = s[2:] if s.lower().startswith('0x') else s
        raw = bytes.fromhex(h)
        if len(raw) != 32:
            raise ValueError(f"Invalid private key length: {len(raw)} bytes, expected 32.")
        n = int.from_bytes(raw, 'big')
    else:
        n = int(s, 10)
    # py_ecc refuses any other key with an exception that is not a ValueError.
    if not 0 < n < curve_order:
        raise ValueError("Private key must be between 1 and the BLS12-381 curve order minus 1.")
    return n.to_bytes(32, 'big')


def cmd_new(args):
    ikm = secrets.token_bytes(32)
    sk_int, sk_bytes = _normalize_sk_material(G2Basic.KeyGen(ikm))
    pk = G2Basic.SkToPk(sk_int)
    print(f"Private Key (int): {sk_int}")
    print(f"Private Key (hex): {sk_bytes.hex()}")
    print(f"Public Key (hex): {pk.hex()}")


def get_address(args):
    if getattr(args, 'privkey', None):
        raw_bytes = _parse_privkey(args.privkey)
        # Convert bytes to integer (the actual private key)
        private_key_int = int.from_bytes(raw_bytes, 'big')
        return G2Basic.SkToPk(private_key_int).hex()
    if args.address is None:
        raise ValueError("--privkey or --address must not be empty.")
    # The node keeps a balance under the key as sent, so the case stays.
    address = args.address.strip()
    if len(address) != 96 or not set(address) <= _HEX_DIGITS:
        raise ValueError(f"--address must be a public key of 96 hex digits, got {args.address!r}")
    return address


def _print_answer(resp, command):
    """Print the node answer. Exit with code 1 when it is not an ok envelope."""
    resp = resp.strip()
    print(resp)
    status = rpc.answer_status(resp)
    if status == "ok":
        return
    if status == "error":
        print(f"Error: node answered {command} with an error.", file=sys.stderr)
    else:
        print(f"Error: node gave no readable answer to {command}.", file=sys.stderr)
    sys.exit(1)


def cmd_balance(args):
    addr = get_address(args)
    _print_answer(rpc_command(f"getbalance {addr}\r\n", args.host, args.port), "getbalance")


def cmd_history(args):
    addr = get_address(args)
    _print_answer(rpc_command(f"history {addr}\r\n", args.host, args.port), "history")


def cmd_createblock(args):
    _print_answer(rpc_command("createblock\r\n", args.host, args.port), "createblock")


def cmd_gettaustate(args):
    _print_answer(rpc_command("gettaustate\r\n", args.host, args.port), "gettaustate")


def cmd_send(args):
    raw_bytes = _parse_privkey(args.privkey)
    # Convert bytes to integer (the actual private key)
    private_key_int = int.from_bytes(raw_bytes, 'big')
    sender_pk = G2Basic.SkToPk(private_key_int).hex()

    # Transfers (operation "1") come before any node call.
    transfers = []

    # Backwards compatibility: if --to and --amount are provided, use them
    if hasattr(args, 'to') and hasattr(args, 'amount') and args.to and args.amount is not None:
        _validate_transfer_amount(args.amount)
        to_addr = normalize_typed_pubkey(args.to, "--to")
        transfers.append([sender_pk, to_addr, str(args.amount)])
        print(f"Adding transfer: {args.amount} to {to_addr}")

    # Add transfers from --transfer arguments
    if hasattr(args, 'transfer') and args.transfer:
        for transfer_str in args.transfer:
            # Parse transfer string in format "to_address:amount"
            to_addr, separator, amount_str = transfer_str.partition(':')
            if not separator:
                raise ValueError(f"Invalid transfer format '{transfer_str}'. Use 'to_address:amount'")
            try:
                amount = int(amount_str)
            except ValueError as e:
                raise ValueError(
                    f"Amount '{amount_str}' in transfer '{transfer_str}' is not a whole number."
                ) from e
            _validate_transfer_amount(amount)
            to_addr = normalize_typed_pubkey(to_addr, "--transfer to_address")
            transfers.append([sender_pk, to_addr, str(amount)])
            print(f"Adding transfer: {amount} to {to_addr}")

    # Get the current sequence number from the server
    seq_resp = rpc_command(f"getsequence {sender_pk}\r\n", args.host, args.port).strip()
    seq = None
    try:
        parsed = json.loads(seq_resp)
        if isinstance(parsed, dict) and parsed.get("status") == "ok":
            data = parsed.get("data")
            if isinstance(data, dict):
                seq = data.get("sequence_number")
    except (ValueError, TypeError):
        pass
    # No other answer gives the sequence. The node refuses a guessed one.
    if not isinstance(seq, int) or isinstance(seq, bool):
        print(f"Error: node gave no sequence number: {seq_resp}", file=sys.stderr)
        sys.exit(1)
    expiration = int(time.time()) + args.expiry

    # The height deadline, counted from the tip that came back with the
    # sequence. A node too old to report one leaves tip 0, and the transaction
    # is refused rather than sent with a deadline measured from nothing.
    tip_height = None
    try:
        if isinstance(parsed, dict):
            candidate = (parsed.get("data") or {}).get("tip_height")
            if isinstance(candidate, int) and not isinstance(candidate, bool):
                tip_height = candidate
    except (AttributeError, TypeError):
        tip_height = None
    if tip_height is None:
        print("Error: node did not report tip_height; cannot set expire_at_height.",
              file=sys.stderr)
        sys.exit(1)
    # Counted from the next height: admission refuses expire_at_height <=
    # tip + 1, so --expire-in-blocks N is the number of blocks the transaction
    # can land in, and 1 still leaves it the next one.
    expire_in = getattr(args, "expire_in_blocks", None)
    expire_in = tau_defs.DEFAULT_TX_EXPIRY_BLOCKS if expire_in is None else int(expire_in)
    if expire_in < 1:
        print(f"Error: --expire-in-blocks must be at least 1, got {expire_in}.",
              file=sys.stderr)
        sys.exit(1)
    expire_at_height = tip_height + 1 + expire_in
    
    # Build operations dictionary
    operations = {}
    
    # Handle rule (operation "0")
    if hasattr(args, 'rule') and args.rule:
        operations["0"] = args.rule
        print(f"Adding rule: {args.rule}")
    
    if transfers:
        operations["1"] = transfers
    
    # Handle custom operations
    if hasattr(args, 'operation') and args.operation:
        for op_str in args.operation:
            try:
                # Parse operation string in format "op_number:data"
                op_num, op_data = op_str.split(':', 1)
                op_num = op_num.strip()
                op_data = op_data.strip()
                
                # Validate operation number
                if not op_num.isdigit():
                    raise ValueError(f"Operation number must be a digit, got '{op_num}'")
                # Streams 0-12 are reserved (0=rules, 1=transfers, 2=balance,
                # 3/4=from/to pubkeys, 5=timestamp, 6-11=consensus ABI, 12=sender
                # pubkey). User custom inputs must use keys >= 13; the node rejects
                # any user_tx operation key in 2-11 at admission.
                if int(op_num) < 13:
                    raise ValueError(
                        f"Custom operation key must be >= 13 (streams 0-12 are reserved), got '{op_num}'"
                    )

                operations[op_num] = op_data
                print(f"Adding custom operation {op_num}: {op_data}")
            except ValueError as e:
                raise ValueError(f"Invalid operation format '{op_str}'. Use 'op_number:data'") from e
    
    # Handle raw JSON operations (overrides other operation settings)
    if hasattr(args, 'operations_json') and args.operations_json:
        try:
            operations = json.loads(args.operations_json)
            print(f"Using raw JSON operations: {operations}")
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in --operations-json: {e}") from e
    
    # Ensure we have at least one operation
    if not operations:
        raise ValueError("No operations specified. Use --to/--amount, --rule, --transfer, --operation, or --operations-json")
    
    payload = {
        "sender_pubkey": sender_pk,
        "sequence_number": seq,
        "expiration_time": expiration,
        "expire_at_height": expire_at_height,
        "operations": operations,
        "fee_limit": str(args.fee),
    }
    
    print(f"Transaction payload: {json.dumps(payload, indent=2)}")
    
    msg_bytes = _get_signing_message_bytes(payload)
    sig = G2Basic.Sign(private_key_int, hashlib.sha256(msg_bytes).digest())
    payload["signature"] = sig.hex()
    blob = json.dumps(payload, separators=(",", ":"))
    cmd = f"sendtx '{blob}'\r\n"
    resp = rpc_command(cmd, args.host, args.port).strip()
    print(resp)
    outcome = rpc.tx_outcome(resp)
    if outcome == rpc.TX_REFUSED:
        print("Error: node refused the transaction.", file=sys.stderr)
        sys.exit(1)
    if outcome == rpc.TX_UNKNOWN:
        print("Error: node gave no readable answer to sendtx, "
              "so the outcome of the transaction is unknown.", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(prog="wallet", description="Tau Testnet Alpha Console Wallet")
    # Common options allowed after the subcommand as well
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--host", default=config.HOST, help="Node host")
    common.add_argument("--port", type=int, default=config.PORT, help="Node port")

    sub = parser.add_subparsers(dest="command", required=True)
    p_new = sub.add_parser("new", help="Generate new BLS keypair", parents=[common])
    p_new.set_defaults(func=cmd_new)
    p_bal = sub.add_parser("balance", help="Query account balance", parents=[common])
    gb = p_bal.add_mutually_exclusive_group(required=True)
    gb.add_argument("--privkey", "-k", help="Private key (hex or decimal)")
    gb.add_argument("--address", "-a", help="Public key hex")
    p_bal.set_defaults(func=cmd_balance)
    p_hist = sub.add_parser("history", help="List the queued (mempool) transactions of an account", parents=[common])
    gh = p_hist.add_mutually_exclusive_group(required=True)
    gh.add_argument("--privkey", "-k", help="Private key (hex or decimal)")
    gh.add_argument("--address", "-a", help="Public key hex")
    p_hist.set_defaults(func=cmd_history)
    p_send = sub.add_parser("send", help="Send a transaction", parents=[common])
    p_send.add_argument("--privkey", "-k", required=True, help="Private key (hex or decimal)")
    
    # Simple transfer options (backwards compatibility)
    p_send.add_argument("--to", "-t", help="Recipient public key hex (for simple transfers)")
    p_send.add_argument("--amount", "-m", type=int, help="Amount to send (for simple transfers)")
    
    # Multi-operation options
    p_send.add_argument("--rule", "-r", help="Rule to add as operation 0 (e.g., 'always ( o12[t]:bv[24] = i1[t]:bv[24] ).')")
    p_send.add_argument("--transfer", action="append", help="Transfer in format 'to_address:amount' (can be used multiple times)")
    p_send.add_argument("--operation", "-o", action="append", help="Custom operation in format 'op_number:data' (can be used multiple times)")
    p_send.add_argument("--operations-json", help="Raw JSON operations object (overrides other operation options)")
    
    # Transaction metadata
    p_send.add_argument("--fee", "-f", default=DEFAULT_FEE_LIMIT, type=int, help="Fee limit (cap on the total fee charged)")
    p_send.add_argument("--expiry", "-e", default=3600, type=int, help="Expiration seconds from now")
    p_send.add_argument("--expire-in-blocks", default=tau_defs.DEFAULT_TX_EXPIRY_BLOCKS,
                        type=int, dest="expire_in_blocks",
                        help="Blocks the transaction may land in, counted from the next one")
    p_send.set_defaults(func=cmd_send)
    
    # Create block command
    p_createblock = sub.add_parser("createblock", help="Create a new block from mempool", parents=[common])
    p_createblock.set_defaults(func=cmd_createblock)

    p_taustate = sub.add_parser("gettaustate", help="Get current Tau state formula", parents=[common])
    p_taustate.set_defaults(func=cmd_gettaustate)
    
    args = parser.parse_args()
    try:
        args.func(args)
    except (ValueError, rpc.RpcError) as exc:
        # A ValueError of `new` comes from the key library, not from the input.
        if args.func is cmd_new:
            raise
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
