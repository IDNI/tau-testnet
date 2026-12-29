"""Transaction builders, BLS signing, and submission for the Tau Testnet CLI.

Signs with ``consensus.tx_signing.signing_digest``, the function that the node
uses to verify. The genesis hash of the network comes from ``getnetwork``.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Mapping

from py_ecc.bls import G2Basic

import tau_defs
from consensus.tx_signing import genesis_hash_from_hex, genesis_hash_from_network, signing_digest
from wallet import _parse_privkey

from tau_testnet_cli import rpc as rpc_mod


MAX_TAU_TRANSFER_AMOUNT = tau_defs.MAX_TRANSFER_VALUE
DEFAULT_EXPIRY_SECONDS = 600


def _check_expire_at_height(expire_at_height: Any) -> int:
    """Every builder takes one. A transaction without it is refused at
    admission, so building one that cannot be sent helps nobody."""
    if not isinstance(expire_at_height, int) or isinstance(expire_at_height, bool):
        raise ValueError("expire_at_height must be an integer block height")
    if expire_at_height < 1:
        raise ValueError("expire_at_height must be a positive block height")
    return expire_at_height


# --------------------------------------------------------------------------- #
# Validation helpers
# --------------------------------------------------------------------------- #


def validate_transfer_amount(amount: int) -> None:
    # The range of consensus.tx_checks.check_transfer, so the node accepts it.
    if not 1 <= amount <= MAX_TAU_TRANSFER_AMOUNT:
        raise ValueError(
            f"transfer amount must be in [1, {MAX_TAU_TRANSFER_AMOUNT}], got {amount}"
        )


def parse_transfer_flag(flag_value: str) -> tuple[str, int]:
    """Parse a ``--transfer pubkey:amount`` argument."""
    if ":" not in flag_value:
        raise ValueError(
            f"--transfer expects 'pubkey:amount', got {flag_value!r}"
        )
    addr, amount_str = flag_value.split(":", 1)
    addr = addr.strip()
    amount_str = amount_str.strip()
    try:
        amount = int(amount_str)
    except ValueError as exc:
        raise ValueError(
            f"--transfer amount must be an integer, got {amount_str!r}"
        ) from exc
    if not addr:
        raise ValueError("--transfer 'pubkey' part is empty")
    return addr, amount


# --------------------------------------------------------------------------- #
# Payload builders
# --------------------------------------------------------------------------- #


def build_user_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    operations: Mapping[str, Any],
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='user_tx'`` payload (without signature)."""
    if not operations:
        raise ValueError("transaction must contain at least one operation")
    return {
        "tx_type": "user_tx",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "operations": dict(operations),
        "fee_limit": str(fee_limit),
    }


def build_consensus_rule_update_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    rule_revisions: list[str],
    activate_at_height: int,
    host_contract_patch: dict | None = None,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='consensus_rule_update'`` payload (without signature)."""
    if not isinstance(rule_revisions, list) or not all(
        isinstance(r, str) for r in rule_revisions
    ):
        raise ValueError("rule_revisions must be a list of strings")
    if not isinstance(activate_at_height, int) or activate_at_height < 1:
        raise ValueError("activate_at_height must be a positive integer")

    payload: dict[str, Any] = {
        "tx_type": "consensus_rule_update",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "rule_revisions": list(rule_revisions),
        "activate_at_height": activate_at_height,
    }
    if host_contract_patch is not None:
        payload["host_contract_patch"] = host_contract_patch
    return payload


def build_consensus_rule_vote_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    update_id: str,
    approve: bool = True,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='consensus_rule_vote'`` payload (without signature).

    ``approve`` is hard-coded ``True`` by the CLI surface — ``approve=False`` is
    rejected by ``consensus.admission`` server-side.
    """
    return {
        "tx_type": "consensus_rule_vote",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "update_id": update_id,
        "approve": approve,
    }


# --------------------------------------------------------------------------- #
# Signing & submission
# --------------------------------------------------------------------------- #


def _coerce_sk_int(private_key: int | str | bytes) -> int:
    if isinstance(private_key, int):
        if private_key < 0 or private_key >= 1 << 256:
            raise ValueError("private key int out of 32-byte range")
        return private_key
    if isinstance(private_key, (bytes, bytearray)):
        raw = bytes(private_key)
        if len(raw) != 32:
            raise ValueError(f"private key bytes must be 32 long, got {len(raw)}")
        return int.from_bytes(raw, "big")
    if isinstance(private_key, str):
        raw = _parse_privkey(private_key)
        return int.from_bytes(raw, "big")
    raise TypeError(f"unsupported private_key type: {type(private_key).__name__}")


def sign_tx(payload: dict, private_key: int | str | bytes, genesis_hash: bytes) -> dict:
    """Compute the BLS signature for the network of ``genesis_hash`` and store it under ``signature`` (hex).

    Returns the same ``payload`` dict (mutated).
    """
    sk_int = _coerce_sk_int(private_key)
    sig = G2Basic.Sign(sk_int, signing_digest(payload, genesis_hash))
    payload["signature"] = sig.hex()
    return payload


def get_genesis_hash(
    *,
    host: str,
    port: int,
    timeout: float = rpc_mod.DEFAULT_TIMEOUT,
) -> bytes:
    """The genesis hash that the node signs against, from ``getnetwork``."""
    response = rpc_mod.send_command("getnetwork", host, port, timeout=timeout)
    try:
        parsed = json.loads(response)
    except (ValueError, TypeError):
        raise RuntimeError(f"unexpected getnetwork response: {response!r}")
    if not isinstance(parsed, dict) or parsed.get("status") != "ok":
        raise RuntimeError(f"node rejected getnetwork: {response!r}")
    try:
        return genesis_hash_from_network(parsed.get("data"))
    except ValueError as exc:
        raise RuntimeError(f"cannot sign for this node: {exc}")


def get_sequence(
    pubkey: str,
    *,
    host: str,
    port: int,
    timeout: float = rpc_mod.DEFAULT_TIMEOUT,
) -> int:
    """Fetch the next sequence number for ``pubkey`` from the node."""
    return get_sequence_and_tip(pubkey, host=host, port=port, timeout=timeout)[0]


#: Characters of a node answer in one error line.
_SHOWN_CHARS = 200

#: A block number is 8 unsigned bytes in the block header.
MAX_BLOCK_NUMBER = (1 << 64) - 1


def _is_u64(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_BLOCK_NUMBER


def _escaped(ch: str) -> str:
    return ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")


def _printable(value) -> str:
    """A node value for one error line: each character that is not printable
    escaped, then cut before the first escape that does not fit whole."""
    pieces, size = [], 0
    for ch in str(value):
        piece = _escaped(ch)
        if size + len(piece) > _SHOWN_CHARS:
            break
        pieces.append(piece)
        size += len(piece)
    return "".join(pieces)


#: The public name of `_printable` for callers outside this module.
printable = _printable


def printable_lines(value) -> str:
    """Node text of many lines, shown whole: each character that is not
    printable escaped, other than the line end and the tab."""
    return "".join(ch if ch in "\n\t" else _escaped(ch) for ch in str(value))


def _ok_answer_data(command: str, response: str) -> dict:
    """The `data` object of an ok answer to `command`, or one RuntimeError line."""
    try:
        parsed = json.loads(response)
    except (ValueError, TypeError):
        raise RuntimeError(f"unexpected {command} response: {response!r:.{_SHOWN_CHARS}}")
    except RecursionError:
        raise RuntimeError(f"unexpected {command} response: the JSON nesting is too deep")
    if not isinstance(parsed, dict):
        raise RuntimeError(f"unexpected {command} response: {response!r:.{_SHOWN_CHARS}}")
    if parsed.get("status") == "error":
        err = parsed.get("error", {}) or {}
        # `json.loads` accepts lists that are too deep for `repr` and `str`.
        try:
            if not isinstance(err, dict):
                raise RuntimeError(
                    f"node rejected {command} with an unreadable error: {err!r:.{_SHOWN_CHARS}}"
                )
            code = _printable(err.get("code", "ERROR"))
            message = _printable(err.get("message", ""))
        except RecursionError:
            raise RuntimeError(
                f"node rejected {command} with an unreadable error: the nesting is too deep"
            )
        raise RuntimeError(f"node rejected {command}: {code} {message}".strip())
    data = parsed.get("data")
    if not isinstance(data, dict):
        raise RuntimeError(f"unexpected {command} response: {response!r:.{_SHOWN_CHARS}}")
    return data


def get_sequence_and_tip(
    pubkey: str,
    *,
    host: str,
    port: int,
    timeout: float = rpc_mod.DEFAULT_TIMEOUT,
) -> tuple[int, int]:
    """The next sequence number for ``pubkey`` and the node's tip height.

    One call, because a transaction needs both: the sequence to order it, and
    the height its ``expire_at_height`` is counted from. A node too old to
    report ``tip_height`` yields 0, and the caller falls back to getblocks.
    """
    response = rpc_mod.send_command(
        f"getsequence {pubkey}", host, port, timeout=timeout
    )
    data = _ok_answer_data("getsequence", response)
    seq = data.get("sequence_number")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise RuntimeError(f"unexpected getsequence response: {response!r:.{_SHOWN_CHARS}}")
    tip = data.get("tip_height")
    if tip is None:
        return seq, 0
    # The node always writes `tip_height` as an int: another value is broken.
    if not _is_u64(tip):
        raise RuntimeError(f"unexpected getsequence response: {response!r:.{_SHOWN_CHARS}}")
    return seq, tip


def get_tip_height(
    *,
    host: str,
    port: int,
    timeout: float = rpc_mod.DEFAULT_TIMEOUT,
) -> int:
    """The node's tip, for a node whose `getsequence` gives no `tip_height`.
    `getblocks 1`, because a bare `getblocks` can outgrow the read ceiling.
    A node that ignores the limit sends every block, and the max still finds the tip."""
    response = rpc_mod.send_command("getblocks 1", host=host, port=port, timeout=timeout)
    data = _ok_answer_data("getblocks", response)
    blocks = data.get("blocks")
    if not isinstance(blocks, list):
        raise RuntimeError("unexpected getblocks response: `blocks` is not a list")
    # A node that ignores the limit sends every row, so one unreadable row
    # can hide the tip.
    tip = 0
    for block in blocks:
        try:
            number = block["header"]["block_number"]
        except (KeyError, TypeError):
            number = None
        if not _is_u64(number):
            raise RuntimeError("unexpected getblocks response: a block has no readable block_number")
        tip = max(tip, number)
    if not blocks:
        total = data.get("total")
        # The node drops rows it cannot decode, so `total` can count more.
        if isinstance(total, int) and not isinstance(total, bool) and total > 0:
            raise RuntimeError(f"unexpected getblocks response: no blocks, but total is {total}")
    return tip


def submit_tx(
    payload: dict,
    *,
    host: str,
    port: int,
    timeout: float = rpc_mod.DEFAULT_TIMEOUT,
) -> str:
    """Send ``sendtx '<payload>'`` to the node and return the raw response."""
    blob = json.dumps(payload, separators=(",", ":"))
    return rpc_mod.send_command(
        f"sendtx '{blob}'", host, port, timeout=timeout
    )


#: Waits in seconds before each retry after ESTIMATE_BUSY: the node runs one
#: estimate at a time, so the slot is often free again soon.
ESTIMATE_BUSY_BACKOFF = (0.5, 1.0, 2.0)


#: Codes that mean the node could not estimate, as opposed to refusing the tx.
ESTIMATE_UNAVAILABLE_CODES = frozenset(
    {"ESTIMATE_BUSY", "ADMISSION_UNAVAILABLE", "ADMISSION_TIMEOUT"}
)


class EstimateRefused(RuntimeError):
    """The node refused the transaction at admission, so it has no fee for it."""


def estimate_fee(
    payload: dict,
    *,
    host: str,
    port: int,
    timeout: float = rpc_mod.DEFAULT_TIMEOUT,
    backoff: tuple = ESTIMATE_BUSY_BACKOFF,
) -> str:
    """The node's fee estimate for a signed draft, from ``checktx estimate``.

    Raises RuntimeError with the node's own code and message when the node
    gives no estimate.
    """
    blob = json.dumps(payload, separators=(",", ":"))
    for delay in (*backoff, None):
        response = rpc_mod.send_command(
            f"checktx estimate '{blob}'", host, port, timeout=timeout
        )
        try:
            parsed = json.loads(response)
        except (ValueError, TypeError):
            raise RuntimeError(f"unexpected checktx response: {response!r}")
        if not isinstance(parsed, dict):
            raise RuntimeError(f"unexpected checktx response: {response!r}")
        if parsed.get("status") == "error":
            err = parsed.get("error", {}) or {}
            if err.get("code") == "ESTIMATE_BUSY" and delay is not None:
                time.sleep(delay)
                continue
            text = f"{err.get('code', 'ERROR')} {err.get('message', '')}".strip()
            if not err.get("code") or err.get("code") in ESTIMATE_UNAVAILABLE_CODES:
                raise RuntimeError(text)
            raise EstimateRefused(text)
        fee = (parsed.get("data") or {}).get("estimated_fee")
        if not isinstance(fee, str) or not fee.isdigit():
            raise RuntimeError(f"no estimated_fee in the checktx response: {response!r}")
        return fee


def build_rule_offer_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    recipient_pubkey: str,
    rule_text: str,
    expire_at_height: int,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='rule_offer'`` payload (without signature)."""
    if not isinstance(recipient_pubkey, str) or len(recipient_pubkey) != 96:
        raise ValueError("recipient_pubkey must be a 96-character hex public key")
    if recipient_pubkey.lower() == (sender_pubkey or "").lower():
        raise ValueError("recipient_pubkey must differ from the sender")
    if not isinstance(rule_text, str) or not rule_text.strip():
        raise ValueError("rule_text must be a non-empty string")
    if not isinstance(expire_at_height, int) or expire_at_height < 1:
        raise ValueError("expire_at_height must be a positive integer")

    return {
        "tx_type": "rule_offer",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "fee_limit": str(fee_limit),
        "recipient_pubkey": recipient_pubkey.lower(),
        "rule_text": rule_text,
        "expire_at_height": expire_at_height,
    }


def build_rule_offer_accept_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    offer_id: str,
    rule_text: str,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='rule_offer_accept'`` payload (without signature).

    ``rule_text`` must be the offered text VERBATIM: the node recomputes the
    offer id from it, so any reformatting makes the accept unapplicable.
    """
    if not isinstance(offer_id, str) or len(offer_id) != 64:
        raise ValueError("offer_id must be a 64-character hex string")
    if not isinstance(rule_text, str) or not rule_text.strip():
        raise ValueError("rule_text must be a non-empty string")

    return {
        "tx_type": "rule_offer_accept",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "offer_id": offer_id.lower(),
        "rule_text": rule_text,
    }


def build_rule_offer_reject_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    offer_id: str,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='rule_offer_reject'`` payload (without signature)."""
    if not isinstance(offer_id, str) or len(offer_id) != 64:
        raise ValueError("offer_id must be a 64-character hex string")

    return {
        "tx_type": "rule_offer_reject",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "offer_id": offer_id.lower(),
    }


# --------------------------------------------------------------------------- #
# Higher-level user-tx assembly (used by `tau-testnet tx send`)
# --------------------------------------------------------------------------- #


def assemble_operations(
    *,
    sender_pubkey: str,
    to: str | None = None,
    amount: int | None = None,
    transfers: list[str] | None = None,
    rule_file: str | Path | None = None,
    operations_json: str | Path | None = None,
) -> dict[str, Any]:
    """Assemble the ``operations`` dict from CLI flags.

    Order of precedence: ``--operations-json`` overrides everything; otherwise
    ``--rule-file``, ``--to/--amount``, and ``--transfer`` are merged into a
    single dict (matches ``wallet.cmd_send`` behaviour).
    """
    if operations_json is not None:
        text = Path(operations_json).read_text(encoding="utf-8")
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"--operations-json file is not valid JSON: {exc}"
            ) from exc
        if not isinstance(obj, dict):
            raise ValueError("--operations-json must contain a JSON object")
        return obj

    operations: dict[str, Any] = {}

    if rule_file is not None:
        rule_text = Path(rule_file).read_text(encoding="utf-8").strip()
        if not rule_text:
            raise ValueError("--rule-file is empty")
        operations["0"] = rule_text

    transfer_list: list[list[str]] = []
    if to is not None or amount is not None:
        if to is None or amount is None:
            raise ValueError("--to and --amount must be supplied together")
        validate_transfer_amount(amount)
        transfer_list.append([sender_pubkey, to.strip(), str(amount)])

    if transfers:
        for raw in transfers:
            addr, amt = parse_transfer_flag(raw)
            validate_transfer_amount(amt)
            transfer_list.append([sender_pubkey, addr, str(amt)])

    if transfer_list:
        operations["1"] = transfer_list

    return operations


def build_and_sign_user_tx(
    *,
    private_key: int | str | bytes,
    sender_pubkey: str,
    sequence_number: int,
    operations: Mapping[str, Any],
    expire_at_height: int,
    genesis_hash: bytes,
    fee_limit: str | int = "0",
    expiry_seconds: int = DEFAULT_EXPIRY_SECONDS,
    now: int | None = None,
) -> dict:
    """One-call helper: build a user_tx, sign it, return the signed payload."""
    if now is None:
        now = int(time.time())
    payload = build_user_tx(
        sender_pubkey=sender_pubkey,
        sequence_number=sequence_number,
        expiration_time=now + int(expiry_seconds),
        expire_at_height=expire_at_height,
        operations=operations,
        fee_limit=fee_limit,
    )
    return sign_tx(payload, private_key, genesis_hash)


def build_approval_request_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    recipient_pubkey: str,
    amount: int,
    expire_at_height: int,
    approvers: dict,
    custom_inputs: dict | None = None,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='approval_request'`` payload (without signature).

    `approvers` maps an approval slot index (18..25) to a 96-hex pubkey, and it
    should name ONLY the approvers this amount actually requires: the declaration
    is what fills approvers' inboxes, so naming extras notifies people whose
    signature the sender's policy never asks for.

    `custom_inputs` (streams >= 26) is sender data the approvers can read -- a
    comment to a partner, or a 2FA code. Anything here is PUBLIC and permanent.
    """
    if not isinstance(recipient_pubkey, str) or len(recipient_pubkey) != 96:
        raise ValueError("recipient_pubkey must be a 96-character hex public key")
    if not isinstance(amount, int) or amount < 1:
        raise ValueError("amount must be a positive integer")
    if not isinstance(expire_at_height, int) or expire_at_height < 1:
        raise ValueError("expire_at_height must be a positive integer")
    if not isinstance(approvers, dict) or not approvers:
        raise ValueError("at least one approver must be declared")

    normalized = {}
    for slot, pubkey in approvers.items():
        try:
            idx = int(slot)
        except (TypeError, ValueError):
            raise ValueError(f"approver slot {slot!r} is not a stream index")
        if not isinstance(pubkey, str) or len(pubkey) != 96:
            raise ValueError(f"approver for slot {idx} must be a 96-hex public key")
        normalized[str(idx)] = pubkey.lower()
    if len(set(normalized.values())) != len(normalized):
        raise ValueError("approvers must be distinct accounts")
    if (sender_pubkey or "").lower() in set(normalized.values()):
        raise ValueError("the sender may not be their own approver")

    customs = {}
    for stream, value in (custom_inputs or {}).items():
        try:
            idx = int(stream)
        except (TypeError, ValueError):
            raise ValueError(f"custom input {stream!r} is not a stream index")
        customs[str(idx)] = str(value)

    return {
        "tx_type": "approval_request",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "fee_limit": str(fee_limit),
        "recipient_pubkey": recipient_pubkey.lower(),
        "amount": amount,
        "expire_at_height": expire_at_height,
        "approvers": normalized,
        "custom_inputs": customs,
    }


def build_rule_change_request_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    kind: int,
    rule_text: str = "",
    offer_id: str = "",
    approvers: dict | None = None,
    fee_limit: str | int = "0",
    part: int = 1,
    chain: int = 0,
    escape_blocks: int | str | None = None,
) -> dict:
    """Construct a ``tx_type='rule_change_request'`` payload (without signature).

    Kinds 1..3 name a policy ``part``; kinds 4 and up name a ``chain``
    (0 = account-wide). Kind 1 and the even kinds from 4 carry the clause in
    ``rule_text``; kind 3 carries the exact offered text and the offer id; the
    revoke kinds carry neither. Zero approvers is valid: a request that targets
    R1 or below may release at the time escape.
    """
    import tau_defs

    if isinstance(kind, bool) or not isinstance(kind, int) \
            or not 1 <= kind <= tau_defs.RULE_CHANGE_KIND_MAX:
        raise ValueError(f"kind must be 1..{tau_defs.RULE_CHANGE_KIND_MAX}")
    has_body = kind in (1, 3) or tau_defs.is_authority_set_kind(kind)
    if has_body and not (isinstance(rule_text, str) and rule_text.strip()):
        raise ValueError("this kind needs a non-empty rule text")
    if not has_body and rule_text:
        raise ValueError("this kind carries no rule text")
    if kind == 3:
        if not isinstance(offer_id, str) or len(offer_id) != 64:
            raise ValueError("offer_id must be a 64-character hex string")
    elif offer_id:
        raise ValueError("this kind carries no offer id")
    if isinstance(part, bool) or not isinstance(part, int) \
            or not 1 <= part <= tau_defs.MAX_POLICY_PARTS:
        raise ValueError(f"part must be 1..{tau_defs.MAX_POLICY_PARTS}")
    if isinstance(chain, bool) or not isinstance(chain, int) \
            or not 0 <= chain <= tau_defs.MAX_POLICY_PARTS:
        raise ValueError(f"chain must be 0..{tau_defs.MAX_POLICY_PARTS}")
    names_part = tau_defs.kind_target(kind)[0] == 0
    if part != 1 and not names_part:
        raise ValueError("this kind carries no part")
    if chain != 0 and names_part:
        raise ValueError("this kind carries no chain")

    normalized = {}
    for slot, pubkey in (approvers or {}).items():
        try:
            idx = int(slot)
        except (TypeError, ValueError):
            raise ValueError(f"approver slot {slot!r} is not a stream index")
        if not isinstance(pubkey, str) or len(pubkey) != 96:
            raise ValueError(f"approver for slot {idx} must be a 96-hex public key")
        normalized[str(idx)] = pubkey.lower()
    if len(set(normalized.values())) != len(normalized):
        raise ValueError("approvers must be distinct accounts")
    if (sender_pubkey or "").lower() in set(normalized.values()):
        raise ValueError("the sender may not be their own approver")

    tx = {
        "tx_type": "rule_change_request",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "kind": kind,
        **({"part": part} if names_part else {"chain": chain}),
        "approvers": normalized,
    }
    if rule_text:
        tx["rule_text"] = rule_text
    if offer_id:
        tx["offer_id"] = offer_id.lower()
    if escape_blocks is not None:
        tx["escape_blocks"] = escape_blocks
    return tx


def build_rule_change_cancel_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    request_id: str,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='rule_change_cancel'`` payload (without signature)."""
    if not isinstance(request_id, str) or len(request_id) != 64:
        raise ValueError("request_id must be a 64-character hex string")
    return {
        "tx_type": "rule_change_cancel",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "request_id": request_id.lower(),
    }


def build_transfer_vote_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    request_id: str,
    approve: bool = True,
    reason: str = "",
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='transfer_vote'`` payload (without signature).

    Feeless, so an approver bot needs no funded account. A decline does not kill
    the request -- it records a refusal to fill one slot, and the transfer still
    goes through if the sender's policy did not need that slot.
    """
    if not isinstance(request_id, str) or len(request_id) != 64:
        raise ValueError("request_id must be a 64-character hex string")
    if not isinstance(approve, bool):
        raise ValueError("approve must be a boolean")
    if not isinstance(reason, str):
        raise ValueError("reason must be a string")

    tx = {
        "tx_type": "transfer_vote",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "request_id": request_id.lower(),
        "approve": approve,
    }
    if reason:
        tx["reason"] = reason
    return tx


def build_retractable_transfer_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    recipient_pubkey: str,
    amount: int,
    release_at_height: int | None = None,
    release_at_time: int | None = None,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='retractable_transfer'`` payload (without signature).

    Exactly one release point. Admission refuses a park that could be mined at or
    after its own release, so the deadline is clamped to it: ``expire_at_height``
    to ``release_at_height``, or ``expiration_time`` below ``release_at_time``.
    """
    if not isinstance(recipient_pubkey, str) or len(recipient_pubkey) != 96:
        raise ValueError("recipient_pubkey must be a 96-character hex public key")
    if not isinstance(amount, int) or isinstance(amount, bool) or amount < 1:
        raise ValueError("amount must be a positive integer")
    if (release_at_height is None) == (release_at_time is None):
        raise ValueError("give exactly one of release_at_height and release_at_time")
    expire_at_height = _check_expire_at_height(expire_at_height)

    tx = {
        "tx_type": "retractable_transfer",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "fee_limit": str(fee_limit),
        "recipient_pubkey": recipient_pubkey.lower(),
        "amount": amount,
    }
    if release_at_height is not None:
        if not isinstance(release_at_height, int) or isinstance(release_at_height, bool) \
                or release_at_height < 1:
            raise ValueError("release_at_height must be a positive block height")
        tx["release_at_height"] = release_at_height
        expire_at_height = min(expire_at_height, release_at_height)
    else:
        if not isinstance(release_at_time, int) or isinstance(release_at_time, bool) \
                or release_at_time < 1:
            raise ValueError("release_at_time must be a positive unix timestamp")
        tx["release_at_time"] = release_at_time
        expiration_time = min(expiration_time, release_at_time - 1)
    tx["expiration_time"] = expiration_time
    tx["expire_at_height"] = expire_at_height
    return tx


def build_retract_transfer_tx(
    *,
    sender_pubkey: str,
    sequence_number: int,
    expiration_time: int,
    expire_at_height: int,
    retractable_id: str,
    fee_limit: str | int = "0",
) -> dict:
    """Construct a ``tx_type='retract_transfer'`` payload (without signature).

    Feeless. It must be INCLUDED in a block before the release point, so send it
    with margin: a feeless transaction sorts last when the mempool is backed up.
    """
    if not isinstance(retractable_id, str) or len(retractable_id) != 64:
        raise ValueError("retractable_id must be a 64-character hex string")
    return {
        "tx_type": "retract_transfer",
        "sender_pubkey": sender_pubkey,
        "sequence_number": sequence_number,
        "expiration_time": expiration_time,
        "expire_at_height": _check_expire_at_height(expire_at_height),
        "fee_limit": str(fee_limit),
        "retractable_id": retractable_id.lower(),
    }
