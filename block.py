"""
block.py

Enhanced block data structures with PoA signature support.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any, Dict, List, Optional

import config

logger = logging.getLogger(__name__)

try:
    from py_ecc.bls import G2Basic

    _BLS_AVAILABLE = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    G2Basic = None
    _BLS_AVAILABLE = False
except Exception:  # pragma: no cover - optional dependency
    G2Basic = None
    _BLS_AVAILABLE = False

EMPTY_STATE_HASH = "0" * 64

# Consensus cap on stored block JSON (UTF-8 bytes). Every valid block must
# fit one get_blocks reply on the sync path.
MAX_BLOCK_BYTES = 18874368


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def block_storage_json_bytes(block: "Block | Dict") -> int:
    """Byte length of ``json.dumps`` of a block in the DB / get_blocks body form."""
    payload = block.to_dict() if isinstance(block, Block) else block
    return len(json.dumps(payload).encode("utf-8"))


def byte_cap_reason(n: int) -> Optional[str]:
    """None when a block of ``n`` bytes is within ``MAX_BLOCK_BYTES``, else a short reason."""
    if n <= MAX_BLOCK_BYTES:
        return None
    return (
        f"block JSON is {n} bytes, over the consensus cap {MAX_BLOCK_BYTES}"
    )


def block_number_reason(block: "Block | Dict") -> Optional[str]:
    """None when every number of the block is a valid integer, else a short reason."""
    from consensus.json_numbers import number_error

    payload = block.to_dict() if isinstance(block, Block) else block
    reason = number_error(payload)
    return f"block {reason}" if reason else None


def block_depth_reason(block: "Block | Dict") -> Optional[str]:
    """None when the arrays and objects of the block nest at most `MAX_BLOCK_JSON_DEPTH` deep."""
    from consensus.json_numbers import value_depth_error
    from tau_defs import MAX_BLOCK_JSON_DEPTH

    payload = block.to_dict() if isinstance(block, Block) else block
    reason = value_depth_error(payload, MAX_BLOCK_JSON_DEPTH)
    return f"block {reason}" if reason else None


def count_valid_block(block: "Block | Dict") -> tuple[int, Optional[str]]:
    """The byte count and None, or 0 or the count with the reason to refuse the block.

    The depth and number rules first: the byte count is defined only for integer numbers.
    """
    reason = block_depth_reason(block) or block_number_reason(block)
    if reason:
        return 0, reason
    n = block_storage_json_bytes(block)
    return n, byte_cap_reason(n)


def block_validity_reason(block: "Block | Dict") -> Optional[str]:
    return count_valid_block(block)[1]


def transaction_json_bytes_in_block(tx: Dict, *, first: bool) -> int:
    """Bytes that one transaction and its ``tx_ids`` entry add to the block JSON."""
    # A tx_ids entry is 64 hex digits and 2 quotes. After the first entry, each
    # list also gets a ", " separator.
    added = len(json.dumps(tx).encode("utf-8")) + 66
    return added if first else added + 4


def empty_block_json_bytes(*, block_number: int, timestamp: int) -> int:
    """Byte length of a signed block with no transactions; every other field has a fixed length."""
    header = BlockHeader(
        block_number=block_number,
        previous_hash="0" * 64,
        timestamp=timestamp,
        merkle_root="0" * 64,
        proposer_pubkey="0" * 96,
    )
    return block_storage_json_bytes(
        Block(header=header, transactions=[], block_hash="0" * 64, consensus_proof="0" * 192)
    )


def max_transaction_json_bytes() -> int:
    """Longest transaction JSON that fits alone into a block with any header integers."""
    empty = empty_block_json_bytes(block_number=U64_MAX, timestamp=U64_MAX)
    tx_id_bytes = transaction_json_bytes_in_block({}, first=True) - len("{}")
    return MAX_BLOCK_BYTES - empty - tx_id_bytes


def compute_tx_hash(tx: Dict) -> str:
    """
    Compute the SHA256 hash of a transaction dictionary.
    Uses a canonical JSON representation with sorted keys.
    """
    tx_bytes = json.dumps(tx, sort_keys=True, separators=(",", ":")).encode()
    return sha256_hex(tx_bytes)


def has_sorted_keys(value: object) -> bool:
    """True when each object in ``value``, at each depth, has its keys in code point order."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if any(a > b for a, b in pairwise(item)):
                return False
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return True


def sorted_transaction(tx: Any) -> Any:
    """The form of ``tx`` that a block holds; ``tx`` itself when its keys are sorted."""
    return tx if has_sorted_keys(tx) else json.loads(json.dumps(tx, sort_keys=True))


def compute_merkle_root(tx_hashes: List[str]) -> str:
    """
    Compute the Merkle root from a list of hex-encoded transaction hashes.
    If the list is empty, return SHA256 hash of empty bytes.
    If the list has odd length, duplicate the last hash to compute the tree.
    """
    if not tx_hashes:
        return sha256_hex(b"")
    level = [bytes.fromhex(h) for h in tx_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level = []
        for i in range(0, len(level), 2):
            combined = level[i] + level[i + 1]
            next_level.append(hashlib.sha256(combined).digest())
        level = next_level
    return level[0].hex()


def _hex_bytes(value: str, name: str) -> bytes:
    try:
        return bytes.fromhex(value)
    except ValueError as exc:  # pragma: no cover - defensive guard
        raise ValueError(f"Invalid hex string for {name}") from exc


HEADER_KEYS = frozenset({
    "block_number", "previous_hash", "timestamp", "merkle_root",
    "proposer_pubkey", "state_hash",
})
BLOCK_KEYS = frozenset({"header", "transactions", "block_hash", "consensus_proof", "tx_ids"})
# Block 0 comes from genesis.json, which names its hash `hash`.
BLOCK_ZERO_KEYS = BLOCK_KEYS | {"hash"}
U64_MAX = 2**64 - 1


def _reject_unknown_keys(obj: Dict, allowed: frozenset, where: str) -> None:
    unknown = set(obj) - allowed
    if unknown:
        raise ValueError(f"{where} has unknown keys ({len(unknown)})")


def _u64_field(obj: Dict, name: str) -> int:
    value = obj.get(name)
    # bool is a subclass of int, so `true` needs the exact type check.
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ValueError(f"{name} must be a JSON integer in [0, 2^64 - 1]")
    return value


def is_lower_hex(value: object, digits: int) -> bool:
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{digits}}}", value) is not None


def _lower_hex_field(obj: Dict, name: str, digits: int) -> str:
    value = obj.get(name)
    if not is_lower_hex(value, digits):
        raise ValueError(f"{name} must be a string of {digits} lower-case hex digits")
    return value


@dataclass
class BlockHeader:
    block_number: int
    previous_hash: str
    timestamp: int
    merkle_root: str
    proposer_pubkey: str
    state_hash: str = EMPTY_STATE_HASH

    @classmethod
    def from_dict(cls, header_payload: Dict) -> "BlockHeader":
        return cls(
            block_number=int(header_payload.get("block_number") or 0),
            previous_hash=str(header_payload.get("previous_hash") or "0" * 64),
            timestamp=int(header_payload.get("timestamp") or 0),
            merkle_root=str(header_payload.get("merkle_root") or "0" * 64),
            proposer_pubkey=str(header_payload.get("proposer_pubkey") or ""),
            state_hash=str(header_payload.get("state_hash") or EMPTY_STATE_HASH),
        )

    def canonical_bytes(self) -> bytes:
        return (
            self.block_number.to_bytes(8, byteorder="big", signed=False)
            + _hex_bytes(self.previous_hash, "previous_hash")
            + self.timestamp.to_bytes(8, byteorder="big", signed=False)
            + _hex_bytes(self.merkle_root, "merkle_root")
            + (_hex_bytes(self.proposer_pubkey, "proposer_pubkey") if self.proposer_pubkey else b"")
            + _hex_bytes(self.state_hash, "state_hash")
        )

    def to_dict(self) -> Dict[str, str | int]:
        return {
            "block_number": self.block_number,
            "previous_hash": self.previous_hash,
            "timestamp": self.timestamp,
            "merkle_root": self.merkle_root,
            "proposer_pubkey": self.proposer_pubkey,
            "state_hash": self.state_hash,
        }


@dataclass
class Block:
    header: BlockHeader
    transactions: List[Dict]
    block_hash: str
    consensus_proof: Optional[str] = None
    tx_ids: List[str] = field(default_factory=list)

    @classmethod
    def create(
        cls,
        block_number: int,
        previous_hash: str,
        transactions: List[Dict],
        proposer_pubkey: str,
        *,
        state_hash: Optional[str] = None,
        consensus_proof: Optional[str] = None,
        timestamp: Optional[int] = None,
    ) -> "Block":
        timestamp = timestamp or int(time.time())
        transactions = [sorted_transaction(tx) for tx in transactions]
        tx_hashes = [compute_tx_hash(tx) for tx in transactions]
        merkle_root = compute_merkle_root(tx_hashes)
        header = BlockHeader(
            block_number=block_number,
            previous_hash=previous_hash,
            timestamp=timestamp,
            merkle_root=merkle_root,
            proposer_pubkey=proposer_pubkey,
            state_hash=(state_hash or EMPTY_STATE_HASH),
        )
        header_bytes = header.canonical_bytes()
        block_hash = sha256_hex(header_bytes)

        return cls(
            header=header,
            transactions=transactions,
            block_hash=block_hash,
            consensus_proof=consensus_proof,
            tx_ids=tx_hashes,
        )

    @classmethod
    def from_dict(cls, payload: Dict) -> "Block":
        """Parse a block and refuse each non-canonical form.

        Past block 0, one block hash then has one byte count on every node.
        """
        if not isinstance(payload, dict):
            raise ValueError("block must be a JSON object")
        json_reason = block_depth_reason(payload) or block_number_reason(payload)
        if json_reason:
            raise ValueError(json_reason)
        header_payload = payload.get("header")
        if not isinstance(header_payload, dict):
            raise ValueError("block header must be a JSON object")
        _reject_unknown_keys(header_payload, HEADER_KEYS, "block header")
        block_number = _u64_field(header_payload, "block_number")
        _reject_unknown_keys(payload, BLOCK_ZERO_KEYS if block_number == 0 else BLOCK_KEYS, "block")
        header = BlockHeader(
            block_number=block_number,
            previous_hash=_lower_hex_field(header_payload, "previous_hash", 64),
            timestamp=_u64_field(header_payload, "timestamp"),
            merkle_root=_lower_hex_field(header_payload, "merkle_root", 64),
            proposer_pubkey=_lower_hex_field(header_payload, "proposer_pubkey", 96),
            state_hash=_lower_hex_field(header_payload, "state_hash", 64),
        )
        canonical_hash = sha256_hex(header.canonical_bytes())
        if block_number == 0:
            # genesis.json pins block 0: the node compares its hash.
            transactions = payload.get("transactions")
            if not isinstance(transactions, list):
                transactions = []
            block_hash = str(payload.get("block_hash") or payload.get("hash") or canonical_hash)
            tx_ids = payload.get("tx_ids")
            if not isinstance(tx_ids, list) or not all(isinstance(x, str) for x in tx_ids):
                tx_ids = [compute_tx_hash(tx) for tx in transactions]
            consensus_proof = payload.get("consensus_proof")
        else:
            transactions = payload.get("transactions")
            if not isinstance(transactions, list):
                raise ValueError("block transactions must be a JSON array")
            if "tx_ids" not in payload:
                raise ValueError("block has no tx_ids")
            # A malformed tx_ids stays as received, so verify_body refuses it.
            tx_ids = payload["tx_ids"]
            block_hash = _lower_hex_field(payload, "block_hash", 64)
            if block_hash != canonical_hash:
                raise ValueError("Block hash mismatch for block_number %s" % block_number)
            consensus_proof = _lower_hex_field(payload, "consensus_proof", 192)
        block = cls(
            header=header,
            transactions=transactions,
            block_hash=block_hash,
            consensus_proof=consensus_proof,
            tx_ids=tx_ids,
        )
        body_ok, body_reason = block.verify_body()
        if not body_ok:
            raise ValueError(
                "Block body mismatch for block_number %s: %s" % (header.block_number, body_reason)
            )
        return block

    def verify_body(self) -> tuple[bool, str]:
        """Check that ``transactions`` and ``tx_ids`` are what the header's
        ``merkle_root`` commits to. Never raises; block #0 is exempt, as in the
        block-hash check of ``from_dict``."""
        if self.header.block_number == 0:
            return True, ""
        try:
            ids = [compute_tx_hash(tx) for tx in self.transactions]
            root = compute_merkle_root(ids)
        except Exception as exc:
            return False, "transactions cannot be hashed (%s)" % exc
        # An odd level repeats its last node, so [a, b, c] and [a, b, c, c] share a root.
        if len(set(ids)) != len(ids):
            return False, "duplicate transaction in block body"
        if self.tx_ids != ids:
            return False, "tx_ids do not match the transactions"
        if root != self.header.merkle_root:
            return False, "merkle_root does not match the transactions"
        # The hash sorts the keys, so the received order is not in it.
        if not has_sorted_keys(self.transactions):
            return False, "transaction keys are not sorted"
        return True, ""

    def to_dict(self) -> Dict:
        return {
            "header": self.header.to_dict(),
            "transactions": self.transactions,
            "block_hash": self.block_hash,
            "consensus_proof": self.consensus_proof,
            "tx_ids": self.tx_ids,
        }

    def verify_consensus_proof(self) -> bool:
        """Cryptographically verify the proposer's BLS signature (the
        ``consensus_proof``) over this block's canonical header bytes.

        This is the host-side check the genesis consensus rule gates block
        validity on: it produces Tau input ``i10`` (host proof validity), and
        the rule ``o6 = i10`` rejects any block whose signature does not
        verify (see ``chain_state.process_new_block`` ->
        ``TauConsensusEngine.verify_block_header``). Without it, the
        validator-set membership check alone proves only that the named
        proposer is *listed*, not that the sender holds its key — so a peer
        could forge a block naming any active validator as proposer.

        Genesis (block 0) is provisioned directly with the all-zero proposer
        sentinel and carries no proposer signature, so it is treated as valid.
        Fails closed (returns ``False``) if the signature/pubkey is missing or
        malformed.
        """
        if self.header.block_number == 0:
            return True
        proof = self.consensus_proof
        if not proof or not self.header.proposer_pubkey:
            return False
        try:
            # Deferred: the consensus package imports this module at load time.
            from consensus import bls

            msg_hash = hashlib.sha256(self.header.canonical_bytes()).digest()
            pubkey_bytes = bytes.fromhex(self.header.proposer_pubkey)
            sig_bytes = bytes.fromhex(proof)
            return bls.verify(pubkey_bytes, msg_hash, sig_bytes)
        except Exception:
            return False


def bls_signing_available() -> bool:
    return _BLS_AVAILABLE