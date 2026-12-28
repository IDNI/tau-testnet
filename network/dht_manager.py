from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Set

from libp2p.kad_dht import common as dht_common
from libp2p.kad_dht.kad_dht import KadDHT, DHTMode
from libp2p.peer.peerinfo import PeerInfo

from .config import NetworkConfig
from .peer_addrs import PeerAddrPolicy, self_advertised_addrs

logger = logging.getLogger(__name__)


def _published_accounts(data: dict) -> Optional[tuple[Dict[str, int], Dict[str, int]]]:
    """(balances, sequences) of a record in the form that
    `chain_state.publish_accounts_snapshot` writes, else None."""
    if set(data) != {"block_hash", "accounts"} or not isinstance(data["accounts"], dict):
        return None
    balances: Dict[str, int] = {}
    sequences: Dict[str, int] = {}
    for addr, row in data["accounts"].items():
        if not isinstance(row, dict) or set(row) != {"balance", "sequence"}:
            return None
        balance, sequence = row["balance"], row["sequence"]
        # bool is an int subclass, and compute_accounts_hash casts with int().
        if type(balance) is not int or type(sequence) is not int:
            return None
        balances[addr] = balance
        sequences[addr] = sequence
    return balances, sequences


def _canonical_record_bytes(data: dict) -> bytes:
    """The bytes that `chain_state.publish_accounts_snapshot` writes for `data`."""
    import json

    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


class DHTManager:
    def __encode_dht_key(self, namespace: str, suffix: str) -> bytes:
        """Encodes namespace and suffix into a Slash-prefixed DHT key."""
        # Clean inputs
        ns = namespace.strip("/")
        sfx = suffix
        return f"/{ns}/{sfx}".encode("utf-8")

    def _encode_dht_key(self, namespace: str, suffix: str) -> bytes:
        return self.__encode_dht_key(namespace, suffix)

    def _decode_dht_key(self, key: bytes) -> Optional[tuple[str, str]]:
        """
        Decodes a DHT key into (namespace, suffix).
        Supports:
        1. /namespace/suffix (Standard)
        2. namespace:suffix (Legacy/Simple)
        """
        try:
            if isinstance(key, str):
                key_str = key
            else:
                key_str = key.decode("utf-8")
        except UnicodeDecodeError:
            return None

        # 1. Standard /namespace/suffix
        if key_str.startswith("/"):
            parts = key_str.strip("/").split("/", 1)
            if len(parts) == 2:
                return parts[0], parts[1]
            return None

        # 2. Legacy namespace:suffix
        if ":" in key_str:
            parts = key_str.split(":", 1)
            return parts[0], parts[1]

        return None

    def __init__(self, config: NetworkConfig, addr_policy: Optional[PeerAddrPolicy] = None) -> None:
        self._config = config
        self._addr_policy = addr_policy or PeerAddrPolicy.from_config(config)
        self._dht: Optional[KadDHT] = None
        self._host: Optional[Any] = None
        self._dht_manager: Optional[Any] = None
        self._dht_validators: Dict[str, Callable[[bytes, bytes], bool]] = {}
        self._dht_allowed_namespaces: Set[str] = set()
        self._dht_value_store_put: Optional[Callable[..., Any]] = None

        self._dht_provider_add: Optional[Callable[..., Any]] = None
        self._committed_accounts_hash: Optional[Callable[[str], Optional[bytes]]] = None
        self._trio_token = None

    def set_committed_accounts_hash_source(
        self, source: Optional[Callable[[str], Optional[bytes]]]
    ) -> None:
        """`source(state_hash)` gives the accounts hash of the own committed state
        when that state has `state_hash`, else None."""
        self._committed_accounts_hash = source

    def set_trio_token(self, token) -> None:
        self._trio_token = token

    def get_record_sync(self, key: bytes, timeout: float = 5.0) -> bytes | None:
        """Retrieve a DHT record synchronously, bridging to the trio thread if needed."""
        from .libp2p_compat import run_trio_from_thread

        # Normalize key to slash-prefixed encoding (KadDHT expects /<ns>/<sfx>).
        encoded_key = key
        try:
            decoded = self._decode_dht_key(key)
            if decoded:
                encoded_key = self._encode_dht_key(decoded[0], decoded[1])
        except Exception:
            pass

        # Try local store first.
        if self._dht and getattr(self._dht, "value_store", None):
            val = self._dht.value_store.get(encoded_key)
            if val:
                return getattr(val, "value", val)
            if encoded_key != key:
                val = self._dht.value_store.get(key)
                if val:
                    return getattr(val, "value", val)

        # A network lookup dials the closer peers that the queried peers return.
        if not (self._dht and self._trio_token) or self._config.isolated:
            return None

        key_to_use = encoded_key.decode("utf-8") if isinstance(encoded_key, bytes) else encoded_key
        try:
            return run_trio_from_thread(
                self._dht.get_value, key_to_use,
                token=self._trio_token, timeout=timeout,
            )
        except Exception as e:
            logger.exception("DHT sync retrieval failed: %s", e)
            return None

    def set_dht(self, dht: KadDHT, manager: Any, host: Any = None) -> None:
        self._dht = dht
        self._dht_manager = manager
        if host:
             self._host = host
        elif hasattr(dht, "host"):
             self._host = dht.host
        else:
             self._host = None
        self._setup_dht_validators()

    @property
    def dht(self) -> Optional[KadDHT]:
        return self._dht

    @property
    def routing_table(self):
        if self._dht:
            return self._dht.routing_table
        return None

    @property
    def peer_routing(self):
        if self._dht:
            return self._dht.peer_routing
        return None

    def _setup_dht_validators(self) -> None:
        if self._dht is None:
            return

        self._register_default_dht_validators()

        # Mechanical wrap (namespace dispatch + put/add_provider guards) lives in
        # libp2p_compat. Tau-specific record/key validators stay here.
        from .libp2p_compat import install_validating_dht

        # Idempotency: if we already wrapped value_store/provider_store on a
        # prior call, skip re-wrapping (original_* would point at our wrapper).
        already_wrapped = self._dht_value_store_put is not None or self._dht_provider_add is not None
        if already_wrapped:
            # Still ensure namespace validators are registered (cheap, idempotent).
            from .libp2p_compat import _DHTNamespaceValidatorWrapper
            validation_map = None
            if hasattr(self._dht, "validator"):
                if hasattr(self._dht.validator, "validators"):
                    validation_map = self._dht.validator.validators
                elif hasattr(self._dht.validator, "_validators"):
                    validation_map = self._dht.validator._validators
            if validation_map is not None:
                for ns, func in self._dht_validators.items():
                    validation_map[ns] = _DHTNamespaceValidatorWrapper(ns, func)
            return

        orig_put, orig_add = install_validating_dht(
            self._dht,
            namespace_validators=self._dht_validators,
            record_validator=self._validate_dht_record,
            key_validator=self._validate_dht_key,
        )
        if orig_put is not None:
            self._dht_value_store_put = orig_put
        if orig_add is not None:
            self._dht_provider_add = orig_add

    def _register_default_dht_validators(self) -> None:
        self.register_validator("block", self._validate_block_record)
        self.register_validator("tx", self._validate_tx_record)
        self.register_validator("state", self._validate_state_record)
        self.register_validator("tau_state", self._validate_tau_state_record)
        self.register_validator("formula", self._validate_formula_record)

    def _validate_block_record(self, key: bytes, value: bytes) -> bool:
        import json
        decoded = self._decode_dht_key(key)
        if not decoded:
            return False
        namespace, block_hash = decoded
        if namespace != "block":
            return False
            
        try:
            from block import Block
            from consensus.json_numbers import loads_strict
            from tau_defs import MAX_BLOCK_JSON_DEPTH

            data = loads_strict(value.decode("utf-8"), max_depth=MAX_BLOCK_JSON_DEPTH)
            if not isinstance(data, dict):
                return False
            block = Block.from_dict(data)
            return block.block_hash == block_hash
        except Exception:
            return False

    def _validate_tx_record(self, key: bytes, value: bytes) -> bool:
        decoded = self._decode_dht_key(key)
        if not decoded:
             return False
        namespace, tx_id = decoded
        if namespace != "tx":
             return False

        try:
            from block import compute_tx_hash
            from consensus.json_numbers import loads_strict, number_error
            from tau_defs import MAX_TX_JSON_DEPTH

            payload = loads_strict(value.decode("utf-8"), max_depth=MAX_TX_JSON_DEPTH)
            if not isinstance(payload, dict) or number_error(payload):
                return False

            computed_id = compute_tx_hash(payload)
            return computed_id == tx_id
        except Exception:
            return False

    def _validate_state_record(self, key: bytes, value: bytes) -> bool:
        """
        Validate a `state:<hash>` or `/state/<hash>` record.
        A record `{"block_hash", "accounts"}` is valid only in the form that the own
        publish writes, for a block on the own canonical chain, and only when its
        accounts give the accounts hash of that block. Other values are not valid.
        """
        from consensus.json_numbers import loads_strict
        from tau_defs import TAU_MAX_FRAME_JSON_DEPTH

        decoded = self._decode_dht_key(key)
        if not decoded:
             return False
        namespace, suffix = decoded
        if namespace != "state":
             return False

        try:
            data = loads_strict(value.decode("utf-8"), max_depth=TAU_MAX_FRAME_JSON_DEPTH)
        except Exception:
            return False
        if not isinstance(data, dict) or data.get("block_hash") != suffix:
            return False
        try:
            return self._accounts_fit_block(suffix, data, value)
        except Exception:
            logger.debug("State record check failed for block %s", suffix, exc_info=True)
            return False

    def _accounts_fit_block(self, block_hash: str, data: dict, value: bytes) -> bool:
        import db
        from chain_state import compute_accounts_hash

        accounts = _published_accounts(data)
        if accounts is None or _canonical_record_bytes(data) != value:
            return False
        state_hash = self._stored_block_state_hash(block_hash)
        if not state_hash:
            return False
        expected = self._verified_accounts_hash(state_hash)
        if expected is None or compute_accounts_hash(*accounts) != expected:
            return False
        # Last, so a reorg during the accounts hash changes the answer.
        return db.is_canonical_block(block_hash)

    def _stored_block_state_hash(self, block_hash: str) -> Optional[str]:
        """The header state hash of the stored block `block_hash`, else None.
        Only the apply of a canonical block compared that hash with the own state."""
        import db
        from block import BlockHeader, sha256_hex

        row = db.get_block_by_hash(block_hash)
        if not isinstance(row, dict):
            return None
        if str(row.get("block_hash") or row.get("hash") or "") != block_hash:
            return None
        header = BlockHeader.from_dict(row.get("header"))
        # Block 0 keeps the hash of its artifact, as in Block.from_dict.
        if header.block_number != 0 and sha256_hex(header.canonical_bytes()) != block_hash:
            return None
        return header.state_hash

    def _verified_accounts_hash(self, state_hash: str) -> Optional[bytes]:
        """The accounts hash of `state_hash` from the own committed head, else from a
        `tau_state` record that passes its own check."""
        import json

        source = self._committed_accounts_hash
        committed = source(state_hash) if source is not None else None
        if committed is not None:
            return committed
        key = self._encode_dht_key("tau_state", state_hash)
        store = getattr(self._dht, "value_store", None) if self._dht else None
        stored = store.get(key) if store is not None else None
        if stored is not None:
            value = getattr(stored, "value", stored)
            if isinstance(value, (bytes, bytearray)) and self._validate_tau_state_record(key, bytes(value)):
                return bytes.fromhex(json.loads(value.decode("utf-8"))["accounts_hash"])
        return None

    def _validate_tau_state_record(self, key: bytes, value: bytes) -> bool:
        """
        Validate a `tau_state:<consensus_hash>` record.
        Payload MUST be JSON: `{"consensus_rules": <str>, "application_rules": <str>, "meta_hash": <hex>, "accounts_hash": <hex>}`.
        Validator recomputes consensus hash and compares to key suffix.
        """
        from consensus.json_numbers import loads_strict
        from consensus.state import compute_consensus_state_hash
        from tau_defs import TAU_MAX_FRAME_JSON_DEPTH

        decoded = self._decode_dht_key(key)
        if not decoded:
            return False
        namespace, consensus_hash = decoded
        if namespace != "tau_state":
            return False
            
        try:
            data = loads_strict(value.decode("utf-8"), max_depth=TAU_MAX_FRAME_JSON_DEPTH)
            if not isinstance(data, dict):
                return False

            # Backwards compatibility check
            if "rules" in data:
                # We do not strictly support validating the old un-split format correctly against
                # split assumptions unless we assume old blocks were signed this way.
                # However, since nodes are rejecting this anyway, we map to the new format.
                return False
            
            cons_rules_str = data.get("consensus_rules", "")
            app_rules_str = data.get("application_rules", "")
            accounts_hash_hex = data.get("accounts_hash", "")
            meta_hash_hex = data.get("meta_hash", "")
            
            if not isinstance(cons_rules_str, str) or not isinstance(app_rules_str, str) or \
               not isinstance(accounts_hash_hex, str) or not isinstance(meta_hash_hex, str):
                return False
                
            cons_rules_bytes = cons_rules_str.encode("utf-8")
            app_rules_bytes = app_rules_str.encode("utf-8")
            
            try:
                accounts_hash_bytes = bytes.fromhex(accounts_hash_hex)
                meta_hash_bytes = bytes.fromhex(meta_hash_hex)
            except ValueError:
                return False
                
            computed = compute_consensus_state_hash(cons_rules_bytes, app_rules_bytes, accounts_hash_bytes, meta_hash_bytes)
            return computed == consensus_hash
        except Exception:
            return False

    def put_record_sync(self, key: bytes, value: bytes, timeout: float = 5.0) -> bool:
        """
        Best-effort synchronous DHT publish helper.
        Automatically encodes simple keys (e.g. "state:...") into valid DHT keys (e.g. "/state/...").
        """
        # Encode key if needed
        encoded_key = key
        try:
            decoded = self._decode_dht_key(key)
            if decoded:
                encoded_key = self._encode_dht_key(decoded[0], decoded[1])
        except Exception:
            pass

        # Debug logging
        if logger.isEnabledFor(logging.DEBUG):
             logger.debug("DHT put_record_sync key=%s (encoded=%s) len=%d", key, encoded_key, len(value))

        # Local store
        if self._dht and getattr(self._dht, "value_store", None):
            try:
                self._dht.value_store.put(encoded_key, value)
            except Exception:
                return False

        if self._dht and self._trio_token and not self._config.isolated:
            from .libp2p_compat import run_trio_from_thread
            key_to_use = encoded_key.decode("utf-8") if isinstance(encoded_key, bytes) else encoded_key
            try:
                run_trio_from_thread(
                    self._dht.put_value, key_to_use, value,
                    token=self._trio_token,
                )
            except Exception as exc:
                # Loop may be stopped or remote publish may have failed; keep
                # local store + provider registration regardless.
                logger.debug("DHT put_record_sync network publish failed: %s", exc)
                
        # Register as provider for important namespaces
        # This ensures we advertise this key during handshake/provider queries
        if self._dht and getattr(self._dht, "provider_store", None):
            try:
                ns = self._extract_dht_namespace(encoded_key)
                if ns in ("state", "tau_state"):
                     from libp2p.peer.peerinfo import PeerInfo
                     
                     if self._host:
                         addrs = self_advertised_addrs(self._config, self._addr_policy, self._host)
                         # Use self._dht.peer_id if available, else host's
                         pid = getattr(self._dht, "peer_id", None) or self._host.get_id()
                         pi = PeerInfo(pid, addrs)
                         self._dht.provider_store.add_provider(encoded_key, pi)
            except Exception as e:
                logger.warning("Failed to register self as provider for %s: %s", encoded_key, e)

        return True

    def _validate_formula_record(self, key: bytes, value: bytes) -> bool:
        import hashlib
        decoded = self._decode_dht_key(key)
        if not decoded:
             return False
        namespace, suffix = decoded
        if namespace != "formula":
             return False
             
        try:
            computed_hash = hashlib.sha256(value).hexdigest()
            return computed_hash == suffix
        except Exception:
            return False

    def register_validator(self, namespace: str, validator: Callable[[bytes, bytes], bool]):
        self._dht_validators[namespace] = validator
        self._dht_allowed_namespaces.add(namespace)

    def _extract_dht_namespace(self, key: bytes) -> Optional[str]:
        decoded = self._decode_dht_key(key)
        if decoded:
            return decoded[0]
        return None

    def _validate_dht_key(self, key: bytes) -> bool:
        decoded = self._decode_dht_key(key)
        if not decoded:
            return False
        namespace, suffix = decoded
        if not suffix:
             return False
        if self._dht_allowed_namespaces and namespace not in self._dht_allowed_namespaces:
            return False
        return True

    def _validate_dht_record(self, key: bytes, value: bytes) -> bool:
        # 1. Check Key Format / Namespace
        decoded = self._decode_dht_key(key)
        if not decoded:
            logger.debug("Invalid DHT key format: %s", key)
            return False
        namespace, suffix = decoded
        
        # 2. Check Allowed Namespace
        if self._dht_allowed_namespaces and namespace not in self._dht_allowed_namespaces:
            logger.debug("Namespace %s not allowed", namespace)
            return False
            
        # 3. Run Validator
        if namespace in self._dht_validators:
            try:
                # Note: validator methods should use _decode_dht_key or handle both formats
                res = self._dht_validators[namespace](key, value)
                logger.debug("Validator for %s returned %s", namespace, res)
                return res
            except Exception:
                logger.exception("DHT validator for %s raised exception", namespace)
                return False
        
        logger.debug("No validator for namespace %s, allowing", namespace)
        return True
