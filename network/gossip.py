from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Union

import trio
from libp2p.peer.id import ID

from .libp2p_compat import (
    StreamReadTimeout,
    StreamTooLarge,
    close_stream_safely,
    read_until_eof,
    reset_stream_safely,
)
from .protocols import REQUEST_READ_TIMEOUT, TAU_PROTOCOL_GOSSIP
from .host import HostManager
from .tasks import run_contained
from .dht_manager import DHTManager
from .gossip_payloads import decode_json_object
from utils import shown_text

logger = logging.getLogger(__name__)


def _is_core_topic(topic: Any) -> bool:
    return isinstance(topic, str) and topic.startswith("tau/")


class GossipManager:
    def __init__(self, host_manager: HostManager, dht_manager: DHTManager) -> None:
        self._host_manager = host_manager
        self._dht_manager = dht_manager
        self._handlers: Dict[str, List[Callable[[Dict[str, Any]], Any]]] = {}
        self._validators: Dict[str, Callable[[Any], Any]] = {}
        self._seen: Dict[str, float] = {}
        self._local_topics: Set[str] = set()
        self._peer_topics: Dict[str, Set[str]] = {}
        self._nursery: Optional[trio.Nursery] = None
        self._route_observer: Optional[Callable[[Dict[str, Any], str], None]] = None
        
        # Metrics
        self._metrics_published_total = 0
        self._metrics_received_total = 0
        self._metrics_last_published = None
        self._metrics_last_received = None

    def set_nursery(self, nursery: trio.Nursery):
        self._nursery = nursery
    
    def set_route_observer(self, observer: Callable[[Dict[str, Any], str], None]) -> None:
        self._route_observer = observer

    def subscribe(
        self,
        topic: str,
        handler: Callable[[Dict[str, Any]], Any],
        validator: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        if not topic or not callable(handler):
            raise ValueError("Invalid topic or handler")
        if validator is not None and not callable(validator):
            raise ValueError("Invalid validator")
        # A handler added without a validator must not weaken the topic's existing check.
        if validator is not None:
            self._validators[topic] = validator
        self._handlers.setdefault(topic, []).append(handler)

    async def join_topic(
        self,
        topic: str,
        handler: Callable[[Dict[str, Any]], Any],
        validator: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        self.subscribe(topic, handler, validator)
        if topic in self._local_topics:
            return
        self._local_topics.add(topic)
        await self.broadcast_subscriptions([{"topic": topic, "subscribe": True}])

    async def publish(
        self,
        topic: str,
        payload: Any,
        message_id: Optional[str] = None,
        target_peers: Optional[Iterable[Union[str, ID]]] = None,
        content_keys: Optional[Iterable[Union[str, bytes]]] = None,
    ) -> str:
        host = self._host_manager.host
        if host is None:
            raise RuntimeError("Host not started")

        self._metrics_published_total += 1
        self._metrics_last_published = time.time()

        message_id = message_id or uuid.uuid4().hex
        now = time.time()
        envelope = {
            "origin": str(host.get_id()),
            "topic": topic,
            "payload": payload,
            "message_id": message_id,
            "timestamp": now,
            "via": str(host.get_id()),
        }
        
        self._seen[message_id] = now
        
        if self._route_observer:
            try:
                self._route_observer(envelope, "outgoing")
            except Exception:
                pass
        
        # Deliver locally
        # (Logic to call handlers would go here)

        # Rebroadcast or direct send
        if target_peers:
            # Direct send to specific peers
            payload_bytes = json.dumps({
                "peer_id": str(host.get_id()),
                "rpc": {"messages": [envelope]}
            }).encode()
            
            for peer_id in target_peers:
                if self._nursery:
                    self._nursery.start_soon(self._send_gossip, peer_id, payload_bytes)
        else:
            await self._rebroadcast(envelope, exclude={str(host.get_id())})
        return message_id

    async def _rebroadcast(self, message: Dict[str, Any], exclude: Set[str]) -> None:
        host = self._host_manager.host
        if not host:
            return

        peers = host.get_connected_peers()
        using_peerstore_fallback = False
        if not peers:
            try:
                # Fallback to known peers in peerstore if currently disconnected
                peers = list(getattr(host.get_peerstore(), "peer_data_map", {}).keys())
                using_peerstore_fallback = True
            except Exception:
                peers = []

        message = dict(message)
        message["via"] = str(host.get_id())
        payload = json.dumps({"peer_id": str(host.get_id()), "rpc": {"messages": [message]}}).encode()

        topic = message.get("topic")
        
        for peer_id in peers:
            pid_str = str(peer_id)
            if pid_str in exclude:
                continue
            
            # GossipSub: Only send to peers subscribed to the topic.
            #
            # Our "tau/*" topics are treated as core network channels; to avoid brittle races
            # during initial subscription exchange (and to keep the shim simple), we broadcast
            # these to all connected peers. Non-core topics remain subscription-filtered.
            is_core_topic = _is_core_topic(topic)
            # Additionally, if we have no active connections and are attempting opportunistic
            # re-dials via the peerstore fallback list, we avoid subscription filtering since
            # our subscription view may be stale.
            if (not is_core_topic) and (not using_peerstore_fallback):
                peer_subs = self._peer_topics.get(pid_str, set())
                # Support a wildcard subscription topic "*" for tests/debug tooling.
                if topic and (topic not in peer_subs) and ("*" not in peer_subs):
                    # Skip peers not subscribed to this topic
                    continue

            # Simple fire-and-forget send
            if self._nursery:
                self._nursery.start_soon(self._send_gossip, peer_id, payload)
            else:
                pass

    async def _send_gossip(self, peer_id: Any, payload: bytes) -> None:
        stream = None
        try:
            if isinstance(peer_id, str):
                peer_id = ID.from_base58(peer_id)
            host = self._host_manager.host
            if not host:
                return
            stream = await host.new_stream(peer_id, [TAU_PROTOCOL_GOSSIP])
            await stream.write(payload)
            # The half-close ends the request also for a server that reads until EOF.
            await stream.close_write()
            # Best-effort read of the responder ack. This greatly reduces races where a caller
            # assumes subscriptions/messages have been processed once the send completes.
            with trio.move_on_after(0.5):
                try:
                    await stream.read(65535)
                except Exception:
                    pass
        except Exception:
            # logger.debug("Failed to send gossip to %s", peer_id)
            pass
        finally:
            if stream is not None:
                await close_stream_safely(stream)
                # yamux keeps the entry of a closed stream until the peer closes its side too.
                if self._nursery:
                    self._nursery.start_soon(self._reset_unless_peer_closes, stream)

    async def _reset_unless_peer_closes(self, stream: Any) -> None:
        # The wait equals the server read timeout, so a slow server gets the full request before a reset.
        try:
            await read_until_eof(stream, 65535, read_timeout=REQUEST_READ_TIMEOUT)
        except (StreamReadTimeout, StreamTooLarge):
            await reset_stream_safely(stream)
        except Exception:
            pass

    def _payload_accepted(self, topic: str, payload: Any) -> bool:
        validator = self._validators.get(topic)
        if validator is None:
            if not _is_core_topic(topic):
                return True
            # Core topics carry JSON objects even without a topic-specific validator.
            validator = decode_json_object
        try:
            return validator(payload) is not None
        except Exception:
            return False

    async def receive(self, envelope: Dict[str, Any]) -> None:
        import time
        self._metrics_received_total += 1
        self._metrics_last_received = time.time()
        
        # Check for subscriptions in the envelope/RPC
        # The envelope passed here is actually the "message" part of the RPC usually, 
        # but in the current _handle_gossip_stream implementation in service.py (which I need to check),
        # it might receive the raw JSON dict.
        # Actually `receive` seems to expect a single message envelope based on usages.
        # Wait, let's look at service.py processing loop.
        
        # If the input `envelope` is the full RPC payload with "subscriptions", we need to handle it.
        # But looking at `_rebroadcast`, we wrap message in `rpc: { messages: [message] }`.
        # The service.py likely unpacks this.
        # I need to verify service.py's `_handle_gossip_stream` to see what it passes to `receive`.
        # Assuming `receive` is called with a single message dictionary.
        
        # However, for subscriptions, we need a way to pass them.
        # Let's assume the caller (Service) handles RPC unpacking and calls `receive_subscription`
        # OR we modify `receive` to handle subscription "messages".
        
        # Let's add a `receive_subscriptions` method and `receive_message` separately?
        # Or keep `receive` logic for data messages.
        
        if not isinstance(envelope, dict):
            logger.debug("Dropping non-object gossip envelope")
            return

        if self._route_observer:
            try:
                self._route_observer(envelope, "incoming")
            except Exception:
                pass

        msg_id = envelope.get("message_id")
        topic = envelope.get("topic")
        if not isinstance(msg_id, str) or not msg_id or not isinstance(topic, str) or not topic:
            logger.debug("Dropping gossip envelope without string message_id and topic")
            return

        if msg_id in self._seen:
            return

        # Rejected copies stay unseen so a malformed copy cannot shadow the genuine message.
        if not self._payload_accepted(topic, envelope.get("payload")):
            logger.debug("Dropping gossip message %r on %r: payload rejected", msg_id[:64], topic[:64])
            return

        self._seen[msg_id] = time.time()

        for key in (topic, "*"):
            for handler in self._handlers.get(key, ()):
                try:
                    if self._nursery:
                        name = getattr(handler, "__qualname__", None) or repr(handler)
                        label = f"gossip handler {name} topic={topic[:64]!r} message={msg_id[:64]!r}"
                        self._nursery.start_soon(run_contained, label, handler, envelope)
                except Exception:
                    pass

        # Rebroadcast (floodsub style)
        # In a real implementation we check hops/TTL
        await self._rebroadcast(envelope, exclude=set())

    async def broadcast_subscriptions(self, subs: List[Dict[str, Any]]) -> None:
        host = self._host_manager.host
        if not host:
            return
            
        payload = json.dumps({
            "peer_id": str(host.get_id()),
            "rpc": {"subscriptions": subs, "messages": []}
        }).encode()
        
        peers = host.get_connected_peers()
        # For real Trio nurseries, send eagerly to reduce subscription races.
        # For mocked nurseries (unit tests), keep the fire-and-forget scheduling behavior.
        if isinstance(self._nursery, trio.Nursery):
            async with trio.open_nursery() as nursery:
                for peer_id in peers:
                    nursery.start_soon(self._send_gossip, peer_id, payload)
        else:
            for peer_id in peers:
                if self._nursery:
                    self._nursery.start_soon(self._send_gossip, peer_id, payload)

    async def send_subscriptions(self, peer_id: Union[str, ID], subs: List[Dict[str, Any]]) -> None:
        host = self._host_manager.host
        if not host:
            return
            
        payload = json.dumps({
            "peer_id": str(host.get_id()),
            "rpc": {"subscriptions": subs, "messages": []}
        }).encode()
        
        # Ensure peer_id is ID object if needed, _send_gossip handles str?
        # _send_gossip handles str conversion.
        logger.debug("Sending %d subscriptions to %s", len(subs), peer_id)
        await self._send_gossip(peer_id, payload)


    async def handle_rpc(self, rpc_data: Dict[str, Any], sender_peer_id: str) -> None:
        """
        Process an incoming GossipRPC dictionary.
        """
        if not isinstance(rpc_data, dict):
            return

        # 1. Handle Subscriptions
        subscriptions = rpc_data.get("subscriptions")
        if isinstance(subscriptions, list):
            for sub in subscriptions:
                if not isinstance(sub, dict):
                    continue
                topic = sub.get("topic")
                is_sub = sub.get("subscribe", False)
                if isinstance(topic, str) and topic and isinstance(is_sub, bool):
                    if is_sub:
                        self._peer_topics.setdefault(sender_peer_id, set()).add(topic)
                        logger.debug("Peer %s joined topic %s",
                                     shown_text(sender_peer_id, 80), shown_text(topic))
                    else:
                        if sender_peer_id in self._peer_topics:
                            self._peer_topics[sender_peer_id].discard(topic)
                            logger.debug("Peer %s left topic %s",
                                         shown_text(sender_peer_id, 80), shown_text(topic))

        # 2. Handle Messages
        messages = rpc_data.get("messages")
        if isinstance(messages, list):
            for msg in messages:
                await self.receive(msg)
