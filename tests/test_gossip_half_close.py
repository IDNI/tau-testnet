"""Gossip sender half-close: the ack stays readable after close_write."""
from __future__ import annotations

import json
from typing import Any, Dict, List

import multiaddr
import pytest
import trio
from libp2p.network.stream.net_stream import NetStream

from conftest import connect_peers, wait_for_addrs
from network.libp2p_compat import close_stream_safely

pytestmark = [pytest.mark.trio, pytest.mark.usefixtures("isolate_db")]

TRANSPORTS = [
    pytest.param("/ip4/127.0.0.1/tcp/0", id="tcp"),
    pytest.param("/ip4/127.0.0.1/udp/0/quic-v1", id="quic"),
]


@pytest.fixture(params=TRANSPORTS)
async def two_nodes(request):
    from network.config import NetworkConfig
    from network.service import NetworkService

    listen = multiaddr.Multiaddr(request.param)
    services = [
        NetworkService(
            NetworkConfig(
                network_id="testnet",
                listen_addrs=[listen],
            ),
        )
        for _ in range(2)
    ]
    for svc in services:
        await svc.start()
        await wait_for_addrs(svc.host)
    try:
        await connect_peers(services[0].host, services[1].host)
        yield services[0], services[1]
    finally:
        for svc in services:
            await svc.stop()


@pytest.mark.parametrize("subscriptions", ["none", "before", "same_time"])
async def test_send_gossip_half_close_reads_ack_and_closes_stream(
    two_nodes, monkeypatch, subscriptions
):
    svc1, svc2 = two_nodes
    topic = "tau/half-close/1.0.0"
    received: List[Dict[str, Any]] = []
    arrived = trio.Event()
    payload_written = trio.Event()
    payload_streams: List[object] = []
    ack_bytes: List[bytes] = []
    closed_streams: List[object] = []

    async def on_message(envelope: Dict[str, Any]) -> None:
        received.append(envelope)
        arrived.set()

    await svc2._gossip_manager.join_topic(topic, on_message)
    message = {
        "topic": topic,
        "message_id": "hc-1",
        "payload": {"ping": True},
    }
    payload = json.dumps(
        {
            "peer_id": str(svc1.host.get_id()),
            "rpc": {"messages": [message]},
        }
    ).encode()

    real_read = NetStream.read
    real_write = NetStream.write

    # The node also opens gossip streams of its own, as for its subscriptions.
    async def write_marking_payload(self, data: bytes) -> None:
        if data == payload:
            self._half_close_payload = True
            payload_streams.append(self)
            payload_written.set()
        await real_write(self, data)

    async def read_payload_stream_only(self, n: int) -> bytes:
        data = await real_read(self, n)
        if data and getattr(self, "_half_close_payload", False):
            ack_bytes.append(data)
        return data

    async def close_record(stream) -> None:
        if getattr(stream, "_half_close_payload", False):
            closed_streams.append(stream)
        await close_stream_safely(stream)

    monkeypatch.setattr(NetStream, "write", write_marking_payload)
    monkeypatch.setattr(NetStream, "read", read_payload_stream_only)
    monkeypatch.setattr(
        "network.gossip.close_stream_safely",
        close_record,
    )

    gossip = svc1._gossip_manager
    subs = [{"topic": "tau/half-close-subs/1.0.0", "subscribe": True}]

    async def send_subscriptions_during_payload() -> None:
        await payload_written.wait()
        await gossip.send_subscriptions(svc2.host.get_id(), subs)

    async with trio.open_nursery() as nursery:
        if subscriptions == "before":
            await gossip.send_subscriptions(svc2.host.get_id(), subs)
        elif subscriptions == "same_time":
            nursery.start_soon(send_subscriptions_during_payload)
        await gossip._send_gossip(svc2.host.get_id(), payload)
        assert len(payload_streams) == 1
        assert closed_streams == payload_streams
        assert getattr(payload_streams[0], "is_closed", False)
        assert ack_bytes
        ack_at_return = b"".join(ack_bytes)
        ack = json.loads(ack_at_return.decode())
        assert ack.get("ok") is True
        assert ack.get("messages") == [{"message_id": "hc-1", "duplicate": False}]

    # The subscription send has ended here, so its stream could add an entry.
    assert b"".join(ack_bytes) == ack_at_return
    assert closed_streams == payload_streams

    with trio.move_on_after(5):
        await arrived.wait()
    assert received and received[0]["payload"]["ping"] is True
