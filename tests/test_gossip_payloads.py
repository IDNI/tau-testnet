import json

import pytest

from network.gossip_payloads import (
    block_announce,
    decode_json_object,
    decode_tx_payload,
    peer_advert,
)
from network.protocols import TAU_GOSSIP_MAX_RAW_TX_BYTES

DEEP = "[" * 200000


@pytest.mark.parametrize("payload", [{}, {"a": 1}, "{}", '{"a": 1}'])
def test_decode_json_object_accepts_objects(payload):
    assert decode_json_object(payload) == (payload if isinstance(payload, dict) else json.loads(payload))


@pytest.mark.parametrize(
    "payload", [None, 0, False, [], "", "x", "5", "[1]", "null", 5, [{"a": 1}], DEEP]
)
def test_decode_json_object_rejects_non_objects(payload):
    assert decode_json_object(payload) is None


@pytest.mark.parametrize(
    "payload",
    [{}, "{}", {"headers": [], "tip_hash": "ab"}, {"headers": None, "block_hash": None}, '{"tip_hash": "x"}'],
)
def test_block_announce_accepts(payload):
    assert block_announce(payload) is not None


@pytest.mark.parametrize(
    "payload",
    [
        None, 0, False, [], "", "5", "x", "[1]",
        {"headers": 5}, {"headers": "abc"}, {"tip_hash": 5}, {"block_hash": ["x"]},
    ],
)
def test_block_announce_rejects(payload):
    assert block_announce(payload) is None


_ADVERT = {
    "dht_peers": [{"peer_id": "p", "addrs": ["/ip4/127.0.0.1/tcp/1"]}],
    "dht_providers": [{"key": "/state/x", "providers": [{"peer_id": "p", "addrs": []}]}],
}


@pytest.mark.parametrize("payload", [{}, {"dht_peers": [], "dht_providers": []}, _ADVERT])
def test_peer_advert_accepts(payload):
    assert peer_advert(payload) is payload


@pytest.mark.parametrize(
    "payload",
    [
        "{}", "x", 7, [1], None,
        {"dht_peers": 5}, {"dht_peers": None},
        {"dht_providers": 5}, {"dht_providers": None}, {"dht_providers": [5]},
        {"dht_providers": [{"key": 5}]},
        {"dht_providers": [{"key": "k", "providers": 5}]},
        {"dht_providers": [{"key": "k", "providers": None}]},
        {"dht_providers": [{"key": "k", "providers": "ab"}]},
        {"dht_providers": [{"key": "k", "providers": {"a": 1}}]},
        {"dht_providers": [{"key": "k", "providers": [5]}]},
    ],
)
def test_peer_advert_rejects(payload):
    assert peer_advert(payload) is None


def test_decode_tx_payload_accepts_dict_and_strings():
    d = {"tx_type": "user_tx", "n": 1}
    s = json.dumps(d)
    assert decode_tx_payload(d) == ('{"n":1,"tx_type":"user_tx"}', d)
    assert decode_tx_payload(s) == (s, d)
    assert decode_tx_payload("json:" + s) == (s, d)


@pytest.mark.parametrize(
    "payload",
    [
        {}, "", None, 0, 5, [1], "5", "[1]",
        json.dumps(["update_id", "approve", {"tx_type": "consensus_rule_vote"}]),
        "json:[1]", DEEP,
        pytest.param('{"a": "\ud800"}', id="lone-surrogate"),
    ],
)
def test_decode_tx_payload_rejects(payload):
    assert decode_tx_payload(payload) is None


def _object_of_size(n):
    base = len(json.dumps({"p": ""}))
    return json.dumps({"p": "a" * (n - base)})


def test_decode_tx_payload_size_cap_boundary():
    at_cap = _object_of_size(TAU_GOSSIP_MAX_RAW_TX_BYTES)
    assert len(at_cap.encode("utf-8")) == TAU_GOSSIP_MAX_RAW_TX_BYTES
    assert decode_tx_payload(at_cap) is not None
    assert decode_tx_payload(_object_of_size(TAU_GOSSIP_MAX_RAW_TX_BYTES + 1)) is None


def test_decode_tx_payload_rejects_oversized_dict():
    assert decode_tx_payload({"p": "a" * TAU_GOSSIP_MAX_RAW_TX_BYTES}) is None
