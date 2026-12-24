"""A `tx_type` that is an array or an object gets the refusal of an unknown type."""
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from commands import checktx, sendtx
from test_peer_text_limits import _envelope, network_service  # noqa: F401

BAD_TYPES = [["x"], {"a": 1}, [], {}]


def _refusal(tx_type) -> dict:
    return {
        "ok": False,
        "code": "TX_REJECTED",
        "message": f"Unknown or legacy tx_type explicitly rejected natively: {tx_type}",
        "details": {"tx_type": str(tx_type)},
    }


@pytest.mark.parametrize("tx_type", [*BAD_TYPES, 5, None, "x"], ids=repr)
def test_queue_transaction_refuses_the_type(tx_type):
    blob = json.dumps(_envelope(tx_type=tx_type))
    assert sendtx.queue_transaction(blob) == _refusal(tx_type)


@pytest.mark.parametrize("command, module", [("sendtx", sendtx), ("checktx", checktx)])
@pytest.mark.parametrize("tx_type", BAD_TYPES, ids=repr)
def test_the_command_answers_with_the_refusal(command, module, tx_type):
    blob = json.dumps(_envelope(tx_type=tx_type))
    answer = json.loads(module.execute(f"{command} {blob}", None))
    assert answer["error"]["code"] == "TX_REJECTED"
    assert answer["error"]["message"] == _refusal(tx_type)["message"]


@pytest.mark.trio
@pytest.mark.parametrize("tx_type", BAD_TYPES, ids=repr)
async def test_the_tx_stream_answers_with_the_refusal(network_service, tx_type):  # noqa: F811
    network_service._queue_tx = lambda payload, **kwargs: sendtx.queue_transaction(payload, **kwargs)
    request = json.dumps({"tx": json.dumps(_envelope(tx_type=tx_type))}).encode()
    stream = MagicMock(read=AsyncMock(return_value=request), write=AsyncMock(), close=AsyncMock())
    await network_service._handle_tx(stream)
    stream.write.assert_awaited_once()
    assert json.loads(stream.write.await_args.args[0]) == {"ok": True, "result": _refusal(tx_type)}
