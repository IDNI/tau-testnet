"""A `tx_type` or `tx_id` that is an array or an object is refused with a reason."""
import json
import logging
from unittest.mock import MagicMock, patch

import pytest

import chain_state
import db
from block import Block
from bls_keys import SK_ALICE, signed_block
from consensus import tx_checks
from consensus.engine import TauConsensusEngine
from test_block_production_serialization import _mining_allowed
from test_json_number_rule import _parent_snapshot
from test_peer_text_limits import _envelope, network_service  # noqa: F401

BAD_KEYS = [("tx_type", ["x"]), ("tx_type", {"a": 1}), ("tx_type", []), ("tx_type", {}),
            ("tx_id", ["x"]), ("tx_id", {"a": 1})]
USABLE_KEYS = [("tx_type", 5), ("tx_type", None), ("tx_type", "x"),
               ("tx_id", 5), ("tx_id", None), ("tx_id", "x"), ("tx_id", []), ("tx_id", {})]


def _received_block(**over) -> Block:
    blk = signed_block(SK_ALICE, block_number=1, previous_hash=db.get_genesis_hash(),
                       transactions=[_envelope(**over)], timestamp=1_700_000_000)
    return Block.from_dict(json.loads(json.dumps(blk.to_dict())))


@pytest.mark.parametrize("field, value", BAD_KEYS)
def test_the_reason_names_the_transaction_and_the_field(field, value):
    reason = tx_checks.block_key_error([_envelope(), _envelope(**{field: value})])
    assert reason == f"transaction #2: {field} is an array or an object"


@pytest.mark.parametrize("field, value", USABLE_KEYS)
def test_a_usable_key_gives_no_reason(field, value):
    assert tx_checks.block_key_error([_envelope(**{field: value})]) is None


@pytest.mark.parametrize("transactions", [None, [], ["x"], [None], [["x"]]])
def test_a_body_with_no_transaction_object_gives_no_reason(transactions):
    assert tx_checks.block_key_error(transactions) is None


@pytest.mark.parametrize("field, value", BAD_KEYS)
def test_process_new_block_refuses_the_block(node_state, field, value):
    blk = _received_block(**{field: value})
    with _mining_allowed(), patch.object(chain_state.logger, "error") as log_error:
        assert chain_state.process_new_block(blk) is False
    assert db.get_block_by_hash(blk.block_hash) is None
    assert any(f"{field} is an array" in str(call.args) for call in log_error.call_args_list)


@pytest.mark.parametrize("field, value", USABLE_KEYS)
def test_process_new_block_still_applies_a_usable_key(node_state, field, value):
    applied = []
    real = TauConsensusEngine.apply_block

    def record(self, *args, **kwargs):
        result = real(self, *args, **kwargs)
        applied.append([outcome.status for outcome in result.outcomes])
        return result

    with _mining_allowed(), patch.object(TauConsensusEngine, "apply_block", record):
        chain_state.process_new_block(_received_block(**{field: value}))
    assert applied == [["invalid"]]


@pytest.mark.parametrize("field, value", BAD_KEYS)
def test_apply_refuses_the_block(node_state, field, value):
    with pytest.raises(ValueError, match=f"{field} is an array or an object"):
        TauConsensusEngine().apply_block(
            MagicMock(), _received_block(**{field: value}), _parent_snapshot())


@pytest.mark.parametrize("field, value", BAD_KEYS)
def test_a_rebuild_stops_at_the_block(node_state, field, value):
    blk = _received_block(**{field: value})
    with _mining_allowed(), patch(
        "db.get_canonical_blocks_at_or_after_height", return_value=[blk.to_dict()],
    ):
        result = chain_state.rebuild_state_from_blockchain(start_block=1)
    assert not result.ok
    assert f"{field} is an array or an object" in result.reason


@pytest.mark.trio
@pytest.mark.parametrize("tx_type", [["x"], {"a": 1}, [], {}], ids=repr)
async def test_gossip_drops_the_transaction(network_service, caplog, tx_type):  # noqa: F811
    with caplog.at_level(logging.DEBUG, logger="network.service"):
        await network_service._on_transaction_gossip({"payload": _envelope(tx_type=tx_type)})
    network_service._queue_tx.assert_not_called()
    assert any("bad tx_type" in record.getMessage() for record in caplog.records)
