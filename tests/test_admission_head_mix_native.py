"""One admission must read one head.

A block commit writes the journal and the canonical rows first, and publishes
the memory state second. An admission in between replays the journal of the
new head, but reads the balance and the sequence of the old head.

The case here is refused at both heads. At the old head the sender's history
policy asks a fee above the fee limit. The block spends the sender's balance,
so at the new head the funds are too low.
"""
import json
import threading

import pytest
from unittest.mock import patch

import chain_state
import db
from commands import sendtx

from test_admission_isolation_native import (  # noqa: F401 - fixtures
    HIGH_FEE_LIMIT, _history_policy, _mine, _mining_allowed, _native_available,
    _recipient, _sender, _signed, _submit, _transfer, authority,
)

pytestmark = [
    pytest.mark.skipif(not _native_available(), reason="native tau module not built"),
    pytest.mark.usefixtures("allow_history_rules"),
]

#: The amount of the last committed step decides the fee of the next transfer.
EXPENSIVE, CHEAP = 7, 5
WINDOW_SECONDS = 120


class AdmittedFromTwoHeads(AssertionError):
    """The one failure that the xfail mark accepts. Each other error fails."""


def _two_heads():
    """Commit the policy and a step of EXPENSIVE, then queue a transfer of CHEAP
    by the owner. Returns the owner and the amount of a transfer that uses all
    of its balance but the cheap fee."""
    s_sk, s_pk = _sender("head_mix_owner")
    t_sk, t_pk = _sender("head_mix_bystander")
    assert _submit(s_sk, s_pk, {"0": _history_policy(s_pk, "%06x" % EXPENSIVE)}).get("ok")
    _mine()
    assert _submit(t_sk, t_pk, _transfer(t_pk, _recipient("head_mix_sink"), EXPENSIVE)).get("ok")
    _mine()
    spend = _submit(s_sk, s_pk, _transfer(s_pk, _recipient("head_mix_spend"), CHEAP))
    assert spend.get("ok"), spend
    amount = chain_state.get_committed_spendable_balance(s_pk) - 100
    return s_sk, s_pk, amount


def _late(sk, pk, amount, *, dry_run=False):
    """A transfer of `amount` with a fee limit below the expensive fee."""
    seq = chain_state.get_sequence_number(pk)
    pending = db.get_pending_sequence(pk)
    if pending is not None and pending >= seq:
        seq = pending + 1
    tx = _signed(sk, pk, _transfer(pk, _recipient("head_mix_late"), amount), seq,
                 HIGH_FEE_LIMIT)
    return sendtx.queue_transaction(json.dumps(tx), propagate=False, dry_run=dry_run)


def test_the_late_transfer_is_refused_at_each_head(authority):
    """The control: without the window, each head refuses the transfer."""
    s_sk, s_pk, amount = _two_heads()
    old = _late(s_sk, s_pk, amount, dry_run=True)
    assert not old.get("ok") and old.get("code") == "FEE_LIMIT_TOO_LOW", old
    _mine()
    new = _late(s_sk, s_pk, amount, dry_run=True)
    assert not new.get("ok") and new.get("code") == "INSUFFICIENT_FUNDS", new


@pytest.mark.xfail(strict=True, raises=AdmittedFromTwoHeads, reason=(
    "admission replays the journal of the new head and reads the balance of "
    "the old head while a block commit publishes its memory state"))
def test_admission_between_the_journal_write_and_the_publish_reads_one_head(authority):
    s_sk, s_pk, amount = _two_heads()
    old_head = chain_state.get_committed_head_hash()

    entered, release = threading.Event(), threading.Event()
    real_publish = chain_state._publish_block_state

    def held_publish(next_snapshot, block):
        entered.set()
        release.wait(WINDOW_SECONDS)
        return real_publish(next_snapshot, block)

    mined, errors = [], []

    def mine():
        try:
            mined.append(_mine())
        except BaseException as exc:
            errors.append(exc)

    with patch.object(chain_state, "_publish_block_state", held_publish):
        miner = threading.Thread(target=mine, name="head-mix-miner", daemon=True)
        miner.start()
        try:
            assert entered.wait(WINDOW_SECONDS), errors or "the block never reached its publish"
            # The window: the journal and the canonical rows are at the new
            # head, the memory state is still at the old head.
            assert db.get_canonical_head_block()["block_hash"] != old_head
            assert chain_state.get_committed_head_hash() == old_head
            late = _late(s_sk, s_pk, amount)
        finally:
            release.set()
            miner.join(WINDOW_SECONDS)
    assert not errors, errors
    assert chain_state.get_committed_head_hash() != old_head

    if late.get("ok"):
        raise AdmittedFromTwoHeads(
            "admitted from the journal of the new head and the balance of the "
            f"old head, while each head refuses it: {late}")
