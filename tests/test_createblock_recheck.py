"""The miner proposal of createblock rechecks a refused step on a full-width worker.

The proposal and its rebuild are the real ones of `_speculative_proposal`. Only the
worker processes are fakes, so no node and no native engine runs.
"""
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import tau_journal as tj
import tau_session
import tau_speculation as spec
from commands import createblock

import test_worker_lost as wl
from test_tau_speculation import _fake_worker
from test_worker_followups import ACCEPTED, REFUSED, _answers


class _Spawns:
    """`WorkerSession.spawn` with fake workers: the n-th spawn answers with the
    n-th body, and each spawn after the list refuses."""

    def __init__(self, tmp_path, bodies):
        self.tmp_path = tmp_path
        self.bodies = list(bodies)
        self.calls = []
        self.sessions = []

    def __call__(self, baseline_spec, *, cwd=None, env=None, trace=None,
                 normalize=None, allocation=None, plan=None):
        index = len(self.sessions)
        body = self.bodies[index] if index < len(self.bodies) else _answers(**REFUSED)
        worker = _fake_worker(self.tmp_path, body, name=f"spawn_{index}.py")
        session = tau_session.WorkerSession(spec.SpeculationSession(worker=worker),
                                            allocation=allocation, plan=plan)
        self.calls.append({"trace": trace, "allocation": allocation, "plan": plan})
        self.sessions.append(session)
        return session


@pytest.fixture
def miner(tmp_path):
    """The real miner proposal, with the spawned workers of the test."""
    def build(recheck_body):
        spawns = _Spawns(tmp_path, [_answers(**REFUSED), recheck_body])
        patches = [
            patch("tau_authority.owner", return_value=MagicMock(enabled=False)),
            patch("tau_manager.tau_test_mode", False),
            patch("tau_manager.tau_direct_interface", object()),
            patch("chain_state.get_tau_restore_plan", return_value=[]),
            patch.object(createblock, "_program_baseline", return_value="baseline"),
            patch.object(tau_session.WorkerSession, "spawn", spawns),
        ]
        for p in patches:
            p.start()
        started.extend(patches)
        proposal = createblock._speculative_proposal(candidate_rules=[])
        assert proposal is not None
        proposal.lifecycle = wl._proposal(None).lifecycle
        return proposal, spawns

    started = []
    built = []

    def make(recheck_body):
        built.append(build(recheck_body))
        return built[-1]

    yield make
    for p in reversed(started):
        p.stop()
    for _, spawns in built:
        for session in spawns.sessions:
            session.dispose()


def _assert_rechecked(spawns):
    """The second spawn is the recheck: it got the recheck allocator, and the
    recheck disposed it through `on_spawn`."""
    assert spawns.calls[1]["allocation"].context_id.startswith("recheck-")
    assert spawns.sessions[1]._spec._proc.wait(timeout=10) is not None


def test_the_miner_rejects_a_step_that_the_full_width_worker_refuses_too(
        temp_database, miner):
    proposal, spawns = miner(_answers(**REFUSED))
    result = wl._apply(proposal.session, proposal, wl._transfer_tx())
    assert [tx["tx_id"] for tx in result.rejected_transactions] == ["t1"], result
    _assert_rechecked(spawns)


def test_the_miner_gives_no_reject_when_only_the_shrunk_worker_refuses(
        temp_database, miner):
    proposal, spawns = miner(_answers(**ACCEPTED))
    with pytest.raises(tau_session.StepRefusedLocally,
                       match="only the shrunk evaluator"):
        wl._apply(proposal.session, proposal, wl._transfer_tx())
    _assert_rechecked(spawns)


def test_the_miner_rebuild_replays_extra_and_disposes_its_worker_when_it_fails(
        temp_database, miner):
    proposal, spawns = miner(_answers(**REFUSED))
    step = SimpleNamespace(kind=tj.STEP, inputs={1: "5"}, seq=0)
    with pytest.raises(tau_session.StepRefused):
        proposal._rebuild(proposal.journal, proposal.plan, extra=[step])
    assert spawns.sessions[1]._spec._proc.wait(timeout=10) is not None
