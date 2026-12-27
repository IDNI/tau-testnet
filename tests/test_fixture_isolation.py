"""The shared fixtures give each test the process state that it starts from: the
fake engine gets none of the state of an earlier interpreter in tau_manager, and
isolated_chain_state gives back the chain_state globals that a test changes."""
import pytest

import chain_state
import tau_evaluator_state as tes
import tau_manager
import test_staged_reorg as staged
from conftest import chain_state_globals_restored
from test_replay_state_isolation import engine  # noqa: F401 - the engine fixture

WIDTHS, OUT_OF_SERVICE = "i3_typed_at_full_width", "out_of_service"

REBOUND_GLOBALS = ("_sweep_owed", "_committed_head_hashes", "_genesis_faucet_amount",
                   "_genesis_approval_slots_active", "_dht_client")


@pytest.fixture
def interpreter_leftovers(request, monkeypatch):
    """What a real interpreter leaves after a rule that types i3 at full width,
    or after an aborted replay."""
    state = tes.EvaluatorState()
    shrunk, prepared = frozenset(), None
    if request.param == WIDTHS:
        state.set_encoding(tes.qualified(tes.INPUT, 3), tes.StreamEncoding(
            canonical_width=384, runtime_width=384, encoding=tes.PLAIN))
        shrunk, prepared = frozenset({3}), object()
    monkeypatch.setattr(tau_manager, "_evaluator_state", state)
    monkeypatch.setattr(tau_manager, "_runtime_shrunk_streams", shrunk)
    monkeypatch.setattr(tau_manager, "_current_prepared_spec", prepared)
    was_out_of_service = tau_manager.inprocess_out_of_service.is_set()
    if request.param == OUT_OF_SERVICE:
        tau_manager.inprocess_out_of_service.set()
    yield state
    if not was_out_of_service:
        tau_manager.inprocess_out_of_service.clear()


@pytest.mark.parametrize("interpreter_leftovers", [WIDTHS, OUT_OF_SERVICE], indirect=True)
def test_the_fake_engine_starts_without_the_leftovers(interpreter_leftovers, fake_engine):
    assert tau_manager.get_evaluator_state() is not interpreter_leftovers
    assert len(tau_manager.get_evaluator_state().process) == 0
    assert tau_manager.get_runtime_shrunk_streams() == frozenset()
    assert tau_manager._current_prepared_spec is None
    assert tau_manager.inprocess_ready()


@pytest.fixture
def out_of_service_before(request):
    """Set the flag before fake_engine, and check it after the teardown of fake_engine."""
    was_out_of_service = tau_manager.inprocess_out_of_service.is_set()
    if request.param:
        tau_manager.inprocess_out_of_service.set()
    else:
        tau_manager.inprocess_out_of_service.clear()
    yield
    try:
        assert tau_manager.inprocess_out_of_service.is_set() is request.param
    finally:
        if was_out_of_service:
            tau_manager.inprocess_out_of_service.set()
        else:
            tau_manager.inprocess_out_of_service.clear()


# The teardown of out_of_service_before holds the check, because fake_engine,
# which comes after it, ends first.
@pytest.mark.parametrize("out_of_service_before", [True, False], indirect=True)
def test_the_fake_engine_gives_back_the_service_flag(out_of_service_before, fake_engine):
    assert not tau_manager.inprocess_out_of_service.is_set()


@staged.needs_proc_tasks
@pytest.mark.parametrize("engine", ["mock"], indirect=True)
@pytest.mark.parametrize("interpreter_leftovers", [WIDTHS, OUT_OF_SERVICE], indirect=True)
def test_a_mock_reorg_after_the_leftovers(interpreter_leftovers, engine):  # noqa: F811
    staged.test_a_failed_reorg_then_the_next_block_and_a_restart(engine)


def _chain_state_globals():
    return (*(getattr(chain_state, name) for name in REBOUND_GLOBALS),
            chain_state._refused_blocks, dict(chain_state._refused_blocks))


@pytest.fixture(scope="module")
def globals_before_the_change():
    return _chain_state_globals()


def test_a_change_of_the_chain_state_globals(globals_before_the_change, isolated_chain_state):
    for name in REBOUND_GLOBALS:
        setattr(chain_state, name, object())
    chain_state._record_refused_block("cd" * 32)
    assert _chain_state_globals() != globals_before_the_change


@pytest.mark.parametrize("name", [*REBOUND_GLOBALS, "_refused_blocks"])
def test_the_fixture_gives_back_the_chain_state_globals(name):
    before = getattr(chain_state, name)
    contents = dict(before) if isinstance(before, dict) else None
    # The guard puts the global back also when the fixture misses it.
    with pytest.MonkeyPatch.context() as guard:
        guard.setattr(chain_state, name, before)
        try:
            with pytest.MonkeyPatch.context() as mp, chain_state_globals_restored(mp):
                if contents is None:
                    setattr(chain_state, name, object())
                else:
                    chain_state._record_refused_block("ef" * 32)
                    assert before != contents
            assert getattr(chain_state, name) is before
            assert contents is None or before == contents
        finally:
            if contents is not None:
                before.clear()
                before.update(contents)
