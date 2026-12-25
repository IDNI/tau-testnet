"""The header proposer_pubkey of a block is 96 lowercase hex digits.

The proposer key is the fee account of the block when no beneficiary is set.
Balances use the key text as the account name, so one key has one spelling.
The own miner key is lowercase after the config load, so a miner key that an
operator writes in upper case still makes valid blocks.
"""
import time
from unittest.mock import patch

import pytest

import block as block_mod
import chain_state
import config
import tau_manager
from block import Block
from bls_keys import SK_BOB, SK_MALLORY, pubkey_hex, sign_header
from consensus.engine import ActiveConsensusView, TauConsensusEngine
from errors import ConfigurationError

import test_replay_verdict as trv
from test_replay_verdict import node  # noqa: F401  (fixture)

REAL_VERIFY = TauConsensusEngine.verify_block_header
PROPOSER = pubkey_hex(SK_MALLORY)


def _one_letter_upper(key):
    i = next(i for i, c in enumerate(key) if c.isalpha())
    return key[:i] + key[i].upper() + key[i + 1:]


BAD_FORMS = {
    "upper": str.upper,
    "one-letter-upper": _one_letter_upper,
}


# --- the header check -------------------------------------------------------

def _signed_block(proposer):
    blk = Block.create(block_number=10, previous_hash="00" * 32, transactions=[],
                       proposer_pubkey=proposer, timestamp=1234567890)
    blk.consensus_proof = sign_header(blk.header, SK_MALLORY)
    return blk


def _view(mode):
    return ActiveConsensusView(
        target_height=10,
        consensus_rules="always ( o6[t]:bv[16] = i10[t]:bv[16] ).",
        active_validators=[bytes.fromhex(PROPOSER)],
        mechanism_specific_metadata={"poa": True, "eligibility_mode": mode},
        parent_balances={PROPOSER: 100},
    )


def _verify(blk, mode):
    proof_ok = blk.verify_consensus_proof()
    with patch("tau_manager.tau_ready") as ready, \
         patch("tau_manager.communicate_with_tau_multi", return_value={6: "1", 7: "1"}), \
         patch("tau_manager.communicate_with_tau", return_value="1"):
        ready.is_set.return_value = True
        if mode == "legacy":
            return TauConsensusEngine().verify_block_header(blk)
        return TauConsensusEngine().verify_block_header(
            _view(mode), blk, {"proof_ok": proof_ok})


MODES = ["legacy", "validator_set", "tau_validator_set", "stake"]


@pytest.mark.parametrize("form", list(BAD_FORMS))
def test_the_signature_check_alone_takes_another_spelling(form):
    assert _signed_block(BAD_FORMS[form](PROPOSER)).verify_consensus_proof() is True


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("form", list(BAD_FORMS))
def test_the_header_check_refuses_a_proposer_key_that_is_not_lowercase(mode, form):
    assert _verify(_signed_block(BAD_FORMS[form](PROPOSER)), mode) is False


@pytest.mark.parametrize("mode", MODES)
def test_the_header_check_accepts_the_lowercase_proposer_key(mode):
    assert _verify(_signed_block(PROPOSER), mode) is True


# --- live apply and replay --------------------------------------------------

@pytest.fixture
def proposer_is_validator(monkeypatch):
    """The engine falls back to this set when the lifecycle has none."""
    monkeypatch.setattr(config, "MINER_PUBKEYS", [PROPOSER])


def _commit_as(proposer, ts):
    with patch.object(trv, "PROPOSER", proposer):
        return trv._commit([], ts)[0]


def _try_commit_as(proposer, ts):
    head = trv.db.get_canonical_head()
    with patch.object(trv, "PROPOSER", proposer):
        blk, _ = trv._build([], head["block_hash"],
                            head["header"]["block_number"] + 1, ts)
    return chain_state.process_new_block(blk)


@pytest.mark.parametrize("node", ["mock"], indirect=True)
@pytest.mark.parametrize("form", list(BAD_FORMS))
def test_live_apply_refuses_a_header_proposer_key_that_is_not_lowercase(
        node, proposer_is_validator, form):
    ts = int(time.time()) - 1000
    with patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY):
        assert _try_commit_as(BAD_FORMS[form](PROPOSER), ts) is False
        assert _try_commit_as(PROPOSER, ts) is True


@pytest.mark.parametrize("node", ["mock"], indirect=True)
@pytest.mark.parametrize("form", ["canonical", *BAD_FORMS])
def test_replay_refuses_a_stored_header_proposer_key_that_is_not_lowercase(
        node, proposer_is_validator, form):
    spell = BAD_FORMS.get(form, lambda key: key)
    ts = int(time.time()) - 1000
    _commit_as(PROPOSER, ts)
    stored = _commit_as(spell(PROPOSER), ts + 10)
    with patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY):
        result = chain_state.rebuild_state_from_blockchain(0)
    if form == "canonical":
        assert result.ok, result.reason
        return
    assert not result.ok
    assert result.stopped_at_block == 2
    assert result.refused_block == stored.block_hash


# --- replay while Tau is not ready ------------------------------------------
# The header checks that need no Tau still run in this branch.

def _rebuild_without_tau():
    tau_manager.tau_ready.clear()
    try:
        with patch.object(tau_manager.tau_ready, "wait", return_value=False), \
             patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY):
            return chain_state.rebuild_state_from_blockchain(0)
    finally:
        tau_manager.tau_ready.set()


def _store_block_2(txs=(), proposer=PROPOSER, proof=None):
    ts = int(time.time()) - 1000
    _commit_as(PROPOSER, ts)
    head = trv.db.get_canonical_head()
    with patch.object(trv, "PROPOSER", proposer):
        blk, _ = trv._build(list(txs), head["block_hash"], 2, ts + 10)
    if proof is not None:
        blk.consensus_proof = proof
    assert chain_state.process_new_block(blk)
    return blk


def _rule_tx(sequence):
    return trv._tx({"0": "always (o13[t]:bv[16] = { #x%04x }:bv[16])." % sequence},
                   sequence_number=sequence, expire_at_height=5000)


RULE_BUDGET = TauConsensusEngine._view_rule_tx_budget(None)

# Each case gives the stored block 2 and whether the refusal reads only the
# block. A refusal that reads the active view records no block.
NO_TAU_REFUSALS = {
    **{f"proposer-key-{form}": (lambda spell=spell: _store_block_2(
        proposer=spell(PROPOSER)), True) for form, spell in BAD_FORMS.items()},
    "empty-proof": (lambda: _store_block_2(proof=""), True),
    "not-a-validator": (lambda: _store_block_2(proposer=pubkey_hex(SK_BOB)), False),
    "over-the-rule-budget": (lambda: _store_block_2(
        txs=[_rule_tx(n) for n in range(RULE_BUDGET + 1)]), False),
}


@pytest.mark.parametrize("node", ["mock"], indirect=True)
@pytest.mark.parametrize("case", list(NO_TAU_REFUSALS))
def test_replay_without_tau_refuses_a_header_that_fails_a_check_with_no_tau(
        node, proposer_is_validator, case):
    store, reads_only_the_block = NO_TAU_REFUSALS[case]
    stored = store()
    result = _rebuild_without_tau()
    assert not result.ok
    assert (result.stopped_at_block, result.reason) == (2, "header verification failed")
    assert result.refused_block == (stored.block_hash if reads_only_the_block else "")


@pytest.mark.parametrize("node", ["mock"], indirect=True)
def test_replay_without_tau_replays_a_valid_chain(node, proposer_is_validator, capsys):
    stored = _store_block_2()
    capsys.readouterr()
    result = _rebuild_without_tau()
    assert result.ok, result.reason
    assert chain_state._canonical_head_hash == stored.block_hash
    out = capsys.readouterr().out
    for number in (1, 2):
        assert ("Tau unavailable during rebuild; skipping the Tau header checks "
                f"for block #{number}.") in out


def _genesis_is_another_block():
    stored = trv.db.get_canonical_blocks_at_or_after_height

    def rows(height):
        blocks = stored(height)
        return [dict(blocks[0], block_hash="ef" * 32), *blocks[1:]]

    return patch.object(trv.db, "get_canonical_blocks_at_or_after_height", rows)


@pytest.mark.parametrize("tau", ["ready", "not-ready"])
def test_replay_refuses_a_block_0_that_is_not_the_genesis(node, proposer_is_validator, tau):
    _store_block_2()
    with _genesis_is_another_block(), \
         patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY):
        if tau == "ready":
            result = chain_state.rebuild_state_from_blockchain(0)
        else:
            result = _rebuild_without_tau()
    assert not result.ok
    assert (result.stopped_at_block, result.reason, result.refused_block) == \
        (0, "block 0 does not match the genesis hash", "")


# --- the own miner key ------------------------------------------------------

@pytest.fixture
def reload_with(monkeypatch, tmp_path):
    """Reload the settings with these TAU_* values; the test settings after."""
    missing = str(tmp_path / "no-such.pub")

    def reload(**env):
        env.setdefault("TAU_MINER_PUBKEY_PATH", missing)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return config.reload_settings(env="test")

    yield reload
    for name in ("TAU_MINER_PUBKEY", "TAU_MINER_PUBKEYS", "TAU_MINER_PUBKEY_PATH"):
        monkeypatch.delenv(name, raising=False)
    config.reload_settings(env="test")


def _key_file(tmp_path, text):
    path = tmp_path / "miner.pub"
    path.write_text(text)
    return str(path)


MINER_SOURCES = {
    "env": lambda tmp_path, key: {"TAU_MINER_PUBKEY": f" {key}\n"},
    "file": lambda tmp_path, key: {"TAU_MINER_PUBKEY_PATH": _key_file(tmp_path, key + "\n")},
}


@pytest.mark.parametrize("source", list(MINER_SOURCES))
@pytest.mark.parametrize("form", list(BAD_FORMS))
def test_the_own_miner_key_is_lowercase_after_the_load(reload_with, tmp_path, source, form):
    reload_with(**MINER_SOURCES[source](tmp_path, BAD_FORMS[form](PROPOSER)))
    assert config.MINER_PUBKEY == PROPOSER
    assert config.settings.authority.miner_pubkey == PROPOSER


@pytest.mark.parametrize("form", list(BAD_FORMS))
def test_each_validator_key_is_lowercase_after_the_load(reload_with, form):
    other = "b" * 96
    reload_with(TAU_MINER_PUBKEYS=f"{BAD_FORMS[form](PROPOSER)}, {other.upper()}")
    assert config.MINER_PUBKEYS == [PROPOSER, other]
    assert TauConsensusEngine()._validators == [PROPOSER, other]


SPACES_INSIDE = "abcd" + " ab" * 30 + "ab"


@pytest.mark.parametrize("source", list(MINER_SOURCES))
def test_an_own_miner_key_with_spaces_inside_is_refused(reload_with, tmp_path, source):
    with pytest.raises(ConfigurationError, match="miner_pubkey "):
        reload_with(**MINER_SOURCES[source](tmp_path, SPACES_INSIDE))


def test_a_validator_key_with_spaces_inside_is_refused(reload_with):
    with pytest.raises(ConfigurationError, match="miner_pubkeys\\[0\\]"):
        reload_with(TAU_MINER_PUBKEYS=SPACES_INSIDE)


@pytest.mark.parametrize("edge", [" {}", "{}\n", "  {} \n"])
def test_a_validator_key_with_whitespace_only_at_its_ends_loads(reload_with, edge):
    reload_with(TAU_MINER_PUBKEYS=edge.format(PROPOSER))
    assert config.MINER_PUBKEYS == [PROPOSER]


@pytest.mark.parametrize("node", ["mock"], indirect=True)
@pytest.mark.parametrize("source", list(MINER_SOURCES))
def test_an_upper_case_miner_key_makes_a_valid_block(node, reload_with, tmp_path, source):
    reload_with(**MINER_SOURCES[source](tmp_path, PROPOSER.upper()))
    ts = int(time.time()) - 1000
    with patch.object(TauConsensusEngine, "verify_block_header", REAL_VERIFY):
        blk = _commit_as(config.MINER_PUBKEY, ts)
    assert blk.header.proposer_pubkey == PROPOSER
    assert block_mod.Block.from_dict(blk.to_dict()).header.proposer_pubkey == PROPOSER
