import os
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

import config
import db
from consensus.engine import TauConsensusEngine

ORIGINAL_QUERY_ELIGIBILITY = TauConsensusEngine.query_eligibility
ORIGINAL_VERIFY_BLOCK_HEADER = TauConsensusEngine.verify_block_header


def _reset_db(path: str, monkeypatch) -> None:
    config.set_database_path(path)
    monkeypatch.setattr(db, "_db_conn", None)
    db.init_db()


def test_query_eligibility_uses_consensus_abi_streams(monkeypatch):
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    original_path = config.STRING_DB_PATH
    try:
        _reset_db(path, monkeypatch)
        engine = TauConsensusEngine()
        pubkey = "a" * 96
        prev_hash = "b" * 64

        with patch("tau_manager.tau_ready.is_set", return_value=True), patch(
            "tau_manager.communicate_with_tau", return_value="1"
        ) as mock_tau:
            assert ORIGINAL_QUERY_ELIGIBILITY(engine, pubkey, 7, 123456, prev_hash) is True

        kwargs = mock_tau.call_args.kwargs
        assert kwargs["target_output_stream_index"] == 7
        streams = kwargs["input_stream_values"]
        assert streams[6] == "7"
        assert streams[7] == "123456"
        assert streams[10] == "1"
        assert streams[8].startswith("y")
        assert streams[9].startswith("y")
        assert streams[11].startswith("y")
        assert db.get_text_by_id(streams[8]) == pubkey
        assert db.get_text_by_id(streams[9]) == prev_hash
        assert db.get_text_by_id(streams[11]) == "{}"
    finally:
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        config.set_database_path(original_path)
        if os.path.exists(path):
            os.remove(path)


def test_verify_block_header_uses_o6_and_validates_bv_widths(monkeypatch):
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    original_path = config.STRING_DB_PATH
    try:
        _reset_db(path, monkeypatch)
        engine = TauConsensusEngine()
        block = SimpleNamespace(
            header=SimpleNamespace(
                proposer_pubkey="c" * 96,
                block_number=9,
                timestamp=654321,
                previous_hash="d" * 64,
                canonical_bytes=lambda: b"header",
            ),
            consensus_proof="deadbeef",
        )

        with patch("tau_manager.tau_ready.is_set", return_value=True), patch(
            "tau_manager.communicate_with_tau", return_value="1"
        ) as mock_tau:
            assert ORIGINAL_VERIFY_BLOCK_HEADER(engine, block, {"proof_ok": True}) is True

        kwargs = mock_tau.call_args.kwargs
        assert kwargs["target_output_stream_index"] == 6
        streams = kwargs["input_stream_values"]
        assert streams[6] == "9"
        assert streams[7] == "654321"
        assert streams[10] == "1"
        assert db.get_text_by_id(streams[8]) == "c" * 96
        assert db.get_text_by_id(streams[9]) == "d" * 64
        assert db.get_text_by_id(streams[11]) == "{}"

        try:
            engine._build_consensus_input_streams(
                proposer_pubkey="c" * 96,
                block_number=1 << 64,
                timestamp=1,
                previous_hash="d" * 64,
                proof_ok=True,
                claims={},
            )
            assert False, "Expected width validation failure for block_number"
        except ValueError as exc:
            assert "bv[64]" in str(exc)
    finally:
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        config.set_database_path(original_path)
        if os.path.exists(path):
            os.remove(path)


def test_verify_block_header_accepts_valid_bls_signature(monkeypatch):
    import hashlib
    from py_ecc.bls import G2Basic
    
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    original_path = config.STRING_DB_PATH
    try:
        _reset_db(path, monkeypatch)
        engine = TauConsensusEngine()
        
        # Generate BLS keypair
        priv = G2Basic.KeyGen(b"seed_must_be_32_bytes_long_12345")
        pubkey_bytes = G2Basic.SkToPk(priv)
        pubkey_hex = pubkey_bytes.hex()
        
        # Calculate signature over the block canonical bytes
        msg_bytes = b"header"
        msg_hash = hashlib.sha256(msg_bytes).digest()
        sig_bytes = G2Basic.Sign(priv, msg_hash)
        sig_hex = sig_bytes.hex()
        
        block = SimpleNamespace(
            header=SimpleNamespace(
                proposer_pubkey=pubkey_hex,
                block_number=9,
                timestamp=654321,
                previous_hash="d" * 64,
                canonical_bytes=lambda: msg_bytes,
            ),
            consensus_proof=sig_hex,
        )

        with patch("tau_manager.tau_ready.is_set", return_value=True), patch(
            "tau_manager.communicate_with_tau", return_value="require_bls_sig: true"
        ):
            assert ORIGINAL_VERIFY_BLOCK_HEADER(engine, block, {"proof_ok": True}) is True
    finally:
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        config.set_database_path(original_path)
        if os.path.exists(path):
            os.remove(path)


def test_verify_block_header_rejects_invalid_bls_signature(monkeypatch):
    import hashlib
    from py_ecc.bls import G2Basic
    
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    original_path = config.STRING_DB_PATH
    try:
        _reset_db(path, monkeypatch)
        engine = TauConsensusEngine()
        
        # Generate two different BLS keypairs
        priv_correct = G2Basic.KeyGen(b"seed_must_be_32_bytes_long_correct")
        pubkey_correct_bytes = G2Basic.SkToPk(priv_correct)
        pubkey_correct_hex = pubkey_correct_bytes.hex()
        
        priv_wrong = G2Basic.KeyGen(b"seed_must_be_32_bytes_long_wrong__")
        
        msg_bytes = b"header"
        msg_hash = hashlib.sha256(msg_bytes).digest()
        # Sign with wrong key
        sig_bytes = G2Basic.Sign(priv_wrong, msg_hash)
        sig_hex = sig_bytes.hex()
        
        block = SimpleNamespace(
            header=SimpleNamespace(
                proposer_pubkey=pubkey_correct_hex,
                block_number=9,
                timestamp=654321,
                previous_hash="d" * 64,
                canonical_bytes=lambda: msg_bytes,
            ),
            consensus_proof=sig_hex,
        )

        with patch("tau_manager.tau_ready.is_set", return_value=True), patch(
            "tau_manager.communicate_with_tau", return_value="require_bls_sig: true"
        ):
            assert ORIGINAL_VERIFY_BLOCK_HEADER(engine, block, {"proof_ok": True}) is False
    finally:
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        config.set_database_path(original_path)
        if os.path.exists(path):
            os.remove(path)


def test_build_consensus_input_streams_feeds_stake_and_mode(monkeypatch):
    """Phase 2 ABI v1.1: i14 (proposer stake, bv[64]) and i15 (eligibility mode,
    bv[16]) are always fed. Defaults are 0/0; real values pass through; a stake
    exceeding bv[64] raises (mirrors the block_number width check)."""
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    original_path = config.STRING_DB_PATH
    try:
        _reset_db(path, monkeypatch)
        engine = TauConsensusEngine()

        default = engine._build_consensus_input_streams(
            proposer_pubkey="c" * 96,
            block_number=1,
            timestamp=1,
            previous_hash="d" * 64,
            proof_ok=True,
            claims={},
        )
        assert default[14] == "0"
        assert default[15] == "0"

        stake = engine._build_consensus_input_streams(
            proposer_pubkey="c" * 96,
            block_number=1,
            timestamp=1,
            previous_hash="d" * 64,
            proof_ok=True,
            claims={},
            proposer_stake=200000,
            stake_mode=True,
        )
        assert stake[14] == "200000"
        assert stake[15] == "1"

        try:
            engine._build_consensus_input_streams(
                proposer_pubkey="c" * 96,
                block_number=1,
                timestamp=1,
                previous_hash="d" * 64,
                proof_ok=True,
                claims={},
                proposer_stake=1 << 64,
            )
            assert False, "Expected width validation failure for proposer_stake"
        except ValueError as exc:
            assert "bv[64]" in str(exc)
    finally:
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        config.set_database_path(original_path)
        if os.path.exists(path):
            os.remove(path)


def test_build_consensus_input_streams_gates_proposer_pubkey(monkeypatch):
    """ABI v1.2: i13 (proposer pubkey, bv[384]) is fed ONLY when the active rule
    needs it (tau_validator_set mode). Feeding a bv[384] value on every consensus
    step would make each eval pay wide-bitvector cost in stake / validator_set
    mode, where no rule references i13. The value is the WRAPPED literal form the
    shrink layer interns to the same id as the rule's equality constant."""
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    original_path = config.STRING_DB_PATH
    try:
        _reset_db(path, monkeypatch)
        engine = TauConsensusEngine()
        kwargs = dict(
            proposer_pubkey="c" * 96,
            block_number=1,
            timestamp=1,
            previous_hash="d" * 64,
            proof_ok=True,
            claims={},
        )

        assert 13 not in engine._build_consensus_input_streams(**kwargs)

        fed = engine._build_consensus_input_streams(feed_proposer_pubkey=True, **kwargs)
        assert fed[13] == "{ #x" + "c" * 96 + " }:bv[384]"
    finally:
        if db._db_conn:
            db._db_conn.close()
            db._db_conn = None
        config.set_database_path(original_path)
        if os.path.exists(path):
            os.remove(path)
