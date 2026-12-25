import os
import json
import sys
import tempfile
import pytest
from unittest.mock import patch

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scripts import gen_genesis

import os
import json
import sys
import tempfile
import shlex
import subprocess

def test_gen_genesis_fee_injection():
    script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "gen_genesis.py"))
    
    # Use temporary output files
    with tempfile.TemporaryDirectory() as tmpdir:
        # Base fee 10
        out_path_10 = os.path.join(tmpdir, "genesis_10.json")
        test_argv_10 = [
            "--validator-key", "a" * 96,
            "--genesis-rules-path", "genesis.tau",
            "--genesis-consensus-path", "genesis_consensus.tau",
            "--out", out_path_10,
            "--base-fee", "10"
        ]
        
        result_10 = subprocess.run(
            [sys.executable, script_path] + test_argv_10,
            capture_output=True,
            text=True,
            env=os.environ
        )
        assert result_10.returncode == 0, f"gen_genesis failed: {result_10.stderr}"

        assert os.path.exists(out_path_10)
        with open(out_path_10, "r") as f:
            genesis_data = json.load(f)
        consensus_rules = genesis_data.get("consensus_rules", "")
        assert "o9" in consensus_rules
        assert "#x00000a" in consensus_rules

        # Base fee 0
        out_path_0 = os.path.join(tmpdir, "genesis_0.json")
        test_argv_0 = [
            "--validator-key", "a" * 96,
            "--genesis-rules-path", "genesis.tau",
            "--genesis-consensus-path", "genesis_consensus.tau",
            "--out", out_path_0,
            "--base-fee", "0"
        ]
        
        result_0 = subprocess.run(
            [sys.executable, script_path] + test_argv_0,
            capture_output=True,
            text=True,
            env=os.environ
        )
        assert result_0.returncode == 0, f"gen_genesis failed: {result_0.stderr}"

        assert os.path.exists(out_path_0)
        with open(out_path_0, "r") as f:
            genesis_data = json.load(f)
        consensus_rules_0 = genesis_data.get("consensus_rules", "")
        assert "o9" not in consensus_rules_0
        assert "#x00000a" not in consensus_rules_0


def _run_gen_genesis(extra_argv, tmpdir):
    script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "gen_genesis.py"))
    out_path = os.path.join(tmpdir, "genesis.json")
    argv = [
        "--validator-key", "a" * 96,
        "--genesis-rules-path", "genesis.tau",
        "--genesis-consensus-path", "genesis_consensus.tau",
        "--out", out_path,
    ] + extra_argv
    result = subprocess.run(
        [sys.executable, script_path] + argv,
        capture_output=True, text=True, env=os.environ,
    )
    return result, out_path


def test_gen_genesis_vote_quorum_count_pinned():
    # Issue #18: a fixed-count quorum is accepted and pinned into consensus_meta.
    with tempfile.TemporaryDirectory() as tmpdir:
        result, out_path = _run_gen_genesis(["--vote-quorum", "count:2"], tmpdir)
        assert result.returncode == 0, f"gen_genesis failed: {result.stderr}"
        with open(out_path) as f:
            genesis_data = json.load(f)
        meta = genesis_data["consensus_meta"]["mechanism_specific_metadata"]
        assert meta["vote_quorum"] == "count:2"


def test_gen_genesis_rejects_malformed_vote_quorum():
    with tempfile.TemporaryDirectory() as tmpdir:
        result, _ = _run_gen_genesis(["--vote-quorum", "count:0"], tmpdir)
        assert result.returncode != 0
        assert "vote-quorum" in result.stderr.lower() or "vote_quorum" in result.stderr.lower()


def _run_gen_genesis_argv(argv, tmpdir, out_name="genesis.json"):
    script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "gen_genesis.py"))
    out_path = os.path.join(tmpdir, out_name)
    full = [
        "--genesis-rules-path", "genesis.tau",
        "--genesis-consensus-path", "genesis_consensus.tau",
        "--out", out_path,
    ] + argv
    result = subprocess.run(
        [sys.executable, script_path] + full,
        capture_output=True, text=True, env=os.environ,
    )
    return result, out_path


def test_gen_genesis_single_key_byte_identical_to_repeat():
    # Reproducibility: a single --validator-key invocation is deterministic.
    with tempfile.TemporaryDirectory() as tmpdir:
        r1, p1 = _run_gen_genesis_argv(["--validator-key", "a" * 96], tmpdir, "g1.json")
        r2, p2 = _run_gen_genesis_argv(["--validator-key", "a" * 96], tmpdir, "g2.json")
        assert r1.returncode == 0, r1.stderr
        assert r2.returncode == 0, r2.stderr
        with open(p1, "rb") as f:
            b1 = f.read()
        with open(p2, "rb") as f:
            b2 = f.read()
        assert b1 == b2
        with open(p1) as f:
            data = json.load(f)
        assert data["consensus_meta"]["active_validators"] == ["a" * 96]


def test_gen_genesis_three_validator_keys_sorted_and_reproducible():
    keys = ["c" * 96, "a" * 96, "b" * 96]  # deliberately unsorted
    argv = []
    for k in keys:
        argv += ["--validator-key", k]
    with tempfile.TemporaryDirectory() as tmpdir:
        r1, p1 = _run_gen_genesis_argv(argv, tmpdir, "m1.json")
        r2, p2 = _run_gen_genesis_argv(argv, tmpdir, "m2.json")
        assert r1.returncode == 0, r1.stderr
        with open(p1) as f:
            data = json.load(f)
        assert data["consensus_meta"]["active_validators"] == sorted(keys)
        # Reproducible.
        with open(p1, "rb") as f:
            b1 = f.read()
        with open(p2, "rb") as f:
            b2 = f.read()
        assert b1 == b2
        # State hash differs from the single-key artifact.
        r_single, p_single = _run_gen_genesis_argv(["--validator-key", "a" * 96], tmpdir, "single.json")
        with open(p_single) as f:
            single = json.load(f)
        assert data["block_0"]["header"]["state_hash"] != single["block_0"]["header"]["state_hash"]


def test_gen_genesis_mixed_privkey_and_key_deduped_sorted():
    G2Basic = pytest.importorskip("py_ecc.bls").G2Basic
    priv = "11" * 32
    derived = gen_genesis.derive_pubkey_from_privkey(priv)
    extra_key = "a" * 96
    with tempfile.TemporaryDirectory() as tmpdir:
        # Pass the derived pubkey explicitly too -> must dedupe to one entry.
        argv = [
            "--validator-privkey", priv,
            "--validator-key", extra_key,
            "--validator-key", derived,
        ]
        result, out_path = _run_gen_genesis_argv(argv, tmpdir)
        assert result.returncode == 0, result.stderr
        with open(out_path) as f:
            data = json.load(f)
        active = data["consensus_meta"]["active_validators"]
        assert active == sorted({extra_key.lower(), derived.lower()})
        assert derived.lower() in active


def test_gen_genesis_requires_a_validator_key():
    with tempfile.TemporaryDirectory() as tmpdir:
        script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "gen_genesis.py"))
        result = subprocess.run(
            [sys.executable, script_path,
             "--genesis-rules-path", "genesis.tau",
             "--genesis-consensus-path", "genesis_consensus.tau",
             "--out", os.path.join(tmpdir, "g.json")],
            capture_output=True, text=True, env=os.environ,
        )
        assert result.returncode != 0
        assert "validator-key" in result.stderr.lower() or "validator_key" in result.stderr.lower()


def test_gen_genesis_eligibility_mode_stake_pinned():
    # --eligibility-mode stake surfaces in mechanism_specific_metadata.
    with tempfile.TemporaryDirectory() as tmpdir:
        result, out_path = _run_gen_genesis(["--eligibility-mode", "stake"], tmpdir)
        assert result.returncode == 0, f"gen_genesis failed: {result.stderr}"
        with open(out_path) as f:
            genesis_data = json.load(f)
        meta = genesis_data["consensus_meta"]["mechanism_specific_metadata"]
        assert meta["eligibility_mode"] == "stake"


def test_gen_genesis_default_omits_eligibility_mode_byte_identical():
    # Hash-compat: the default eligibility mode must NOT appear in the artifact,
    # and passing the explicit default must produce a byte-identical genesis to
    # omitting the flag entirely (so pre-existing chains keep their hashes).
    with tempfile.TemporaryDirectory() as tmpdir:
        result_a, path_a = _run_gen_genesis([], tmpdir)
        assert result_a.returncode == 0, f"gen_genesis failed: {result_a.stderr}"
        with open(path_a) as f:
            data_a = json.load(f)
        assert "eligibility_mode" not in data_a["consensus_meta"]["mechanism_specific_metadata"]
        with open(path_a, "rb") as f:
            bytes_a = f.read()

    with tempfile.TemporaryDirectory() as tmpdir:
        result_b, path_b = _run_gen_genesis(["--eligibility-mode", "validator_set"], tmpdir)
        assert result_b.returncode == 0, f"gen_genesis failed: {result_b.stderr}"
        with open(path_b, "rb") as f:
            bytes_b = f.read()

    assert bytes_a == bytes_b


def test_gen_genesis_rejects_malformed_eligibility_mode():
    with tempfile.TemporaryDirectory() as tmpdir:
        result, _ = _run_gen_genesis(["--eligibility-mode", "pos"], tmpdir)
        assert result.returncode != 0
        assert "eligibility" in result.stderr.lower()


# A minimal tau_validator_set membership rule: o7 is forced both ways off the
# proposer pubkey (i13), and only under the mode guard i15 = 0, so a stake
# revision defining o7 for i15 = 1 composes without contradiction.
_MEMBERSHIP_RULE = """always (
    o6[t]:bv[16] = i10[t]:bv[16] &&
    ( i15[t]:bv[16] != { 0 }:bv[16] ||
      ( ( i13[t]:bv[384] = { #x%s }:bv[384] && o7[t]:bv[16] = { 1 }:bv[16] ) ||
        ( i13[t]:bv[384] != { #x%s }:bv[384] && o7[t]:bv[16] = { 0 }:bv[16] ) ) )
)
""" % ("a" * 96, "a" * 96)


def _run_gen_genesis_with_rule(argv, tmpdir, consensus_rules):
    """gen_genesis against a caller-supplied consensus rule file."""
    script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "gen_genesis.py"))
    rule_path = os.path.join(tmpdir, "consensus.tau")
    with open(rule_path, "w", encoding="utf-8") as f:
        f.write(consensus_rules)
    out_path = os.path.join(tmpdir, "genesis.json")
    result = subprocess.run(
        [sys.executable, script_path,
         "--genesis-rules-path", "genesis.tau",
         "--genesis-consensus-path", rule_path,
         "--out", out_path] + argv,
        capture_output=True, text=True, env=os.environ,
    )
    return result, out_path


def test_gen_genesis_tau_validator_set_requires_i13_rule():
    """tau_validator_set makes Tau o7 the binding proposer gate (host membership
    gate off), so a rule that never reads i13 would admit ANY proposer. The
    coupling must fail at genesis-build time, not at the first foreign block."""
    with tempfile.TemporaryDirectory() as tmpdir:
        result, _ = _run_gen_genesis(
            ["--eligibility-mode", "tau_validator_set", "--validator-key", "a" * 96], tmpdir
        )
        assert result.returncode != 0
        assert "i13" in (result.stderr + result.stdout)


def test_gen_genesis_tau_validator_set_pins_mode_with_membership_rule():
    with tempfile.TemporaryDirectory() as tmpdir:
        result, out_path = _run_gen_genesis_with_rule(
            ["--eligibility-mode", "tau_validator_set", "--validator-key", "a" * 96],
            tmpdir, _MEMBERSHIP_RULE,
        )
        assert result.returncode == 0, f"gen_genesis failed: {result.stderr}"
        with open(out_path) as f:
            genesis_data = json.load(f)
        meta = genesis_data["consensus_meta"]["mechanism_specific_metadata"]
        assert meta["eligibility_mode"] == "tau_validator_set"
        # The i13 membership constants must survive fee injection into the rule.
        assert "i13" in genesis_data["consensus_rules"]
        assert "o9" in genesis_data["consensus_rules"]


def test_derive_pubkey_privkey_leading_zero():
    """Regression: a privkey whose hex starts with '0' must not have its leading
    zero stripped. The old lstrip("0x") stripped any leading '0'/'x' chars, making
    the key odd-length and raising "Private key contains non-hex characters"."""
    G2Basic = pytest.importorskip("py_ecc.bls").G2Basic

    # 64 hex chars, leading "00". Value is far below the BLS12-381 curve order
    # (r = 0x73ed...), so it is a valid scalar.
    privkey_hex = "00" + "11" * 31
    assert len(privkey_hex) == 64

    # Must not raise.
    derived = gen_genesis.derive_pubkey_from_privkey(privkey_hex)

    expected = G2Basic.SkToPk(int.from_bytes(bytes.fromhex(privkey_hex), "big")).hex()
    assert derived == expected
    # Leading-zero byte preserved -> derivation used the full 32-byte key.
    assert derived != gen_genesis.derive_pubkey_from_privkey("11" * 31 + "11")


def test_derive_pubkey_strips_0x_prefix():
    """A literal "0x" prefix is stripped; an embedded leading 0 is not."""
    G2Basic = pytest.importorskip("py_ecc.bls").G2Basic
    body = "00" + "11" * 31
    expected = G2Basic.SkToPk(int.from_bytes(bytes.fromhex(body), "big")).hex()
    assert gen_genesis.derive_pubkey_from_privkey("0x" + body) == expected


def test_derive_pubkey_rejects_wrong_length():
    with pytest.raises(ValueError, match="64 hex chars"):
        gen_genesis.derive_pubkey_from_privkey("00" + "11" * 30)  # 62 chars


# 96 characters each, but not 96 lowercase hex digits.
WHITESPACE_KEYS = [
    "ab " * 32,
    "ab\t" * 32,
    "  " + "ab" * 47,
    "ab" * 47 + "\n\n",
    " " * 96,
]


@pytest.mark.parametrize("text", WHITESPACE_KEYS)
def test_validate_validator_key_refuses_whitespace(text):
    with pytest.raises(ValueError, match="non-hex characters"):
        gen_genesis.validate_validator_key(text)


def test_validate_validator_key_keeps_its_errors():
    key = "ab" * 48
    assert gen_genesis.validate_validator_key(key) == bytes.fromhex(key)
    with pytest.raises(ValueError, match="got 97"):
        gen_genesis.validate_validator_key(key + "\n")
    with pytest.raises(ValueError, match="strictly lowercase"):
        gen_genesis.validate_validator_key(key.upper())
    with pytest.raises(ValueError, match="non-hex characters"):
        gen_genesis.validate_validator_key("ZZ" * 48)
    with pytest.raises(ValueError, match="0x prefix"):
        gen_genesis.validate_validator_key("0x" + key[:94])


@pytest.mark.parametrize("text", WHITESPACE_KEYS + ["ab" * 48 + "\n"])
@pytest.mark.parametrize("argv_of", [
    lambda text: ["--validator-key", text],
    lambda text: ["--validator-key", "a" * 96, "--genesis-address", text],
    lambda text: ["--validator-key", "a" * 96, "--account", f"{text}:5"],
    lambda text: ["--validator-key", "a" * 96, "--fee-beneficiary", text],
], ids=["validator-key", "genesis-address", "account", "fee-beneficiary"])
def test_gen_genesis_refuses_a_whitespace_key(text, argv_of):
    with tempfile.TemporaryDirectory() as tmpdir:
        result, out_path = _run_gen_genesis_argv(argv_of(text), tmpdir)
        assert result.returncode != 0
        assert not os.path.exists(out_path)
        output = result.stderr + result.stdout
        assert "hex" in output and "48 bytes" not in output, output



def test_fee_beneficiary_default_is_byte_identical_to_omitting_it():
    """Issue #25 hash-compat: passing the default explicitly must produce the
    same artifact as not passing it, or every pre-existing chain's block-0 state
    hash changes."""
    with tempfile.TemporaryDirectory() as tmpdir:
        result_a, path_a = _run_gen_genesis([], tmpdir)
        assert result_a.returncode == 0, f"gen_genesis failed: {result_a.stderr}"
        with open(path_a) as f:
            data_a = json.load(f)
        assert "fee_beneficiary" not in data_a["consensus_meta"]["mechanism_specific_metadata"]
        with open(path_a, "rb") as f:
            bytes_a = f.read()

    with tempfile.TemporaryDirectory() as tmpdir:
        result_b, path_b = _run_gen_genesis(["--fee-beneficiary", "proposer"], tmpdir)
        assert result_b.returncode == 0, f"gen_genesis failed: {result_b.stderr}"
        with open(path_b, "rb") as f:
            bytes_b = f.read()

    assert bytes_a == bytes_b


def test_fee_beneficiary_pubkey_surfaces_and_changes_the_state_hash():
    beneficiary = "be" * 48
    with tempfile.TemporaryDirectory() as tmpdir:
        result, path = _run_gen_genesis(["--fee-beneficiary", beneficiary], tmpdir)
        assert result.returncode == 0, f"gen_genesis failed: {result.stderr}"
        with open(path) as f:
            data = json.load(f)
        meta = data["consensus_meta"]["mechanism_specific_metadata"]
        assert meta["fee_beneficiary"] == beneficiary

    with tempfile.TemporaryDirectory() as tmpdir:
        result_default, path_default = _run_gen_genesis([], tmpdir)
        with open(path_default) as f:
            default_data = json.load(f)

    # A pinned beneficiary is bound into the state hash, not cosmetic metadata.
    assert (data["block_0"]["header"]["state_hash"]
            != default_data["block_0"]["header"]["state_hash"])


def test_malformed_fee_beneficiary_fails_loudly():
    with tempfile.TemporaryDirectory() as tmpdir:
        result, _ = _run_gen_genesis(["--fee-beneficiary", "not-a-pubkey"], tmpdir)
        assert result.returncode != 0
        assert "fee-beneficiary" in (result.stderr + result.stdout)


def test_faucet_amount_is_pinned_and_bound_into_the_state_hash():
    with tempfile.TemporaryDirectory() as tmpdir:
        result, path = _run_gen_genesis(["--faucet-amount", "100000"], tmpdir)
        assert result.returncode == 0, f"gen_genesis failed: {result.stderr}"
        with open(path) as f:
            data = json.load(f)
    with tempfile.TemporaryDirectory() as tmpdir:
        _, path_default = _run_gen_genesis([], tmpdir)
        with open(path_default) as f:
            default_data = json.load(f)

    assert data["consensus_meta"]["mechanism_specific_metadata"]["faucet_amount"] == 100000
    # No faucet keeps the key out, so a genesis without it hashes as before.
    assert "faucet_amount" not in default_data["consensus_meta"]["mechanism_specific_metadata"]
    assert (data["block_0"]["header"]["state_hash"]
            != default_data["block_0"]["header"]["state_hash"])


def test_runtime_manager_reproduces_a_faucet_genesis():
    from chain_state import compute_accounts_hash
    from consensus.governance import ConsensusLifecycleManager, normalize_validator_set
    from consensus.state import compute_consensus_state_hash

    with tempfile.TemporaryDirectory() as tmpdir:
        result, path = _run_gen_genesis(["--faucet-amount", "100000"], tmpdir)
        assert result.returncode == 0, f"gen_genesis failed: {result.stderr}"
        with open(path) as f:
            g = json.load(f)

    def state_hash(faucet_amount):
        mgr = ConsensusLifecycleManager()
        mgr.active_validators = normalize_validator_set(g["consensus_meta"]["active_validators"])
        mgr.quorum_policy = g["consensus_meta"]["mechanism_specific_metadata"]["vote_quorum"]
        mgr.faucet_amount = faucet_amount
        accts = g["accounts_state"]
        return compute_consensus_state_hash(
            g["consensus_rules"].encode("utf-8"), g["application_rules"].encode("utf-8"),
            compute_accounts_hash(accts, {a: 0 for a in accts}), mgr.consensus_meta_hash(),
        )

    assert state_hash(100000) == g["block_0"]["header"]["state_hash"]
    assert state_hash(0) != g["block_0"]["header"]["state_hash"]


@pytest.mark.parametrize("value", ["-1", "16777216"])
def test_out_of_range_faucet_amount_fails_loudly(value):
    with tempfile.TemporaryDirectory() as tmpdir:
        result, _ = _run_gen_genesis(["--faucet-amount", value], tmpdir)
        assert result.returncode != 0
        assert "faucet-amount" in (result.stderr + result.stdout)


def test_load_genesis_takes_the_faucet_amount_from_the_genesis(temp_database, monkeypatch):
    import chain_state
    for name in ("_genesis_faucet_amount", "_lifecycle_manager"):
        monkeypatch.setattr(chain_state, name, getattr(chain_state, name))
    with tempfile.TemporaryDirectory() as tmpdir:
        result, path = _run_gen_genesis(["--faucet-amount", "250"], tmpdir)
        assert result.returncode == 0, f"gen_genesis failed: {result.stderr}"
        chain_state.load_genesis(path)
    assert chain_state._lifecycle_manager.faucet_amount == 250
    chain_state.load_state_from_db()
    assert chain_state._lifecycle_manager.faucet_amount == 250


def _readme_v2_genesis_argv(out_path):
    readme = os.path.join(os.path.dirname(__file__), "..", "README.md")
    with open(readme) as f:
        text = f.read()
    marker = "builds `networks/tau-testnet-v2/genesis.json` again, byte for byte:"
    block = text.split(marker, 1)[1].split("```bash\n", 1)[1].split("```", 1)[0]
    argv = shlex.split(block.replace("\\\n", " "))
    assert argv[:2] == ["python", "scripts/gen_genesis.py"], argv
    argv = argv[2:]
    argv[argv.index("--out") + 1] = out_path
    return argv


def test_the_readme_command_rebuilds_the_shipped_genesis():
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = os.path.join(tmpdir, "genesis.json")
        result = subprocess.run(
            [sys.executable, os.path.join(repo, "scripts", "gen_genesis.py")]
            + _readme_v2_genesis_argv(out_path),
            capture_output=True, text=True, env=os.environ, cwd=repo,
        )
        assert result.returncode == 0, result.stderr
        with open(out_path, "rb") as f:
            built = f.read()
    with open(os.path.join(repo, "networks", "tau-testnet-v2", "genesis.json"), "rb") as f:
        assert built == f.read()
