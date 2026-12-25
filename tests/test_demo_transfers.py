"""The transfer and block steps of scripts/demo_transfers.sh."""

import argparse
import re
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "demo_transfers.sh"


def _run_shell(program):
    return subprocess.run([
        "timeout", "--kill-after=1", "30",
        "bash", "-c", program,
    ], capture_output=True, text=True, timeout=35)


def _function(name):
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", SCRIPT.read_text(), re.M | re.S)
    assert match, f"{name} not found in {SCRIPT}"
    return match.group(0)


def _run_block_step(tmp_path, answer, rc):
    fake = tmp_path / "fake_wallet"
    (tmp_path / "answer").write_text(answer)
    fake.write_text(f'#!/usr/bin/env bash\ncat "{tmp_path / "answer"}"\necho\nexit {rc}\n')
    fake.chmod(0o755)
    program = "\n".join([
        "set -euo pipefail",
        _function("run"),
        _function("create_block"),
        f'PY="{fake}" WALLET=wallet.py HOST=127.0.0.1 PORT=1',
        "create_block",
        "echo after-block",
    ])
    return _run_shell(program)


EMPTY = ('{"status":"error","command":"createblock","error":'
         '{"code":"MEMPOOL_EMPTY","message":"Mempool is empty."}}')
FAILED = ('{"status":"error","command":"createblock","error":'
          '{"code":"MINING_FAILED","message":"Failed to sign block"}}')
CREATED = '{"status":"ok","command":"createblock","data":{"block_number":1}}'


@pytest.mark.parametrize("answer, rc", [(CREATED, 0), (EMPTY, 1)], ids=["created", "empty"])
def test_block_step_goes_on(tmp_path, answer, rc):
    result = _run_block_step(tmp_path, answer, rc)
    assert result.returncode == 0
    assert result.stdout.splitlines() == [
        "+ " + str(tmp_path / "fake_wallet")
        + " wallet.py createblock --host 127.0.0.1 --port 1",
        answer,
        "after-block",
    ]


def test_block_step_stops_on_another_error(tmp_path):
    result = _run_block_step(tmp_path, FAILED, 1)
    assert result.returncode == 1
    assert result.stdout.splitlines()[-1] == FAILED
    assert "after-block" not in result.stdout


ACCEPTED = '{"status":"ok","command":"sendtx","data":{"tx_hash":"txid"}}'
REFUSED = ('{"status":"error","command":"sendtx","error":'
           '{"code":"TX_REJECTED","message":"arbitrary message"}}')


def _run_transfers(tmp_path, balances=(0, 10, 0), answer=ACCEPTED, rc=0,
                   balance_rc=0, random=True, rules_prob="0", count=1,
                   payload=True, send_stdout=None):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "balances": dict(zip(("alice", "bob", "charlie"), balances)),
        "answer": answer, "rc": rc, "balance_rc": balance_rc, "payload": payload,
        "send_stdout": send_stdout,
    }))
    fake = tmp_path / "wallet.py"
    fake.write_text(
        "import json, sys\n"
        f"with open({str(settings)!r}) as settings_file:\n"
        "    settings = json.load(settings_file)\n"
        "args = sys.argv[1:]\n"
        "if args[0] == 'balance':\n"
        "    if settings['balance_rc']:\n"
        "        print('balance failed', file=sys.stderr)\n"
        "        sys.exit(settings['balance_rc'])\n"
        "    address = args[args.index('--address') + 1]\n"
        "    print(json.dumps({'status': 'ok', 'command': 'getbalance',\n"
        "                      'data': {'balance': str(settings['balances'][address])}}))\n"
        "else:\n"
        "    if settings['send_stdout'] is not None:\n"
        "        print(settings['send_stdout'], end='')\n"
        "    else:\n"
        "        print('sender=' + args[args.index('--privkey') + 1])\n"
        "        if settings['payload']:\n"
        "            print('Transaction payload: {\\n  \\\"operations\\\": {}\\n}')\n"
        "        print(settings['answer'])\n"
        "    if settings['rc']:\n"
        "        print('send failed', file=sys.stderr)\n"
        "    sys.exit(settings['rc'])\n"
    )
    functions = re.findall(r"^\w+\(\) \{\n.*?^\}\n", SCRIPT.read_text(), re.M | re.S)
    action = "send_random_tx" if random else 'send_transfer_tx "$ALICE_SK" "$BOB_ADDR" 1'
    program = "\n".join([
        "set -euo pipefail", *functions,
        f"PY={shlex.quote(sys.executable)} WALLET={shlex.quote(str(fake))}",
        "HOST=127.0.0.1 PORT=1 MAX_AMOUNT=1 RANDOM=7",
        "ALICE_SK=alice BOB_SK=bob CHARLIE_SK=charlie",
        "ALICE_ADDR=alice BOB_ADDR=bob CHARLIE_ADDR=charlie",
        f"RULES_PROB={shlex.quote(rules_prob)}",
        f"for ((i=0; i<{count}; i++)); do {action}; done",
        "echo after-transfers",
    ])
    return _run_shell(program)


@pytest.mark.parametrize("balances, senders", [
    ((0, 10, 0), {"bob"}),
    ((0, 10, 20), {"bob", "charlie"}),
    ((0, 0, 0), {"alice"}),
    ((0, 2**64, 0), {"bob"}),
    ((10, 0, 0), {"alice"}),
], ids=["only-bob", "two-funded", "none-funded", "large-balance", "only-alice"])
def test_random_sender_has_funds(tmp_path, balances, senders):
    result = _run_transfers(tmp_path, balances=balances,
                            count=20 if len(senders) > 1 else 3)
    assert result.returncode == 0, result.stderr
    assert set(re.findall(r"^sender=(.*)$", result.stdout, re.M)) == senders


def test_failed_balance_stops_with_error(tmp_path):
    result = _run_transfers(tmp_path, balance_rc=7)
    assert result.returncode == 7
    assert "balance failed" in result.stderr
    assert "sender=" not in result.stdout
    assert "after-transfers" not in result.stdout


def test_invalid_balance_stops_with_error(tmp_path):
    result = _run_transfers(tmp_path, balances=("not-a-number", 10, 0))
    assert result.returncode == 1
    assert "Error: cannot read balance:" in result.stderr
    assert "sender=" not in result.stdout
    assert "after-transfers" not in result.stdout


@pytest.mark.parametrize("answer", [REFUSED, json.dumps(json.loads(REFUSED), indent=2)])
def test_random_refusal_goes_on(tmp_path, answer):
    result = _run_transfers(tmp_path, answer=answer, rc=1, count=2)
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("sender=bob") == 2
    assert result.stdout.count(answer) == 2
    assert "after-transfers" in result.stdout


@pytest.mark.parametrize("answer", [
    "", '{"status":"unknown","command":"sendtx"}', "unreadable",
    '{"status":"error","command":"getsequence"}',
    "unreadable\n" + REFUSED,
], ids=["transport", "unknown", "unreadable", "other-command", "misleading-tail"])
def test_random_error_stops(tmp_path, answer):
    result = _run_transfers(tmp_path, answer=answer, rc=7, count=2)
    assert result.returncode == 7
    assert "send failed" in result.stderr
    assert result.stdout.count("sender=") == 1
    assert "after-transfers" not in result.stdout


def test_random_error_before_payload_stops(tmp_path):
    result = _run_transfers(tmp_path, answer="", rc=7, payload=False)
    assert result.returncode == 7
    assert "send failed" in result.stderr
    assert "after-transfers" not in result.stdout


@pytest.mark.parametrize("value", ["wrong", "101"])
def test_wrong_rules_prob_stops(tmp_path, value):
    result = _run_transfers(tmp_path, rules_prob=value, answer=REFUSED, rc=1)
    assert result.returncode == 1
    assert "[ERROR] --rules-prob" in result.stderr
    assert "sender=" not in result.stdout


def test_fixed_refusal_stops(tmp_path):
    result = _run_transfers(tmp_path, random=False, answer=REFUSED, rc=1, count=2)
    assert result.returncode == 1
    assert result.stdout.count("sender=alice") == 1
    assert REFUSED in result.stdout
    assert "after-transfers" not in result.stdout


@pytest.mark.parametrize("answer, expected_rc, sends", [
    (REFUSED, 0, 2),
    ('{"status":"unknown","command":"sendtx"}', 1, 1),
], ids=["refused", "unknown"])
def test_real_wallet_output_controls_random_run(
        tmp_path, monkeypatch, capsys, answer, expected_rc, sends):
    import wallet

    calls = []

    def node_answer(command, host, port):
        calls.append(command.split()[0])
        return ('{"status":"ok","command":"getsequence","data":'
                '{"sequence_number":0,"tip_height":1}}'
                if command.startswith("getsequence ") else answer)

    monkeypatch.setattr(wallet, "rpc_command", node_answer)
    args = argparse.Namespace(
        privkey="1", host="unused", port=1, to=None, amount=None,
        transfer=[wallet.G2Basic.SkToPk(2).hex() + ":1"],
        rule=None, operation=None, operations_json=None,
        expiry=60, expire_in_blocks=1, fee=10,
    )
    with pytest.raises(SystemExit) as stopped:
        wallet.cmd_send(args)
    output = capsys.readouterr()
    assert stopped.value.code == 1
    assert calls == ["getsequence", "sendtx"]
    assert answer in output.out
    result = _run_transfers(
        tmp_path, send_stdout=output.out, rc=stopped.value.code, count=2)
    assert result.returncode == expected_rc, result.stderr
    assert result.stdout.count(output.out.rstrip()) == sends
    assert ("after-transfers" in result.stdout) == (expected_rc == 0)
