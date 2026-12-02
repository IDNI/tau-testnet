"""The block step of scripts/demo_transfers.sh, run with a fake wallet."""

import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "demo_transfers.sh"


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
    return subprocess.run(["bash", "-c", program], capture_output=True, text=True)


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
