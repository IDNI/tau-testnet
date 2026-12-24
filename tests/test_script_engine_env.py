"""The nodes that the e2e scripts start load the installed engine or the one of TAU_NATIVE_PATH."""
import importlib
import os
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@pytest.fixture
def load(monkeypatch):
    # A script finds the modules of its own folder.
    monkeypatch.syspath_prepend(str(SCRIPTS))
    return importlib.import_module


def _set(monkeypatch, native, pythonpath):
    for name, value in (("TAU_NATIVE_PATH", native), ("PYTHONPATH", pythonpath)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


@pytest.mark.parametrize("native, pythonpath, expected", [
    (None, None, None),
    ("", "", None),
    (None, ":", None),
    ("/engine", None, "/engine"),
    ("/engine", "/other", "/engine"),
    ("", "/other", "/other"),
    (":/engine:", None, "/engine"),
    ("engine", None, os.path.abspath("engine")),
])
def test_node_gets_no_empty_entry(load, monkeypatch, tmp_path, native, pythonpath, expected):
    _set(monkeypatch, native, pythonpath)
    keys = {"miner": {"sk": 1, "pk": "aa"}}
    authority = load("e2e_authority").Node("A", str(tmp_path), keys, "miner", wrapper=False)
    retractable = load("e2e_retractable").Node("node1", str(tmp_path), keys, "node.log", mining=False)
    for node in (authority, retractable):
        assert node.env().get("PYTHONPATH") == expected


def test_folders_come_after_the_engine(load, monkeypatch):
    engine_env = load("engine_env").engine_env
    assert engine_env({"TAU_NATIVE_PATH": "/engine", "A": "1"}, "/tree") == {
        "TAU_NATIVE_PATH": "/engine", "A": "1", "PYTHONPATH": os.pathsep.join(["/engine", "/tree"])}
    assert engine_env({}, "/tree") == {"PYTHONPATH": "/tree"}


def test_rule_changes_sets_no_default_engine(load, monkeypatch):
    _set(monkeypatch, None, None)
    load("e2e_rule_changes")
    assert "TAU_NATIVE_PATH" not in os.environ
