from __future__ import annotations

import importlib.machinery
import sys
import types

import pytest

import tau_engine_profile
import tau_native

_REL = "build/release/bindings/python/nanobind"
_LEGACY_REL = "build/bindings/python/nanobind"


def _other_python_suffix() -> str:
    own = sys.implementation.cache_tag
    other = "cpython-399" if own != "cpython-399" else "cpython-398"
    return f".{other}-x86_64-linux-gnu.so"


def _make_binding_dir(root, rel, suffix):
    folder = root / rel
    folder.mkdir(parents=True)
    (folder / ("tau" + suffix)).write_bytes(b"")
    return folder


def _fake_tau_module(module_file):
    module = types.ModuleType("tau")
    module.__file__ = str(module_file)
    module.result = object()
    module.init_report = lambda: types.SimpleNamespace(has_error=False)
    return module


@pytest.fixture
def fresh_loader(monkeypatch, tmp_path):
    tau_lang = tmp_path / "tau-lang"
    tau_lang.mkdir()
    monkeypatch.setattr(tau_native, "tau", None)
    monkeypatch.setattr(tau_native, "_native_tau_dir", None)
    monkeypatch.setattr(tau_native, "_sibling_tau_lang_dir", lambda: str(tau_lang))
    monkeypatch.setattr(tau_engine_profile, "prepare_environment", lambda: None)
    monkeypatch.setattr(tau_engine_profile, "apply", lambda module: None)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.delitem(sys.modules, "tau", raising=False)
    return tau_lang


def test_folder_with_only_other_python_binding_is_skipped(fresh_loader, tmp_path, monkeypatch):
    _make_binding_dir(fresh_loader, _REL, _other_python_suffix())
    pth_dir = tmp_path / "pth"
    pth_dir.mkdir()
    loaded = _fake_tau_module(pth_dir / ("tau" + importlib.machinery.EXTENSION_SUFFIXES[0]))
    monkeypatch.setitem(sys.modules, "tau", loaded)

    assert tau_native.load_tau_module() is loaded
    assert tau_native.native_tau_dir() == str(pth_dir)
    assert str(fresh_loader / _REL) not in sys.path


def test_skip_logs_one_line_only_for_an_existing_folder(fresh_loader, monkeypatch, caplog):
    skipped = _make_binding_dir(fresh_loader, _REL, _other_python_suffix())
    monkeypatch.setitem(sys.modules, "tau", None)

    with caplog.at_level("DEBUG", logger=tau_native.__name__):
        with pytest.raises(ImportError):
            tau_native.load_tau_module()
    skip_lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Skipping")]
    assert skip_lines == [
        f"Skipping {skipped}: no tau extension for this Python ({sys.implementation.cache_tag})"
    ]


def _skip_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("Skipping")]


def test_two_names_of_one_folder_give_one_check(fresh_loader, monkeypatch, caplog):
    skipped = _make_binding_dir(fresh_loader, _REL, _other_python_suffix())
    (fresh_loader / "build" / "Release").symlink_to("release", target_is_directory=True)
    monkeypatch.setitem(sys.modules, "tau", None)

    with caplog.at_level("DEBUG", logger=tau_native.__name__):
        with pytest.raises(ImportError):
            tau_native.load_tau_module()
    assert _skip_lines(caplog) == [
        f"Skipping {skipped}: no tau extension for this Python ({sys.implementation.cache_tag})"
    ]


def test_two_folders_whose_names_differ_only_in_case_are_both_checked(
    fresh_loader, monkeypatch, caplog
):
    lower = _make_binding_dir(fresh_loader, _REL, _other_python_suffix())
    upper_rel = "build/Release/bindings/python/nanobind"
    if (fresh_loader / upper_rel).exists():
        pytest.skip("the disk ignores the case of a name")
    upper = _make_binding_dir(fresh_loader, upper_rel, _other_python_suffix())
    monkeypatch.setitem(sys.modules, "tau", None)

    with caplog.at_level("DEBUG", logger=tau_native.__name__):
        with pytest.raises(ImportError):
            tau_native.load_tau_module()
    tag = sys.implementation.cache_tag
    assert _skip_lines(caplog) == [
        f"Skipping {lower}: no tau extension for this Python ({tag})",
        f"Skipping {upper}: no tau extension for this Python ({tag})",
    ]


def test_skip_goes_on_to_a_later_matching_folder(fresh_loader, monkeypatch):
    _make_binding_dir(fresh_loader, _REL, _other_python_suffix())
    suffix = importlib.machinery.EXTENSION_SUFFIXES[0]
    good = _make_binding_dir(fresh_loader, _LEGACY_REL, suffix)
    loaded = _fake_tau_module(good / ("tau" + suffix))
    monkeypatch.setitem(sys.modules, "tau", loaded)

    assert tau_native.load_tau_module() is loaded
    assert sys.path[0] == str(good)
    assert tau_native.native_tau_dir() == str(good)


@pytest.mark.parametrize("suffix", importlib.machinery.EXTENSION_SUFFIXES)
def test_folder_with_matching_binding_is_taken(fresh_loader, monkeypatch, suffix):
    good = _make_binding_dir(fresh_loader, _REL, suffix)
    loaded = _fake_tau_module(good / ("tau" + suffix))
    monkeypatch.setitem(sys.modules, "tau", loaded)

    assert tau_native.load_tau_module() is loaded
    assert sys.path[0] == str(good)
    assert tau_native.native_tau_dir() == str(good)


def test_native_dir_names_folder_of_loaded_module(fresh_loader, tmp_path, monkeypatch):
    suffix = importlib.machinery.EXTENSION_SUFFIXES[0]
    _make_binding_dir(fresh_loader, _REL, suffix)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    loaded = _fake_tau_module(elsewhere / ("tau" + suffix))
    monkeypatch.setitem(sys.modules, "tau", loaded)

    tau_native.load_tau_module()
    assert tau_native.native_tau_dir() == str(elsewhere)


def test_no_matching_folder_and_no_module_raises(fresh_loader, monkeypatch):
    _make_binding_dir(fresh_loader, _REL, _other_python_suffix())
    monkeypatch.setitem(sys.modules, "tau", None)

    with pytest.raises(ImportError, match="Native tau module not found"):
        tau_native.load_tau_module()
    assert tau_native.native_tau_dir() is None


def test_module_without_file_gives_no_native_dir(fresh_loader, monkeypatch):
    loaded = _fake_tau_module("unused")
    del loaded.__file__
    monkeypatch.setitem(sys.modules, "tau", loaded)

    assert tau_native.load_tau_module() is loaded
    assert tau_native.native_tau_dir() is None
