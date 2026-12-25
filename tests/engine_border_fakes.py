"""A fake Tau engine for the tests of the engine border.

The fake asks for fixed input names, emits fixed outputs, and records each
value that the border feeds.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import tau_native


@dataclass(frozen=True)
class At:
    name: str
    time_point: int


@dataclass
class Report:
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    infos: list = field(default_factory=list)
    codes: list = field(default_factory=list)
    code_names: list = field(default_factory=list)
    has_error: bool = False
    awaiting_input: bool = False


class Result:
    def __init__(self, value):
        self.value = value
        self.report = Report()

    def __bool__(self):
        return self.value is not None


class Itp:
    def __init__(self):
        self.time_point = 0
        self.spec_revision = 0

    def current_spec(self):
        return "always (o1[t] = i1[t])."


class Engine:
    """Asks for the names in `asked` and emits `outputs` on each step."""

    def __init__(self, asked, outputs):
        self.asked = list(asked)
        self.outputs = dict(outputs)
        self.fed: list[dict] = []

    @staticmethod
    def init_report():
        return Report()

    def get_interpreter(self, spec):
        return Result(Itp())

    def get_inputs_for_step(self, itp):
        return Result([At(n, itp.time_point) for n in self.asked])

    def step(self, itp, values):
        self.fed.append({at.name: str(v) for at, v in values.items()})
        tp = itp.time_point
        itp.time_point += 1
        return Result({At(n, tp): v for n, v in self.outputs.items()})


def native_interface(tmp_path, monkeypatch, engine):
    """A `TauInterface` that runs on `engine`."""
    program = tmp_path / "genesis.tau"
    program.write_text("always (o1[t] = i1[t]).")
    monkeypatch.setattr(tau_native, "tau", engine)
    monkeypatch.setattr(tau_native.tau_io_logger, "dump_crash_log", lambda *a, **k: None)
    return tau_native.TauInterface(str(program))
