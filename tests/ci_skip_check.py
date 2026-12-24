"""A pytest plugin that fails a CI job when a test is skipped and no other job runs it.

The steps of .github/workflows/ci.yml turn it on with `-p tests.ci_skip_check --ci-job=NAME`.
- mock: a skipped test needs an entry in the real-Tau list of ci.yml or in EXCEPTIONS.
- real-tau: a skipped test needs an entry in EXCEPTIONS.

An entry is a file, a class or a test, as in a pytest node id.
"""
import re
import tomllib

import pytest

CI_FILE = ".github/workflows/ci.yml"
CI_STEP = "Run real-Tau consensus suite"
EXCEPTIONS = "tests/ci_skip_exceptions.toml"
TABLES = ("always", "some-machines")
TABLE_HELP = "Use the table [always] for a test that never runs in CI, else [some-machines]."

_ENTRY = re.compile(r"tests/[\w/.-]+\.py(::\w+){0,2}")
_PARAMETER_ENTRY = re.compile(r"tests/[\w/.-]+\.py(::\w+){1,2}\[.*\]")
_DROP_OPTION = re.compile(
    r"-[vqsxl]*[km].*"
    r"|--(deselect|ignore|ignore-glob|collect-only|collectonly|co|lf|last-failed"
    r"|sw|stepwise|sw-skip|stepwise-skip|setup-only|setuponly|setup-plan|setupplan)(=.*)?")


def read_ci_list(text):
    """Return the entries of the pytest call of the real-Tau step, and the form errors.

    The list is part of a folded YAML scalar inside `sh -c`: a blank line ends the
    command, and a comment hides the rest of the list from the shell.
    """
    lines = text.splitlines()
    step = next((i for i, line in enumerate(lines) if line.strip() == f"- name: {CI_STEP}"), None)
    if step is None:
        return [], [f"{CI_FILE}: no step named {CI_STEP!r}"]
    start = None
    for i in range(step + 1, len(lines)):
        stripped = lines[i].strip()
        if stripped == "python -m pytest":
            start = i
            break
        if stripped.startswith("- name:"):
            break
    if start is None:
        return [], [f"{CI_FILE}: the step {CI_STEP!r} has no line 'python -m pytest'"]
    entries, errors = [], []
    indent = len(lines[start]) - len(lines[start].lstrip())
    in_options = False
    for i in range(start + 1, len(lines)):
        line = lines[i]
        stripped = line.strip()
        where = f"{CI_FILE}:{i + 1}"
        if stripped.startswith('"'):
            return entries, errors
        in_options = in_options or stripped.startswith("-")
        if in_options:
            if not stripped or len(line) - len(line.lstrip()) < indent:
                return entries, errors
            errors.extend(f"{where}: the option {token!r} can drop a listed test from the run. "
                          f"Select the tests only by the list"
                          for token in stripped.split() if _DROP_OPTION.fullmatch(token))
        elif not stripped:
            errors.append(f"{where}: a blank line in the test list ends the shell command")
        elif stripped.startswith("#"):
            errors.append(f"{where}: a comment in the test list hides the rest of the list")
        elif _ENTRY.fullmatch(stripped):
            entries.append((i + 1, stripped))
        elif _PARAMETER_ENTRY.fullmatch(stripped):
            errors.append(f"{where}: {stripped!r} names a parameter id. The shell reads "
                          f"'[' as a file pattern, so name the test without it")
        else:
            errors.append(f"{where}: {stripped!r} is not a test path")
    errors.append(f"{CI_FILE}: the test list of the step {CI_STEP!r} has no end")
    return entries, errors


def read_exceptions(text):
    """Return {table: {entry: reason}}. Raise ValueError for a wrong form."""
    data = tomllib.loads(text)
    if unknown := sorted(set(data) - set(TABLES)):
        raise ValueError(f"unknown table or key {unknown}. The tables are {list(TABLES)}")
    for name, table in data.items():
        if not isinstance(table, dict):
            raise ValueError(f"{name!r} is not a table")
        for entry, reason in table.items():
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"the entry {entry!r} has no reason")
    if both := sorted(set(data.get("always", {})) & set(data.get("some-machines", {}))):
        raise ValueError(f"{both} is in the two tables")
    return {name: data.get(name, {}) for name in TABLES}


def covers(entry, nodeid):
    return nodeid == entry or nodeid.startswith((f"{entry}::", f"{entry}["))


def _reason(report):
    longrepr = report.longrepr
    text = longrepr[2] if isinstance(longrepr, (tuple, list)) else str(longrepr)
    return " ".join(text.removeprefix("Skipped: ").split())


class SkipCheck:
    def __init__(self, job, entries, errors, exceptions):
        self.job = job
        self.entries = entries if job == "mock" else []
        self.errors = errors
        self.exceptions = exceptions
        self.skipped = {}  # node id -> reason
        self.ran = {}      # node ids with a finished call phase, in order

    def _add(self, report):
        # pytest also reports an xfail as skipped. It is no skip for this check.
        if report.skipped and not hasattr(report, "wasxfail"):
            self.skipped.setdefault(report.nodeid, _reason(report))
        elif report.when == "call":
            self.ran[report.nodeid] = None

    def pytest_collectreport(self, report):
        self._add(report)

    def pytest_runtest_logreport(self, report):
        self._add(report)

    def problems(self):
        allowed = self.entries + [e for table in self.exceptions.values() for e in table]
        open_skips = [f"{nodeid}: skipped ({reason})" for nodeid, reason in self.skipped.items()
                      if not any(covers(e, nodeid) for e in allowed)]
        lines = list(self.errors)
        if open_skips and self.job == "mock":
            lines += [*open_skips,
                      f"No CI job runs the tests above. Add each one to the step {CI_STEP!r} in "
                      f"{CI_FILE}, or to {EXCEPTIONS} with a reason. {TABLE_HELP}"]
        elif open_skips:
            lines += [*open_skips,
                      f"The real-Tau job must run the tests above. Remove the cause of each skip, "
                      f"or add the test to {EXCEPTIONS} with a reason. {TABLE_HELP}"]
        for entry in self.exceptions["always"]:
            ran = next((n for n in self.ran if n not in self.skipped and covers(entry, n)), None)
            if ran is not None:
                lines.append(f"{EXCEPTIONS}: the entry {entry!r} is not correct, because {ran} "
                             f"runs. Remove the entry, name only the skipped tests, or move the "
                             f"entry to [some-machines].")
        return lines

    @pytest.hookimpl(wrapper=True)
    def pytest_runtestloop(self, session):
        result = yield
        # pytest sets its exit code from this count before pytest_sessionfinish.
        # tests/conftest.py then stores that code.
        if self.problems():
            session.testsfailed += 1
        return result

    def pytest_terminal_summary(self, terminalreporter):
        problems = self.problems()
        terminalreporter.section(f"CI skip check ({self.job})", red=bool(problems),
                                 green=not problems)
        for line in problems or [f"{len(self.skipped)} skipped, each one with an entry"]:
            terminalreporter.write_line(line)


def pytest_addoption(parser):
    group = parser.getgroup("CI skip check")
    group.addoption("--ci-job", choices=("mock", "real-tau"),
                    help="The CI job of this run. Each skipped test must have an entry.")
    group.addoption("--ci-skip-exceptions", metavar="FILE", default=EXCEPTIONS,
                    help=f"The exceptions, relative to the root folder. Default: {EXCEPTIONS}")


def pytest_configure(config):
    job = config.getoption("--ci-job")
    if job is None:
        raise pytest.UsageError("tests.ci_skip_check needs --ci-job=mock or --ci-job=real-tau")
    path = config.rootpath / config.getoption("--ci-skip-exceptions")
    try:
        entries, errors = read_ci_list((config.rootpath / CI_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise pytest.UsageError(f"CI skip check: cannot read {CI_FILE}: {e}") from e
    try:
        exceptions = read_exceptions(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise pytest.UsageError(f"CI skip check: {path}: {e}") from e
    config.pluginmanager.register(
        SkipCheck(job, [entry for _, entry in entries], errors, exceptions), "ci-skip-check")
