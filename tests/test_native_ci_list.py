"""The real-Tau test list of ci.yml, the skip exceptions, and the plugin that uses them.

The plugin tests/ci_skip_check.py finds a skipped test that no CI job runs. It reads the
skips of the run, so these tests check only the form of the two lists and the plugin itself.
"""
import ast
import os
import re
from pathlib import Path

import pytest

from tests.ci_skip_check import CI_FILE, EXCEPTIONS, read_ci_list, read_exceptions

pytest_plugins = ["pytester"]

REPO = Path(__file__).resolve().parent.parent

_EXCEPTION = re.compile(r"(tests/[\w/.-]+\.py)((?:::\w+){0,2})(?:\[.*\])?")
_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _defines(path, names):
    """True when the file defines the node id part `names`: (name,) or (class, member)."""
    body = ast.parse(path.read_text(encoding="utf-8")).body
    for name in names:
        node = next((s for s in body if isinstance(s, _DEFINITIONS) and s.name == name), None)
        if node is None:
            return False
        body = node.body if isinstance(node, ast.ClassDef) else []
    return True


def _missing(root, path, names):
    if not (root / path).is_file():
        return "names no file"
    return None if _defines(root / path, names) else f"names no test of {path}"


def check_lists(root):
    """Return one line for each wrong entry of the real-Tau list and of the exceptions."""
    entries, problems = read_ci_list((root / CI_FILE).read_text(encoding="utf-8"))
    seen = set()
    for line, entry in entries:
        path, *names = entry.split("::")
        if entry in seen:
            problems.append(f"{CI_FILE}:{line}: {entry} is in the list two times")
        elif missing := _missing(root, path, names):
            problems.append(f"{CI_FILE}:{line}: {entry} {missing}")
        seen.add(entry)
    exceptions = read_exceptions((root / EXCEPTIONS).read_text(encoding="utf-8"))
    for reasons in exceptions.values():
        for entry in reasons:
            match = _EXCEPTION.fullmatch(entry)
            if match is None:
                problems.append(f"{EXCEPTIONS}: {entry!r} is not a test path")
            elif missing := _missing(root, match[1], match[2].split("::")[1:]):
                problems.append(f"{EXCEPTIONS}: {entry} {missing}")
    return problems


def _check_tree(root):
    if not (root / CI_FILE).is_file():
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail(f"{CI_FILE} is missing in a CI checkout")
        pytest.skip(f"{CI_FILE} is not in this tree, so there is no list to check")
    problems = check_lists(root)
    assert not problems, "\n".join(problems)


def test_the_lists_of_this_tree_are_correct():
    _check_tree(REPO)


def test_each_ci_job_turns_the_skip_check_on():
    if not (REPO / CI_FILE).is_file():
        pytest.skip(f"{CI_FILE} is not in this tree")
    text = (REPO / CI_FILE).read_text(encoding="utf-8")
    for job in ("mock", "real-tau"):
        assert text.count(f"-p tests.ci_skip_check --ci-job={job}\n") == 1


# The form of the lists, on small made trees.

_CI = """\
jobs:
  native-tau-tests:
    steps:
      - name: Run real-Tau consensus suite
        run: >
          docker run --rm tau-node:ci
          sh -c "
          python -m pytest
{entries}          {options}
          "
"""

_TWO = """\
class T:
    def test_a(self):
        pass


def test_b():
    pass
"""


def _tree(root, files, entries=(), exceptions="", options="-p no:asyncio -v"):
    (root / "tests").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / "pytest.ini").write_text("[pytest]\n")
    for name, text in files.items():
        (root / "tests" / name).write_text(text)
    lines = "".join(f"          {e}\n" if e else "\n" for e in entries)
    (root / CI_FILE).write_text(_CI.format(entries=lines, options=options))
    (root / EXCEPTIONS).write_text(exceptions)
    return root


@pytest.mark.parametrize("entries, expected", [
    (["tests/test_t.py"], None),
    (["tests/test_t.py::T", "tests/test_t.py::T::test_a", "tests/test_t.py::test_b"], None),
    (["tests/test_gone.py"], "names no file"),
    (["tests/test_t.py::test_gone"], "names no test of tests/test_t.py"),
    (["tests/test_t.py::T::test_b"], "names no test of tests/test_t.py"),
    (["tests/test_t.py", "tests/test_t.py"], "two times"),
    (["tests/test_t.py::test_b[x]"], "parameter id"),
    (["tests/test_t.py", ""], "a blank line in the test list"),
    (["tests/test_t.py", "# a note"], "a comment in the test list"),
    (["tests/test_t.txt"], "is not a test path"),
])
def test_the_form_of_the_real_tau_list(tmp_path, entries, expected):
    problems = check_lists(_tree(tmp_path, {"test_t.py": _TWO}, entries))
    assert len(problems) == (expected is not None)
    assert all(expected in p for p in problems)


@pytest.mark.parametrize("option", [
    "-k x", "-kx", "-vk x", "-qm x", "-m x", "--deselect x", "--deselect=x", "--ignore=x",
    "--ignore-glob=x", "--collect-only", "--co", "--lf", "--last-failed", "--sw", "--stepwise",
    "--sw-skip", "--setup-only", "--setup-plan"])
def test_an_option_that_can_drop_a_listed_test_is_refused(tmp_path, option):
    root = _tree(tmp_path, {"test_t.py": _TWO}, ["tests/test_t.py"],
                 options=f"-p no:asyncio {option} -v")
    [problem] = check_lists(root)
    assert repr(option.split()[0]) in problem and "can drop a listed test" in problem


def test_an_option_that_drops_no_test_is_accepted(tmp_path):
    root = _tree(tmp_path, {"test_t.py": _TWO}, ["tests/test_t.py"],
                 options="-p no:asyncio -vs --ff --tb=short --maxfail=1 -rs --color=no")
    assert check_lists(root) == []


@pytest.mark.parametrize("entry, expected", [
    ("tests/test_t.py::test_b[a b (c)]", None),
    ("tests/test_gone.py", "names no file"),
    ("tests/test_t.py::test_gone[x]", "names no test of tests/test_t.py"),
    ("test_t", "is not a test path"),
    ("tests/test_t.py::T::test_a", None),
])
def test_the_entries_of_the_exceptions(tmp_path, entry, expected):
    root = _tree(tmp_path, {"test_t.py": _TWO}, ["tests/test_t.py::T"],
                 f'[always]\n"{entry}" = "r"\n')
    problems = check_lists(root)
    assert len(problems) == (expected is not None)
    assert all(expected in p for p in problems)


@pytest.mark.parametrize("text, expected", [
    ('[always]\n"tests/a.py" = " "\n', "has no reason"),
    ('[always]\n"tests/a.py" = 1\n', "has no reason"),
    ('[other]\n"tests/a.py" = "r"\n', "unknown table"),
    ('always = "r"\n', "is not a table"),
    ('[always]\n"tests/a.py" = "r"\n[some-machines]\n"tests/a.py" = "r"\n', "the two tables"),
    ('[always]\n"tests/a.py" = "r"\n"tests/a.py" = "r"\n', "overwrite"),
])
def test_a_wrong_form_of_the_exceptions_is_refused(text, expected):
    with pytest.raises(ValueError, match=expected):
        read_exceptions(text)


def test_a_tree_with_no_ci_file_skips_outside_ci(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    with pytest.raises(pytest.skip.Exception, match="not in this tree"):
        _check_tree(tmp_path)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(pytest.fail.Exception, match="missing in a CI checkout"):
        _check_tree(tmp_path)


# The plugin, in a pytest session on a made tree.

_HELPER = """\
import pytest


def engine():
    return False


def need_engine():
    if not engine():
        pytest.skip("r")


def engine_mark():
    return pytest.mark.skipif(not engine(), reason="r")
"""

_CONFTEST = """\
import pytest


@pytest.fixture
def engine_fixture():
    pytest.skip("r")


@pytest.fixture
def skip_at_the_end():
    yield
    pytest.skip("r")
"""

_FORMS = """\
import importlib.util
import unittest
from unittest import SkipTest

import pytest
from helper import *

if engine():
    MISSING = False
else:
    MISSING = True


@pytest.mark.skip(reason="r")
def test_mark():
    pass


@pytest.mark.skipif("not engine()", reason="r")
def test_string_condition():
    pass


@pytest.mark.skipif(MISSING, reason="r")
def test_flag():
    pass


@engine_mark()
def test_mark_of_a_helper():
    pass


@pytest.mark.skipif(importlib.util.find_spec("no_such_engine") is None, reason="r")
def test_find_spec():
    pass


def test_call():
    pytest.skip("r")


def test_handler():
    try:
        import no_such_engine
    except ImportError:
        pytest.skip("r")


def test_local_flag():
    ok = engine()
    if not ok:
        pytest.skip("r")


def test_early_return():
    if engine():
        return
    pytest.skip("r")


def test_helper():
    need_engine()


def test_raise():
    raise SkipTest("r")


def test_raise_with_no_reason():
    raise SkipTest


def test_importorskip():
    pytest.importorskip("no_such_engine", reason="r")


def test_setup(engine_fixture):
    pass


def test_teardown(skip_at_the_end):
    pass


@pytest.mark.parametrize("x", ["a", pytest.param("b", marks=engine_mark())])
def test_parameter(x):
    pass


def test_subtest(subtests):
    with subtests.test("one"):
        pytest.skip("r")


class TestFlag:
    OK = engine()

    @pytest.mark.skipif(not OK, reason="r")
    def test_class_flag(self):
        pass


@unittest.skip("r")
class TestDecorated(unittest.TestCase):
    def test_a(self):
        pass


class TestSetUpClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raise unittest.SkipTest("r")

    def test_a(self):
        pass


class TestUnittest(unittest.TestCase):
    def test_skip_test(self):
        self.skipTest("r")

    def test_sub_test(self):
        with self.subTest(x=1):
            self.skipTest("r")


def test_runs():
    pass


@pytest.mark.xfail(reason="x")
def test_xfail_mark():
    assert False


@pytest.mark.xfail(reason="x")
def test_xpass():
    pass


def test_xfail_call():
    pytest.xfail("x")
"""

_FORM_IDS = {
    "test_mark", "test_string_condition", "test_flag", "test_mark_of_a_helper", "test_find_spec",
    "test_call", "test_handler", "test_local_flag", "test_early_return", "test_helper",
    "test_raise", "test_raise_with_no_reason", "test_importorskip", "test_setup", "test_teardown",
    "test_parameter[b]", "test_subtest", "TestFlag::test_class_flag", "TestDecorated::test_a",
    "TestSetUpClass::test_a", "TestUnittest::test_skip_test", "TestUnittest::test_sub_test",
}

_MODULE_SKIP = "import pytest\npytest.skip('old file', allow_module_level=True)\n"
_MODULE_IMPORT = "import pytest\npytest.importorskip('no_such_engine', reason='r')\n"
_MODULE_RAISE = "import unittest\nraise unittest.SkipTest('r')\n"
_MODULE_MARK = ("from helper import engine_mark\npytestmark = engine_mark()\n\n\n"
                "def test_a():\n    pass\n")
_SKIP = "import pytest\n\n\ndef test_s():\n    pytest.skip('no engine')\n"
_PASS = "def test_p():\n    pass\n"
_FAIL = "def test_f():\n    assert False\n"
_SOME = ("import pytest\n\n\n@pytest.mark.parametrize('x', ['a', 'b'])\n"
         "def test_s(x):\n    if x == 'b':\n        pytest.skip('r')\n")
_MOCK_ONLY = ("import pytest\n\n\ndef test_s(request):\n"
              "    if request.config.getoption('--ci-job') == 'real-tau':\n"
              "        pytest.skip('mock only')\n")
# The square brackets are escaped for fnmatch.
_TABLE_HELP = ("Use the table [[]always] for a test that never runs in CI, "
               "else [[]some-machines].")


@pytest.fixture
def session(pytester):
    def run(files, *args, job="mock", **lists):
        _tree(pytester.path, files, **lists)
        check = ["-p", "tests.ci_skip_check", f"--ci-job={job}"] if job else []
        return pytester.runpytest_inprocess("-p", "no:asyncio", *check, *args, "tests")
    return run


def _open_skips(result):
    found = (re.fullmatch(r"(tests/\S+): skipped \((.*)\)", line) for line in result.outlines)
    return {m[1]: m[2] for m in found if m}


def _always(*entries):
    return "[always]\n" + "".join(f'"{e}" = "r"\n' for e in entries)


def test_each_form_of_a_skip_is_found(session):
    result = session({"helper.py": _HELPER, "conftest.py": _CONFTEST, "test_forms.py": _FORMS,
                      "test_old.py": _MODULE_SKIP, "test_import.py": _MODULE_IMPORT,
                      "test_raise.py": _MODULE_RAISE, "test_mark.py": _MODULE_MARK})
    skips = _open_skips(result)
    assert set(skips) == {f"tests/test_forms.py::{name}" for name in _FORM_IDS} | {
        "tests/test_old.py", "tests/test_import.py", "tests/test_raise.py",
        "tests/test_mark.py::test_a"}
    assert skips["tests/test_old.py"] == "old file"
    assert skips["tests/test_forms.py::test_mark"] == "r"
    assert result.ret == 1
    result.stdout.fnmatch_lines([f"*No CI job runs*Run real-Tau consensus suite*{CI_FILE}*"
                                 f"{EXCEPTIONS} with a reason. {_TABLE_HELP}"])


@pytest.mark.parametrize("lists", [
    {"entries": ["tests/test_s.py"]},
    {"entries": ["tests/test_s.py::test_s"]},
    {"exceptions": _always("tests/test_s.py")},
    {"exceptions": _always("tests/test_s.py::test_s")},
    {"exceptions": '[some-machines]\n"tests/test_s.py" = "r"\n'},
])
def test_an_entry_covers_a_skip(session, lists):
    result = session({"test_s.py": _SKIP, "test_p.py": _PASS}, **lists)
    assert result.ret == 0
    result.stdout.fnmatch_lines(["*CI skip check (mock)*", "1 skipped, each one with an entry"])


@pytest.mark.parametrize("entries", [["tests/test_s.py::test_other"], ["tests/test_s.py::test"],
                                     ["tests/test.py"]])
def test_an_entry_for_another_test_covers_no_skip(session, entries):
    result = session({"test_s.py": _SKIP}, entries=entries)
    assert (result.ret, _open_skips(result)) == (1, {"tests/test_s.py::test_s": "no engine"})


def test_a_listed_test_does_not_cover_the_skip_of_its_file(session):
    result = session({"test_old.py": _MODULE_SKIP}, entries=["tests/test_old.py::test_a"])
    assert (result.ret, _open_skips(result)) == (1, {"tests/test_old.py": "old file"})


def test_an_exception_with_no_reason_stops_the_run(session):
    result = session({"test_s.py": _SKIP}, exceptions='[always]\n"tests/test_s.py" = ""\n')
    assert result.ret == 4
    result.stderr.fnmatch_lines(["*has no reason*"])


def test_one_skipped_parameter(session):
    result = session({"test_s.py": _SOME})
    assert (result.ret, _open_skips(result)) == (1, {"tests/test_s.py::test_s[b]": "r"})


def test_an_exception_may_name_a_parameter(session):
    result = session({"test_s.py": _SOME}, exceptions=_always("tests/test_s.py::test_s[b]"))
    assert result.ret == 0


def test_an_exception_for_a_test_that_runs(session, pytester):
    result = session({"test_s.py": _SOME}, exceptions=_always("tests/test_s.py::test_s"))
    assert result.ret == 1 and _open_skips(result) == {}
    result.stdout.fnmatch_lines(["*'tests/test_s.py::test_s' is not correct, because "
                                 "tests/test_s.py::test_s[[]a] runs. Remove the entry, name only "
                                 "the skipped tests, or move the entry to [[]some-machines]."])
    (pytester.path / "more.toml").write_text('[some-machines]\n"tests/test_s.py" = "r"\n')
    result = pytester.runpytest_inprocess(
        "-p", "no:asyncio", "-p", "tests.ci_skip_check", "--ci-job=mock",
        "--ci-skip-exceptions=more.toml", "tests")
    assert result.ret == 0


def test_an_entry_that_the_run_does_not_see_is_no_problem(session):
    result = session({"test_p.py": _PASS, "test_s.py": _SKIP}, "--ignore=tests/test_s.py",
                     entries=["tests/test_gone.py"], exceptions=_always("tests/test_s.py"))
    assert result.ret == 0


def test_the_real_tau_job_must_run_a_listed_test(session):
    result = session({"test_s.py": _SKIP}, job="real-tau", entries=["tests/test_s.py"])
    assert (result.ret, _open_skips(result)) == (1, {"tests/test_s.py::test_s": "no engine"})
    result.stdout.fnmatch_lines([f"The real-Tau job must run*{EXCEPTIONS} with a reason. "
                                 f"{_TABLE_HELP}"])


def test_an_exception_covers_a_skip_in_the_real_tau_job(session):
    result = session({"test_s.py": _SKIP}, job="real-tau", entries=["tests/test_s.py"],
                     exceptions='[some-machines]\n"tests/test_s.py::test_s" = "r"\n')
    assert result.ret == 0


@pytest.mark.parametrize("job, outcome", [("mock", "passed"), ("real-tau", "skipped")])
def test_an_exception_for_a_test_that_one_job_skips(session, job, outcome):
    result = session({"test_s.py": _MOCK_ONLY}, job=job, entries=["tests/test_s.py"],
                     exceptions='[some-machines]\n"tests/test_s.py::test_s" = "r"\n')
    assert result.ret == 0
    result.assert_outcomes(**{outcome: 1})


@pytest.mark.parametrize("job", ["mock", "real-tau"])
def test_an_exception_for_a_listed_test_that_both_jobs_skip(session, pytester, job):
    result = session({"test_s.py": _SKIP}, job=job, entries=["tests/test_s.py"],
                     exceptions=_always("tests/test_s.py::test_s"))
    assert result.ret == 0
    result.assert_outcomes(skipped=1)
    assert check_lists(pytester.path) == []


def test_a_run_with_the_check_off(session):
    result = session({"test_s.py": _SKIP, "test_p.py": _PASS}, job=None)
    assert result.ret == 0
    result.stdout.no_fnmatch_line("*CI skip check*")


def test_a_failed_test_beside_an_open_skip(session):
    result = session({"test_f.py": _FAIL, "test_s.py": _SKIP})
    assert (result.ret, set(_open_skips(result))) == (1, {"tests/test_s.py::test_s"})
    result.assert_outcomes(failed=1, skipped=1)


def test_a_run_that_stops_at_the_first_failure(session):
    result = session({"test_a.py": _SKIP, "test_f.py": _FAIL, "test_s.py": _SKIP}, "-x",
                     exceptions=_always("tests/test_s.py"))
    assert (result.ret, set(_open_skips(result))) == (1, {"tests/test_a.py::test_s"})


def test_a_run_that_a_collection_error_stops(session):
    result = session({"test_bad.py": "import no_such_engine\n", "test_old.py": _MODULE_SKIP,
                      "test_s.py": _SKIP})
    assert (result.ret, set(_open_skips(result))) == (2, {"tests/test_old.py"})


def test_a_broken_list_fails_the_run(session):
    result = session({"test_p.py": _PASS}, entries=["tests/test_p.py", "# a note"])
    assert result.ret == 1
    result.stdout.fnmatch_lines(["*a comment in the test list*"])


def test_a_run_with_no_job_or_no_lists_is_refused(session, pytester):
    result = session({"test_p.py": _PASS}, "-p", "tests.ci_skip_check", job=None)
    assert result.ret == 4
    result.stderr.fnmatch_lines(["*needs --ci-job=mock or --ci-job=real-tau*"])
    for path in (EXCEPTIONS, CI_FILE):
        (pytester.path / path).unlink()
        result = pytester.runpytest_inprocess("-p", "tests.ci_skip_check", "--ci-job=mock")
        assert result.ret == 4
        result.stderr.fnmatch_lines([f"*CI skip check:*{path}*"])


def test_the_failure_reaches_the_exit_code_of_the_conftest(session, monkeypatch):
    """tests/conftest.py ends the process itself, with the status that its hook stored."""
    text = (REPO / "tests" / "conftest.py").read_text(encoding="utf-8")
    end = text[text.index("_exit_status = 0"):]
    codes = []
    monkeypatch.setattr(os, "_exit", codes.append)
    session({"conftest.py": f"import os\nimport sys\n\n{end}", "test_s.py": _SKIP})
    assert codes == [1]
