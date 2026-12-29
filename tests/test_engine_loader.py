"""The node loads the engine that Python finds, and each worker loads the same file.

The fake engines are small Python files, in an environment of their own or in
PYTHONPATH. The tests with the real engine are skipped when none is installed.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from stream_text import bare, ref

ROOT = Path(__file__).resolve().parent.parent
TIME_LIMIT = 60
INSTALLED_ENGINE = importlib.util.find_spec("tau")
# The loader and the compile worker need no installed package.
LOADER_FILES = ("tau_native.py", "tau_engine_profile.py", "tau_io_logger.py", "errors.py", "tau_compile_worker.py")

ENGINE = textwrap.dedent('''
    from types import SimpleNamespace
    from tau_engine_profile import MANIFEST
    NAME = {name!r}
    result = object
    def init_report(): return SimpleNamespace(has_error=False, errors=())
    def option_names(): return list(MANIFEST)
    def set_option(option, value): pass
    def get_option(option): return SimpleNamespace(value=MANIFEST[option])
''')

LOAD = textwrap.dedent('''
    import json, logging, os, sys
    logging.basicConfig(level=logging.INFO)
    import tau_native
    def show(**facts):
        print("RESULT " + json.dumps(facts), flush=True)
    try:
        module = tau_native.load_tau_module()
    except ImportError as e:
        show(error=str(e))
        sys.exit()
''')
SHOW_NAME = LOAD + "show(name=module.NAME)\n"


def _bare(folder, name):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tau.py").write_text(ENGINE.format(name=name))
    return folder


def _wheel(folder, name):
    """The files of an installed engine wheel."""
    (folder / "tau").mkdir(parents=True)
    (folder / "tau/__init__.py").write_text("from .tau import *\n")
    (folder / "tau/tau.py").write_text(ENGINE.format(name=name))
    info = folder / f"tau_nanobind-{name}.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: tau-nanobind\nVersion: {name}\n")
    return folder


class Environment:
    """A Python environment with no package but the engine wheel, when one is given."""

    def __init__(self, folder, version=None):
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(folder)],
                       check=True, timeout=TIME_LIMIT, stdin=subprocess.DEVNULL)
        self.python = folder / "bin/python"
        self.site = next(folder.glob("lib/python*/site-packages"))
        if version:
            _wheel(self.site, version)


@pytest.fixture
def checkout(tmp_path):
    folder = tmp_path / "workspace/checkout"
    folder.mkdir(parents=True)
    for name in LOADER_FILES:
        shutil.copy(ROOT / name, folder)
    return folder


def _start(python, code, *paths, cwd="/"):
    # Python searches the start folder first, so it must not be this checkout.
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME", "TAU_WORKER_ENGINE")}
    env["PYTHONPATH"] = os.pathsep.join(map(str, paths))
    return subprocess.Popen([str(python), "-c", code], env=env, cwd=cwd, text=True, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _finish(process, text=None):
    try:
        out, err = process.communicate(text, timeout=TIME_LIMIT)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise
    lines = [line for line in out.splitlines() if line.startswith("RESULT ")]
    assert lines, out[-2000:] + err[-2000:]
    return json.loads(lines[-1][len("RESULT "):]), err


def _run(python, code, *paths, cwd="/"):
    return _finish(_start(python, code, *paths, cwd=cwd))


# --- which engine ---

@pytest.mark.parametrize("build", ["build/release", "build-Release"])
def test_a_tau_lang_folder_beside_the_checkout_is_ignored(tmp_path, checkout, build):
    _bare(checkout.parent / "tau-lang" / build / "bindings/python/nanobind", "sibling")
    installed = Environment(tmp_path / "venv", "1.0")
    assert _run(installed.python, SHOW_NAME, checkout)[0] == {"name": "1.0"}
    empty = Environment(tmp_path / "empty")
    assert "No Tau engine is installed" in _run(empty.python, SHOW_NAME, checkout)[0]["error"]


def test_a_build_in_pythonpath_wins_and_the_log_names_the_engine(tmp_path):
    installed = Environment(tmp_path / "venv", "1.0")
    build = _bare(tmp_path / "build", "build")
    result, log = _run(installed.python, SHOW_NAME, ROOT)
    assert result == {"name": "1.0"}
    assert f"Tau engine: version 1.0, file {installed.site}/tau/tau.py" in log
    for _ in range(2):
        result, log = _run(installed.python, SHOW_NAME, ROOT, build)
        assert result == {"name": "build"}
        assert f"Tau engine: version unknown, file {build}/tau.py" in log
        # The second pass has a broken wheel, which is no reason to fail.
        (installed.site / "tau/__init__.py").unlink(missing_ok=True)
    empty = Environment(tmp_path / "empty")
    assert f"Tau engine: version unknown, file {build}/tau.py" in _run(empty.python, SHOW_NAME, ROOT, build)[1]


def test_two_environments_use_two_engines_at_the_same_time(tmp_path, checkout):
    _bare(checkout.parent / "tau-lang/build-Release/bindings/python/nanobind", "sibling")
    code = LOAD + textwrap.dedent('''
        print("loaded", flush=True)
        sys.stdin.readline()
        compiled = tau_native.compile_revisions_isolated_subprocess("", ["r"], timeout=30)
        show(name=module.NAME, compiled=compiled)
    ''')
    versions = ("1.0", "2.0")
    runs = [_start(Environment(tmp_path / v, v).python, code, checkout) for v in versions]
    try:
        assert [run.stdout.readline() for run in runs] == ["loaded\n"] * 2
        assert [_finish(run, "\n")[0] for run in runs] == [{"name": v, "compiled": None} for v in versions]
    finally:
        for run in runs:
            run.kill()


# --- errors ---

def _error(tmp_path, *paths):
    result, log = _run(Environment(tmp_path / "venv").python, SHOW_NAME, ROOT, *paths)
    assert result["error"] in log
    assert "scripts/engine_venv.sh" in result["error"]
    return result["error"]


def test_error_when_no_engine_is_installed(tmp_path):
    # Python imports a folder with no __init__.py as an empty package.
    (tmp_path / "folder/tau").mkdir(parents=True)
    for number, paths in enumerate([(), (tmp_path / "folder",), (tmp_path / "missing",)]):
        error = _error(tmp_path / str(number), *paths)
        assert error.startswith("No Tau engine is installed for ") and "PYTHONPATH" in error


@pytest.mark.parametrize("package", [False, True])
def test_error_when_the_engine_is_for_another_python(tmp_path, package):
    folder = tmp_path / "engine/tau" if package else tmp_path / "engine"
    folder.mkdir(parents=True)
    if package:
        (folder / "__init__.py").write_text("from .tau import *\n")
    extension = folder / "tau.cpython-32-x86_64-linux-gnu.so"
    extension.touch()
    error = _error(tmp_path, tmp_path / "engine")
    assert f"The Tau engine does not load: No module named 'tau{'.tau' if package else ''}'" in error
    assert str(extension) in error
    assert "another Python than %d.%d" % sys.version_info[:2] in error


def test_error_when_a_system_library_is_missing(tmp_path):
    text = "libcvc5.so.1: cannot open shared object file"
    (tmp_path / "tau.py").write_text(f"raise ImportError({text!r})")
    error = _error(tmp_path, tmp_path)
    assert text in error and "a system library is missing" in error


def test_error_when_the_engine_is_too_old(tmp_path):
    (tmp_path / "tau.py").write_text("")
    assert f"The Tau engine {tmp_path}/tau.py is too old" in _error(tmp_path, tmp_path)


@pytest.mark.parametrize("engine", ["", "raise ImportError('no library')"], ids=["too old", "does not load"])
def test_the_error_names_the_way_out_when_pythonpath_hides_the_installed_engine(tmp_path, engine):
    installed = Environment(tmp_path / "venv", "1.0")
    (tmp_path / "tau.py").write_text(engine)
    error = _run(installed.python, SHOW_NAME, ROOT, tmp_path)[0]["error"]
    assert "remove the folder of this engine from PYTHONPATH" in error and "scripts/engine_venv.sh" in error
    assert _run(installed.python, SHOW_NAME, ROOT)[0] == {"name": "1.0"}


def test_error_when_the_worker_variable_is_left_in_the_environment(tmp_path):
    engine = _bare(tmp_path / "engine", "1.0")
    left = 'import os\nos.environ["TAU_WORKER_ENGINE"] = "1 2 /other/tau.so"\n'
    error = _run(sys.executable, left + SHOW_NAME, ROOT, engine)[0]["error"]
    assert f"{engine}/tau.py" in error and "/other/tau.so" in error
    assert "remove TAU_WORKER_ENGINE from its environment" in error


def test_error_when_the_engine_file_goes_away_during_the_load(tmp_path):
    engine = _bare(tmp_path / "engine", "1.0") / "tau.py"
    engine.write_text(engine.read_text() + "import os\nos.unlink(__file__)\n")
    error = _error(tmp_path, engine.parent)
    assert error.startswith("Cannot read the file of the loaded Tau engine: ") and str(engine) in error


# --- the identity of the engine ---

@pytest.mark.parametrize("package", [False, True])
def test_the_build_id_follows_the_extension_file(tmp_path, package):
    (_wheel if package else _bare)(tmp_path / "engine", "1.0")
    extension = tmp_path / "engine" / ("tau/tau.py" if package else "tau.py")
    changes = [str(tmp_path / "engine/tau/__init__.py")] * package + [str(extension)]
    code = LOAD + textwrap.dedent(f'''
        import tau_reconstruction
        ids = [tau_reconstruction.native_build_id()]
        for path in {changes!r}:
            with open(path, "a") as f:
                f.write("# more")
            ids.append(tau_reconstruction.native_build_id())
        show(file=tau_native.engine_file(module), ids=ids)
    ''')
    result, _ = _run(sys.executable, code, ROOT, tmp_path / "engine")
    assert result["file"] == str(extension)
    *same, changed = result["ids"]
    assert len(set(same)) == 1 and changed not in same
    assert not {"unknown", "unavailable"} & set(result["ids"])


def test_a_bare_engine_is_its_own_extension_file(monkeypatch):
    import tau_native

    monkeypatch.setitem(sys.modules, "tau.tau", SimpleNamespace(__file__="/other/tau.so"))
    assert tau_native.engine_file(SimpleNamespace(__file__="/build/tau.so")) == "/build/tau.so"


def test_no_cvc5_file_where_the_system_does_not_tell_it(monkeypatch):
    import tau_native

    def refuse(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr("builtins.open", refuse)
    assert tau_native._loaded_cvc5_file() is None


# --- workers ---

WORKERS = textwrap.dedent('''
    import tau_policy, tau_speculation
    def ask(call):
        try:
            return repr(call())
        except (tau_native.NativeTauUnavailable, tau_speculation.WorkerLost) as e:
            return f"{type(e).__name__}: {e}"
    def workers():
        with tau_policy.PolicyEvaluator(timeout=30) as policy:
            return {
                "compile": ask(lambda: tau_native.compile_revisions_isolated_subprocess("", ["r"], timeout=30)),
                "speculation": ask(lambda: tau_speculation.SpeculationSession(timeout=30).state()),
                "policy": ask(lambda: policy.validate("clause")),
            }
''')


def test_a_worker_refuses_an_engine_that_is_not_the_one_of_its_node(tmp_path):
    _wheel(tmp_path / "engine", "1.0")
    extension = str(tmp_path / "engine/tau/tau.py")
    code = LOAD + WORKERS + textwrap.dedent(f'''
        before = workers()
        with open({extension!r}, "a") as f:
            f.write("# more")
        show(before=before, after=workers())
    ''')
    result, _ = _run(sys.executable, code, ROOT, tmp_path / "engine")
    assert result["before"]["compile"] == "None"
    assert not [answer for answer in result["before"].values() if "is not the engine of the node" in answer]
    for worker, answer in result["after"].items():
        assert answer.startswith("NativeTauUnavailable: " if worker == "compile" else "WorkerLost: "), answer
        assert "is not the engine of the node" in answer and extension in answer


def test_the_compile_worker_finds_a_relative_pythonpath_entry(tmp_path):
    _bare(tmp_path / "engine", "1.0")
    code = LOAD + 'show(compiled=tau_native.compile_revisions_isolated_subprocess("", ["r"], timeout=30))\n'
    assert _run(sys.executable, code, ROOT, "engine", cwd=tmp_path)[0] == {"compiled": None}


def test_an_engine_with_other_options_is_no_verdict_on_a_rule(tmp_path):
    engine = _bare(tmp_path / "engine", "1.0") / "tau.py"
    engine.write_text(engine.read_text() + "def option_names(): return []\n")
    code = textwrap.dedent('''
        import json, tau_native
        try:
            answer = tau_native.compile_revisions_isolated_subprocess("", ["r"], timeout=30)
        except tau_native.NativeTauUnavailable as e:
            answer = f"unavailable: {e}"
        print("RESULT " + json.dumps(answer))
    ''')
    answer, _ = _run(sys.executable, code, ROOT, engine.parent)
    assert answer.startswith("unavailable: ") and "engine options differ" in answer


# --- the real engine ---

@pytest.mark.skipif(INSTALLED_ENGINE is None, reason="no Tau engine is installed")
def test_each_worker_loads_the_real_engine_file_of_the_node(tmp_path):
    (tmp_path / "engine_probe.py").write_text(textwrap.dedent('''
        import json, sys
        import tau_native
        module = tau_native.load_tau_module()
        files = sorted(m.__file__ for name, m in sys.modules.items() if name in ("tau", "tau.tau"))
        print("\\n" + tau_native._COMPILE_RESULT_SENTINEL + json.dumps({"ok": False, "error": json.dumps(files)}))
    '''))
    # The child has only the loader on its path, so the parent writes the texts.
    i1, o5 = ref("transfer.amount"), ref("policy")
    texts = {
        "spec": f"{bare('u')} = {bare('rule_update')} && {bare('rule_ack')} = 0.",
        "revision": f"always ({bare('settled')} = 0).",
        "clause": (f"({i1} > {{ #x0003e8 }}:bv[24]) ? ({o5} = {{ #x000000 }}:bv[24]) "
                   f": ({o5} = {{ #x000001 }}:bv[24])"),
    }
    code = LOAD + textwrap.dedent('''
        import tau_advisory, tau_policy, tau_speculation
        SPEC = %(spec)r
        def binding(session):
            return session.revise(%(revision)r, "c")["binding_id"]
        session = tau_speculation.SpeculationSession(timeout=30)
        session.init(SPEC)
        advisory = tau_advisory.AdvisoryEvaluator()
        with tau_policy.PolicyEvaluator(timeout=30) as policy:
            built = policy.validate(%(clause)r).ok
        tau_native._COMPILE_WORKER_MODULE = "engine_probe"
        compiled = json.loads(tau_native.compile_revisions_isolated_subprocess("", [], timeout=30))
        bindings = [binding(session), binding(advisory._ensure(SPEC))]
        session.kill()
        advisory.dispose()
        extension = tau_native.engine_file(module)
        show(module=module.__file__, extension=extension, files=sorted({extension, module.__file__}),
             bindings=bindings, compiled=compiled, built=built)
        os._exit(0)
    ''') % texts
    # The child starts in another folder.
    paths = [os.path.abspath(p) for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]
    result, log = _run(sys.executable, code, ROOT, tmp_path, *paths)
    assert "error" not in result, result
    assert result.get("module") == INSTALLED_ENGINE.origin, (
        f"The child does not load the engine of this test run, {INSTALLED_ENGINE.origin}: {result}")
    extension = result["extension"]
    assert extension.endswith(".so")
    assert result["bindings"] == [extension] * 2
    assert result["compiled"] == result["files"]
    assert result["built"] is True
    assert f"file {extension}" in log
    if sys.platform == "linux":
        assert "libcvc5.so" in log
