"""The engine pin (requirements-engine.txt) and scripts/engine_venv.sh, with small wheels and no network."""
import base64
import copy
import ensurepip
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import parse_wheel_filename

ROOT = Path(__file__).resolve().parent.parent
PYTHON_VERSION = "%d.%d" % sys.version_info[:2]
PYTHON_TAG = "cp%d%d" % sys.version_info[:2]
TIME_LIMIT = 90
PLATFORMS = {
    ("linux", "x86_64"): r"manylinux_\d+_\d+_x86_64",
    ("linux", "aarch64"): r"manylinux_\d+_\d+_aarch64",
    ("darwin", "arm64"): r"macosx_\d+_\d+_arm64",
    ("darwin", "x86_64"): r"macosx_\d+_\d+_x86_64",
}
TOOLS = ["bash", "sh", "sed", "head", "dirname", "mkdir", "mv", "cat", "sleep"]

BACKEND = '''
import zipfile

def build_wheel(folder, config_settings=None, metadata_directory=None):
    name = "tau_testnet-0.1.0-py3-none-any.whl"
    info = "tau_testnet-0.1.0.dist-info/"
    with zipfile.ZipFile(f"{folder}/{name}", "w") as z:
        z.writestr(info + "METADATA", "Metadata-Version: 2.1\\nName: tau-testnet\\nVersion: 0.1.0\\n")
        z.writestr(info + "WHEEL", "Wheel-Version: 1.0\\nGenerator: t\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n")
        z.writestr(info + "RECORD", "")
    return name

build_editable = build_wheel
'''


def _pin_lines():
    text = (ROOT / "requirements-engine.txt").read_text()
    return text, [line for line in text.splitlines() if line and not line.startswith("#")]


def _wheel_name(url):
    return url.rsplit("/", 1)[1]


def test_pin_file_has_one_line_for_each_platform():
    _, lines = _pin_lines()
    assert len(lines) == len(PLATFORMS)
    parsed = []
    for line in lines:
        requirement, _, sha256 = line.partition(" --hash=sha256:")
        assert re.fullmatch(r"[0-9a-f]{64}", sha256), line
        parsed.append(Requirement(requirement))
    assert {r.name for r in parsed} == {"tau-nanobind"}
    for (system, machine), tag in PLATFORMS.items():
        env = {"sys_platform": system, "platform_machine": machine}
        urls = [r.url for r in parsed if r.marker.evaluate(env)]
        assert len(urls) == 1, (system, machine)
        assert re.search(rf"-cp315-cp315-{tag}\.whl$", urls[0]), urls[0]
    assert not any(r.marker.evaluate({"sys_platform": "win32", "platform_machine": "AMD64"}) for r in parsed)


def test_pin_file_names_one_version_and_its_commit():
    text, lines = _pin_lines()
    urls = [Requirement(line.partition(" --hash=")[0]).url for line in lines]
    versions = {str(parse_wheel_filename(_wheel_name(url))[1]) for url in urls}
    assert len(versions) == 1
    version = versions.pop()
    prefix = f"https://github.com/IDNI/tau-lang/releases/download/v{version}/"
    assert all(url == prefix + _wheel_name(url) for url in urls)
    commit = re.search(rf"version {re.escape(version)}, commit ([0-9a-f]{{40}})\.", text)
    assert commit, "the comment names the version and the commit"


def test_docker_and_ci_take_the_engine_from_the_pin_file():
    commit = re.search(r"commit ([0-9a-f]{40})", _pin_lines()[0])[1]
    docker = (ROOT / "Dockerfile.standalone").read_text()
    compose = (ROOT / "docker-compose.standalone.yml").read_text()
    # An empty TAU_LANG_REF chooses the pinned wheel.
    assert re.findall(r"^ARG TAU_LANG_REF=(.*)$", docker, re.M) == [""]
    assert re.findall(r"^\s*TAU_LANG_REF: (.*)$", compose, re.M) == ["${TAU_LANG_REF:-}"]
    workflows = {path.name: path.read_text() for path in (ROOT / ".github/workflows").glob("*.yml")}
    assert {"ci.yml", "release.yml"} <= workflows.keys()
    for name, text in workflows.items():
        assert "TAU_LANG_REF" not in text, name
    for name, text in {"Dockerfile.standalone": docker, "docker-compose.standalone.yml": compose, **workflows}.items():
        assert commit[:7] not in text and "tau_nanobind-0" not in text, name
    assert "!requirements-engine.txt" in (ROOT / ".dockerignore").read_text().splitlines()


def test_no_folder_of_the_image_hides_the_engine_wheel():
    lines = (ROOT / "Dockerfile.standalone").read_text().splitlines()
    for name in ("PYTHONPATH", "LD_LIBRARY_PATH"):
        assert not [line for line in lines if re.search(rf"\b{name}\b", line)], name


class Checkout:
    """A small checkout with the real command, whose installs need no network."""

    def __init__(self, tmp_path, installer):
        self.tmp = tmp_path
        self.root = tmp_path / "check out"
        self.venv = self.root / "venv"
        self.mark = self.venv / "tau-engine.json"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/engine_venv.sh", self.root / "scripts")
        self.write_inputs()

        tools = tmp_path / "bin"
        tools.mkdir()
        for name in TOOLS + (["uv"] if installer == "uv" else []):
            (tools / name).symlink_to(shutil.which(name))
        pip_wheels = str(Path(ensurepip.__file__).parent / "_bundled")
        self.first_env = {
            "PATH": str(tools), "HOME": str(tmp_path), "TMPDIR": str(tmp_path),
            "PIP_NO_INDEX": "1", "PIP_FIND_LINKS": pip_wheels, "PIP_NO_CACHE_DIR": "1", "PIP_CONFIG_FILE": os.devnull,
            "UV_OFFLINE": "1", "UV_NO_INDEX": "1", "UV_NO_CONFIG": "1",
            "UV_FIND_LINKS": pip_wheels, "UV_CACHE_DIR": str(tmp_path / "uv-cache"),
        }
        self.env = dict(self.first_env)

    def write_inputs(self):
        self.coincurve("exit 0")
        self.write("requirements.txt", "")
        self.write("backend.py", BACKEND)
        self.write("pyproject.toml", '[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n')

    def ready(self):
        """Give a complete environment with the pinned engine 1.0, whatever the test before did."""
        self.write_inputs()
        self.env = dict(self.first_env)
        self.pin(self.wheel("1.0"))
        if self.check()[0] != 0:
            _assert_run(self.run())
        return self

    def write(self, name, text):
        (self.root / name).write_text(text)

    def coincurve(self, text):
        path = self.root / "scripts/install_coincurve.sh"
        path.write_text(f"#!/bin/sh\n{text}\n")
        path.chmod(0o755)

    def fake_uv(self, text):
        folder = self.tmp / "fakes"
        folder.mkdir(exist_ok=True)
        _script(folder / "uv", text)
        self.env["PATH"] = f"{folder}:{self.first_env['PATH']}"

    def wheel(self, version, code="", folder="wheels", extra={}):
        folder = self.tmp / folder
        folder.mkdir(exist_ok=True)
        path = folder / f"tau_nanobind-{version}-{PYTHON_TAG}-none-any.whl"
        info = f"tau_nanobind-{version}.dist-info"
        files = {
            "tau/__init__.py": f"VERSION = {version!r}\n{code}",
            f"{info}/METADATA": f"Metadata-Version: 2.1\nName: tau-nanobind\nVersion: {version}\n",
            f"{info}/WHEEL": f"Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: {PYTHON_TAG}-none-any\n",
            **extra,
        }
        record = f"{info}/RECORD,,\n"
        for name, text in files.items():
            digest = base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).rstrip(b"=").decode()
            record += f"{name},sha256={digest},{len(text)}\n"
        with zipfile.ZipFile(path, "w") as z:
            for name, text in {**files, f"{info}/RECORD": record}.items():
                # A ZipInfo has a fixed date, so the sha256 stays the same.
                z.writestr(zipfile.ZipInfo(name), text)
        return path

    def pin(self, wheel, sha256=None, machine=os.uname().machine):
        sha256 = sha256 or _sha256(wheel)
        self.write("requirements-engine.txt",
                   f'# a comment\ntau-nanobind @ {wheel.as_uri()} ; sys_platform == "{sys.platform}" '
                   f'and platform_machine == "{machine}" --hash=sha256:{sha256}\n')

    def start(self, *args):
        return subprocess.Popen([shutil.which("bash"), str(self.root / "scripts/engine_venv.sh"), *map(str, args)],
                                cwd=self.tmp, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, start_new_session=True)

    def finish(self, process):
        try:
            out, _ = process.communicate(timeout=TIME_LIMIT)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise
        return process.returncode, out

    def run(self, *args, python=True):
        """A run of the command. `python` names this Python, because the test PATH has none."""
        extra = ["--python", sys.executable] if python else []
        return self.finish(self.start(*extra, *args))

    def check(self, *args):
        code, out = self.finish(self.start("--check", *args))
        assert len(out.splitlines()) == 1, out
        return code, out

    def python(self, code, venv=None):
        return subprocess.run([str((venv or self.venv) / "bin/python"), "-I", "-c", code], capture_output=True,
                              text=True, timeout=TIME_LIMIT, check=True).stdout.strip()


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@pytest.fixture(params=["pip", "uv"])
def checkout(request, tmp_path):
    if request.param == "uv" and not shutil.which("uv"):
        pytest.skip("uv is not installed")
    return Checkout(tmp_path, request.param)


@pytest.fixture
def pip_checkout(tmp_path):
    return Checkout(tmp_path, "pip")


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    """One environment for each installer, for the tests that do not look at its creation."""
    made = {}

    def ready(installer):
        if installer not in made:
            made[installer] = Checkout(tmp_path_factory.mktemp(installer), installer)
        return made[installer].ready()

    return ready


@pytest.fixture(params=["pip", "uv"])
def ready(request, shared):
    if request.param == "uv" and not shutil.which("uv"):
        pytest.skip("uv is not installed")
    return shared(request.param)


@pytest.fixture
def pip_ready(shared):
    return shared("pip")


def _script(path, text):
    path.write_text(f"#!/bin/sh\n{text}\n")
    path.chmod(0o755)
    return path


def _assert_run(result, code=0):
    assert result[0] == code, result[1]
    return result[1]


def test_run_marks_a_complete_environment_and_a_new_pin_replaces_the_engine(checkout):
    first = checkout.wheel("1.0")
    checkout.pin(first)
    _assert_run(checkout.run())
    record = checkout.python("import hashlib; from importlib.metadata import distribution\n"
                             "text = distribution('tau-nanobind').read_text('RECORD')\n"
                             "print(hashlib.sha256(text.encode()).hexdigest())")
    assert json.loads(checkout.mark.read_text()) == {
        "version": "1.0", "sha256": _sha256(first), "source": "pin", "record_sha256": record,
        "checkout": str(checkout.root.resolve()),
        "requirements_sha256": _sha256(checkout.root / "requirements.txt"),
        "pyproject_sha256": _sha256(checkout.root / "pyproject.toml"),
    }
    assert not (checkout.venv / "tau-engine.json.tmp").exists()
    assert checkout.python("from importlib.metadata import version; print(version('tau-testnet'))") == "0.1.0"
    assert checkout.check()[0] == 0

    # A second run needs no wheel: the right engine is installed.
    first.unlink()
    _assert_run(checkout.run(python=False))

    second = checkout.wheel("2.0")
    checkout.pin(second)
    assert checkout.check()[0] == 15
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0
    assert checkout.python("import tau; print(tau.VERSION)") == "2.0"


def test_a_new_wheel_with_the_same_version_replaces_the_engine(ready):
    checkout = ready
    checkout.pin(checkout.wheel("1.0", "BUILD = 2"))
    assert checkout.check()[0] == 15
    _assert_run(checkout.run())
    assert checkout.python("import tau; print(tau.BUILD)") == "2"


def test_wrong_sha256_installs_nothing(checkout):
    checkout.pin(checkout.wheel("1.0"), sha256="0" * 64)
    out = _assert_run(checkout.run(), 1)
    assert "The install of the engine failed" in out
    assert checkout.check()[0] == 11
    assert checkout.python("import importlib.util; print(importlib.util.find_spec('tau'))") == "None"


def _install_by_hand(checkout, *wheel):
    if (checkout.tmp / "bin/uv").exists():
        command = ["uv", "pip", "install", "--python", checkout.venv / "bin/python", "--reinstall", "--no-deps",
                   "--link-mode", "hardlink"]
    else:
        command = [checkout.venv / "bin/python", "-m", "pip", "install", "--force-reinstall", "--no-deps"]
    subprocess.run([*command, *wheel], env=checkout.env, check=True, capture_output=True, timeout=TIME_LIMIT)


def test_foreign_engine_with_the_same_version_is_found_and_replaced(ready):
    checkout = ready
    _install_by_hand(checkout, checkout.wheel("1.0", "STRANGER = True", folder="foreign"))
    assert checkout.python("import tau; print(tau.STRANGER)") == "True"
    assert checkout.check()[0] == 14
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0
    assert checkout.python("import tau; print(hasattr(tau, 'STRANGER'))") == "False"


def test_changed_record_is_found_and_repaired(ready):
    checkout = ready
    record = next(checkout.venv.glob("lib/python*/site-packages/tau_nanobind-1.0.dist-info/RECORD"))
    record.write_text(record.read_text() + "tau/other.py,,\n")
    assert checkout.check()[0] == 14
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0
    assert "tau/other.py" not in record.read_text()


def _engine_file(venv, name="tau/__init__.py"):
    return next(venv.glob("lib/python*/site-packages")) / name


def test_edited_engine_file_stays_in_its_environment_and_is_repaired(ready):
    checkout = ready
    other = checkout.root / "edit-other"
    _assert_run(checkout.run("--venv", other))
    module = _engine_file(checkout.venv)
    text = module.read_text()
    with module.open("a") as f:
        f.write("EDITED = True\n")
    code, out = checkout.check()
    assert code == 14 and "tau/__init__.py" in out
    assert checkout.check("--venv", other)[0] == 0
    assert _engine_file(other).read_text() == text
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0
    assert module.read_text() == text


def test_edited_file_in_the_cache_of_uv_does_not_reach_an_environment(shared):
    if not shutil.which("uv"):
        pytest.skip("uv is not installed")
    checkout = shared("uv")
    # An install of the pin by hand puts the engine into the cache and links it.
    pin = ("--require-hashes", "-r", checkout.root / "requirements-engine.txt")
    _install_by_hand(checkout, *pin)
    module = _engine_file(checkout.venv)
    assert module.stat().st_nlink > 1
    with module.open("a") as f:
        f.write("EDITED = True\n")
    _install_by_hand(checkout, *pin)
    assert "EDITED" in module.read_text(), "the cache holds the edited file"
    assert checkout.check()[0] == 14
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0
    new = checkout.root / "edit-new"
    _assert_run(checkout.run("--venv", new))
    assert checkout.check("--venv", new)[0] == 0
    for file in (module, _engine_file(new)):
        assert "EDITED" not in file.read_text() and file.stat().st_nlink == 1


def test_missing_and_added_engine_files_are_found(pip_ready):
    checkout = pip_ready
    checkout.pin(checkout.wheel("1.0", extra={"tau/data.txt": "data"}))
    _assert_run(checkout.run())
    data = _engine_file(checkout.venv, "tau/data.txt")
    data.unlink()
    assert checkout.check()[0] == 14
    _assert_run(checkout.run())
    assert data.read_text() == "data"

    # Python makes and removes these files itself.
    shutil.rmtree(data.parent / "__pycache__")
    assert checkout.check()[0] == 0
    _assert_run(checkout.run())

    added = data.parent / "added"
    added.symlink_to(checkout.tmp)
    assert checkout.check()[0] == 14
    added.unlink()
    assert checkout.check()[0] == 0
    added.write_text("")
    assert checkout.check()[0] == 14
    # The installer keeps a file that it does not know.
    out = _assert_run(checkout.run(), 1)
    assert "tau/added" in out and "Remove it" in out
    assert checkout.check()[0] == 11
    added.unlink()
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0


@pytest.mark.parametrize("name", ["requirements.txt", "pyproject.toml"])
def test_change_of_a_package_file_needs_a_new_run(pip_ready, name):
    checkout = pip_ready
    text = (checkout.root / name).read_text()
    checkout.write(name, text + "# a comment\n")
    assert checkout.check()[0] == 16
    (checkout.root / name).unlink()
    assert checkout.check()[0] == 16
    assert f"{name} is missing" in _assert_run(checkout.run(), 1)
    checkout.write(name, text)
    assert checkout.check()[0] == 0
    checkout.write(name, text + "# a comment\n")
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0


def test_one_environment_for_two_checkouts_belongs_to_the_last_run(pip_ready):
    first = pip_ready
    link = copy.copy(first)
    link.root = first.tmp / "link"
    link.root.symlink_to(first.root)
    assert link.check()[0] == 0

    second = copy.copy(first)
    second.root = first.tmp / "second"
    shutil.copytree(first.root, second.root, ignore=shutil.ignore_patterns("venv"))
    code, out = second.check("--venv", first.venv)
    assert code == 17 and str(first.root) in out
    _assert_run(second.run("--venv", first.venv))
    assert second.check("--venv", first.venv)[0] == 0
    assert first.check()[0] == 17
    _assert_run(first.run())
    assert first.check()[0] == 0


def test_two_environments_hold_two_versions(ready):
    checkout = ready
    local = checkout.wheel("1.0+0cfd91ba")
    other = checkout.root / "other"
    _assert_run(checkout.run("--venv", other, "--wheel", local))
    assert checkout.python("import tau; print(tau.VERSION)") == "1.0"
    assert checkout.python("import tau; print(tau.VERSION)", other) == "1.0+0cfd91ba"
    mark = json.loads((other / "tau-engine.json").read_text())
    assert (mark["version"], mark["sha256"], mark["source"]) == ("1.0+0cfd91ba", _sha256(local), "file")
    assert checkout.check()[0] == 0
    assert checkout.check("--venv", other)[0] == 0


def test_failed_run_leaves_no_mark_and_the_next_run_completes(pip_ready):
    checkout = pip_ready
    checkout.write("requirements.txt", "no-such-package==1\n")
    assert "The install of the packages failed" in _assert_run(checkout.run(), 1)
    assert checkout.check()[0] == 11
    checkout.write("requirements.txt", "")
    checkout.coincurve('[ "$1" = --build-only ]')
    assert "The install of coincurve failed" in _assert_run(checkout.run(), 1)
    checkout.coincurve("exit 1")
    assert "The build of coincurve failed" in _assert_run(checkout.run(), 1)
    checkout.coincurve("exit 0")
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0


def test_engine_that_does_not_load_gives_no_mark(pip_ready):
    checkout = pip_ready
    checkout.pin(checkout.wheel("1.0", "raise ImportError('no libcurl')"))
    assert "The engine does not load: no libcurl" in _assert_run(checkout.run(), 1)
    assert checkout.check()[0] == 11


class Steps:
    """Stubs that write the name of each step of a run, and wait in one of them."""

    def __init__(self, checkout, install_engine=":"):
        self.log = checkout.tmp / "steps"
        self.hold = checkout.tmp / "hold"
        self.log.write_text("")
        step = (f"step() {{\n  echo \"$1\" >> '{self.log}'\n"
                f"  i=0; while [ \"$(cat '{self.hold}' 2>/dev/null)\" = \"$1\" ] && [ $i -lt 600 ]; do\n"
                "    sleep 0.1; i=$((i+1))\n  done\n}\n")
        checkout.coincurve(step + 'step "coincurve$1"')
        checkout.fake_uv(step + 'case "$*" in\n  venv*) step venv ;;\n  *" -e "*) step packages ;;\n'
                                f"  *tau-nanobind*) {install_engine}; step engine ;;\nesac")

    def wait(self, process, name):
        deadline = time.monotonic() + TIME_LIMIT
        while self.last() != name:
            assert process.poll() is None and time.monotonic() < deadline, name
            time.sleep(0.05)

    def last(self):
        return (self.log.read_text().splitlines() or [""])[-1]


def test_signal_in_each_step_ends_the_run_after_that_step(pip_ready):
    checkout = pip_ready
    steps = Steps(checkout)
    # A new pin, so that the run has the step of the engine.
    checkout.pin(checkout.wheel("2.0"))
    for name, number, code, state, args in (
        ("venv", signal.SIGTERM, 143, 10, ["--venv", checkout.tmp / "new"]),
        ("coincurve--build-only", signal.SIGTERM, 143, 11, []),
        ("coincurve", signal.SIGINT, 130, 11, []),
        ("packages", signal.SIGHUP, 143, 11, []),
        ("engine", signal.SIGTERM, 143, 11, []),
    ):
        steps.hold.write_text(name)
        process = checkout.start("--python", sys.executable, *args)
        try:
            steps.wait(process, name)
            process.send_signal(number)
            time.sleep(0.2)
            assert process.poll() is None, "the run waits for its child"
        finally:
            steps.hold.unlink()
            result = checkout.finish(process)
        _assert_run(result, code)
        assert steps.last() == name
        assert checkout.check(*args)[0] == state


def test_second_run_at_the_same_time_is_refused_until_the_children_end(pip_ready):
    checkout = pip_ready
    steps = Steps(checkout)
    steps.hold.write_text("coincurve")
    process = checkout.start("--python", sys.executable)
    try:
        steps.wait(process, "coincurve")
        _assert_run(checkout.run(), 3)
        process.kill()
        process.wait(timeout=TIME_LIMIT)
        assert checkout.check()[0] == 11
        # The child of the stopped run still works, so the lock still holds.
        _assert_run(checkout.run(), 3)
    finally:
        steps.hold.unlink()
        checkout.finish(process)
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0


def test_second_checkout_is_refused_while_a_run_works_on_the_same_environment(pip_ready):
    first = pip_ready
    second = copy.copy(first)
    second.root = first.tmp / "second at the same time"
    shutil.copytree(first.root, second.root, ignore=shutil.ignore_patterns("venv"))
    foreign = first.wheel("1.0", "STRANGER = True", folder="foreign")
    second.env = dict(first.first_env)
    # The first run waits right after the install of its engine.
    first.pin(first.wheel("1.0", "BUILD = 3"))
    pip_install = f'"{first.venv}/bin/python" -m pip install --force-reinstall --no-deps -r /dev/stdin'
    steps = Steps(first, f"{pip_install} || exit 1")
    steps.hold.write_text("engine")
    process = first.start("--python", sys.executable)
    try:
        steps.wait(process, "engine")
        args = ("--venv", first.venv, "--wheel", foreign)
        assert "Another run works" in _assert_run(second.run(*args), 3)
        process.kill()
        process.wait(timeout=TIME_LIMIT)
        # The child of the stopped run still works on the environment.
        _assert_run(second.run(*args), 3)
    finally:
        steps.hold.unlink()
        first.finish(process)
    _assert_run(second.run(*args))
    assert second.check("--venv", first.venv)[0] == 0
    assert first.check()[0] == 17
    assert first.python("import tau; print(tau.STRANGER)") == "True"


def test_run_completes_an_environment_with_no_pip_and_a_stopped_creation(pip_checkout):
    checkout = pip_checkout
    checkout.pin(checkout.wheel("1.0"))
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(checkout.venv)],
                   check=True, timeout=TIME_LIMIT)
    keep = checkout.venv / "keep"
    keep.touch()
    _assert_run(checkout.run())
    assert keep.exists()

    stopped = checkout.root / "stopped"
    stopped.mkdir()
    (stopped / "tau-engine.json.tmp").touch()
    assert checkout.check("--venv", stopped)[0] == 10
    _assert_run(checkout.run("--venv", stopped))
    assert checkout.check("--venv", stopped)[0] == 0


def test_packages_of_pythonpath_do_not_count_as_installed(pip_ready):
    checkout = pip_ready
    checkout.pin(checkout.wheel("2.0"))
    shadow = checkout.tmp / "shadow"
    (shadow / "tau").mkdir(parents=True)
    (shadow / "tau/__init__.py").write_text("raise ImportError('shadow')")
    checkout.env["PYTHONPATH"] = str(shadow)
    _assert_run(checkout.run())
    assert checkout.check()[0] == 0


def test_run_builds_the_coincurve_wheel_before_it_installs_it(pip_ready):
    checkout = pip_ready
    log = checkout.tmp / "coincurve-calls"
    # Only install_coincurve.sh knows if a wheel of the cache is old.
    cache = checkout.tmp / "coincurve"
    cache.mkdir()
    (cache / f"coincurve-1-{PYTHON_TAG}-any.whl").touch()
    checkout.env["COINCURVE_WHEEL_DIR"] = str(cache)
    checkout.coincurve(f"echo \"$(command -v python) $*\" >> '{log}'")
    _assert_run(checkout.run())
    python = checkout.venv / "bin/python"
    assert log.read_text().splitlines() == [f"{python} --build-only", f"{python} "]


FAKE_PYTHON = '''#!{python} -IS
import io, os, shutil, sys, tarfile, time
from pathlib import Path

args = sys.argv[1:]
with open(os.environ["LOG"], "a") as f:
    f.write(" ".join(sys.argv) + "\\n")
if "--no-index" in args:
    sys.exit(not list(Path(os.environ["COINCURVE_WHEEL_DIR"]).glob("coincurve-2.0-*.whl")))
if args[:2] == ["-m", "venv"]:
    folder = Path(args[-1]) / "bin"
    folder.mkdir(parents=True)
    shutil.copy(sys.argv[0], folder / "python")
elif args[0] == "-":
    hook = b'f.parent.name.endswith(".dist-info")'
    with tarfile.open(f"{args[2]}/coincurve-2.0.tar.gz", "w:gz") as t:
        member = tarfile.TarInfo("coincurve-2.0/hatch_build.py")
        member.size = len(hook)
        t.addfile(member, io.BytesIO(hook))
elif args[2] == "wheel":
    end = time.monotonic() + 60
    while os.path.exists(os.environ["HOLD"]) and time.monotonic() < end:
        time.sleep(0.05)
    os.mkdir(args[-1])
    Path(args[-1], "coincurve-2.0-py3-none-any.whl").touch()
'''


class Coincurve:
    """The real install_coincurve.sh for the version 2.0, with a Python that only writes its calls."""

    def __init__(self, tmp_path):
        self.python = tmp_path / "bin/python"
        self.python.parent.mkdir()
        self.python.write_text(FAKE_PYTHON.replace("{python}", sys.executable))
        self.python.chmod(0o755)
        self.cache, self.work, self.log, self.hold = (tmp_path / n for n in ("cache", "work", "log", "hold"))
        self.cache.mkdir()
        self.work.mkdir()
        self.env = {
            "PATH": f"{self.python.parent}:{os.environ['PATH']}", "TMPDIR": str(self.work), "LOG": str(self.log),
            "HOLD": str(self.hold), "COINCURVE_WHEEL_DIR": str(self.cache), "COINCURVE_VERSION": "2.0",
        }

    def start(self, *args):
        self.log.write_text("")
        return subprocess.Popen(["sh", str(ROOT / "scripts/install_coincurve.sh"), *args], env=self.env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def run(self, *args):
        process = self.start(*args)
        out, _ = process.communicate(timeout=TIME_LIMIT)
        assert not list(self.work.iterdir())
        return process.returncode, out

    def calls(self):
        """The calls of the Python of the caller, and the calls of each other Python."""
        lines = self.log.read_text().splitlines()
        own = [line for line in lines if line.startswith(f"{self.python} ")]
        return own, [line for line in lines if line not in own]


def test_build_only_builds_the_missing_version_and_installs_nothing(tmp_path):
    coincurve = Coincurve(tmp_path)
    (coincurve.cache / "coincurve-1.0-py3-none-any.whl").touch()
    _assert_run(coincurve.run("--build-only"))
    assert (coincurve.cache / "coincurve-2.0-py3-none-any.whl").exists()
    own, builder = coincurve.calls()
    assert [line.split()[3] for line in own] == ["download", "--without-pip", "--python"]
    assert own[2].endswith("/venv/bin/python install pip")
    assert any("cmake" in line for line in builder) and any(" pip wheel " in line for line in builder)
    assert not any(line.endswith(".whl") for line in builder)

    _assert_run(coincurve.run("--build-only"))
    own, builder = coincurve.calls()
    assert len(own) == 1 and not builder
    _assert_run(coincurve.run())
    own, builder = coincurve.calls()
    assert [line.split()[3] for line in own] == ["install", "install"] and not builder


def test_coincurve_without_an_option_builds_and_installs_in_the_environment_of_the_caller(tmp_path):
    coincurve = Coincurve(tmp_path)
    _assert_run(coincurve.run())
    own, builder = coincurve.calls()
    assert own[-1].endswith("/coincurve-2.0-py3-none-any.whl") and not builder
    for args in (["--other"], ["--build-only", "extra"], ["", "--other"], ["", ""]):
        assert "usage: " in _assert_run(coincurve.run(*args), 2)
        assert coincurve.calls() == ([], [])


def test_signal_in_the_build_of_coincurve_ends_it_after_that_step(tmp_path):
    coincurve = Coincurve(tmp_path)
    for number, code in ((signal.SIGTERM, 143), (signal.SIGHUP, 143), (signal.SIGINT, 130)):
        coincurve.hold.touch()
        process = coincurve.start("--build-only")
        try:
            deadline = time.monotonic() + TIME_LIMIT
            while " pip wheel " not in coincurve.log.read_text():
                assert process.poll() is None and time.monotonic() < deadline
                time.sleep(0.05)
            process.send_signal(number)
            time.sleep(0.2)
            assert process.poll() is None and list(coincurve.work.iterdir())
        finally:
            coincurve.hold.unlink()
            out, _ = process.communicate(timeout=TIME_LIMIT)
        assert process.returncode == code, out
        assert not list(coincurve.work.iterdir()) and not list(coincurve.cache.iterdir())


def test_check_has_one_exit_code_for_each_state(pip_ready):
    checkout = pip_ready
    plain = checkout.root / "plain"
    assert checkout.check("--venv", plain)[0] == 10
    plain.mkdir()
    assert checkout.check("--venv", plain)[0] == 10

    good = checkout.mark.read_text()
    assert checkout.check()[0] == 0
    old = json.dumps({"version": "1.0", "sha256": "0" * 64, "source": "pin", "pin_file_sha256": "0" * 64})
    for bad in ("", "[]", "{}", "1", old, good.replace('"pin"', '"other"'), good.replace('"version"', '"v"')):
        checkout.mark.write_text(bad)
        assert checkout.check()[0] == 12, bad
    checkout.mark.write_text(good.replace('"1.0"', '"1.1"'))
    assert checkout.check()[0] == 14
    checkout.mark.write_text(good)
    pin_file = checkout.root / "requirements-engine.txt"
    pin = pin_file.read_text()
    pin_file.unlink()
    assert checkout.check()[0] == 15
    pin_file.write_text("# another comment\n" + pin)
    assert checkout.check()[0] == 0

    site = Path(checkout.python("import tau, os; print(os.path.dirname(os.path.dirname(tau.__file__)))"))
    module = site / "tau/__init__.py"
    code = module.read_text()
    for broken in ("raise ImportError('one\\ntwo')", "import os; os._exit(7)", "import os; os.abort()",
                   "raise SystemExit(0)", "raise SystemExit(16)", "import os; os._exit(0)", "import os; os._exit(16)",
                   "import os; print(0, flush=True); os._exit(0)", "raise KeyboardInterrupt", "raise BaseException"):
        module.write_text(broken)
        code_of_check, out = checkout.check()
        assert code_of_check == 13 and "The engine does not load" in out, broken
    module.write_text(code)
    (site / "tau.pth").write_text("import sys, types; sys.modules['tau'] = m = types.ModuleType('tau'); m.__file__ = '/'\n")
    assert "another module has the name tau" in checkout.check()[1]
    (site / "tau.pth").unlink()
    (site / "tau_nanobind-1.0.dist-info").rename(site / "gone")
    code, out = checkout.check()
    assert code == 13 and "tau-nanobind is not installed" in out
    (site / "gone").rename(site / "tau_nanobind-1.0.dist-info")
    assert checkout.check()[0] == 0
    checkout.mark.unlink()
    assert checkout.check()[0] == 11


def test_refused_run_changes_nothing(pip_checkout):
    checkout = pip_checkout
    wheel = checkout.wheel("1.0")
    checkout.pin(wheel)
    empty = checkout.root / "empty"
    empty.mkdir()
    old = checkout.root / "old"
    (old / "bin").mkdir(parents=True)
    (old / "pyvenv.cfg").touch()
    (old / "tau-engine.json").write_text("{}")
    fake = old / "bin/python"
    fake.write_text("#!/bin/sh\necho 3.2\n")
    fake.chmod(0o755)
    wrong_name = checkout.tmp / "other-1.0-py3-none-any.whl"
    wrong_name.touch()
    before = sorted(checkout.root.rglob("*"))
    for args, text in (
        (["--venv", empty], "is no Python environment"),
        (["--venv", old], f"has Python 3.2, but the engine needs Python {PYTHON_VERSION}"),
        (["--python", fake], f"is Python 3.2, but the engine needs Python {PYTHON_VERSION}"),
        (["--python", checkout.tmp / "none"], "There is no Python at"),
        (["--wheel", checkout.tmp / "none.whl"], "There is no wheel at"),
        (["--wheel", wrong_name], "is no engine wheel"),
    ):
        assert text in _assert_run(checkout.run(*args), 1)
    assert f"Python {PYTHON_VERSION} is missing" in _assert_run(checkout.run(python=False), 1)
    checkout.pin(wheel, machine="other")
    assert "has no engine wheel for this platform. Build tau-lang from source" in _assert_run(checkout.run(), 1)
    checkout.write("requirements-engine.txt", "# empty\n")
    assert "names no engine wheel" in _assert_run(checkout.run(), 1)
    assert sorted(checkout.root.rglob("*")) == before
    (checkout.root / "requirements-engine.txt").unlink()
    assert "requirements-engine.txt is missing" in _assert_run(checkout.run(), 1)


def test_paths_start_at_the_folder_of_the_caller_and_python_comes_from_path(pip_checkout):
    checkout = pip_checkout
    checkout.pin(checkout.wheel("1.0"))
    wheel = checkout.wheel("1.1")
    _script(checkout.tmp / "bin" / f"python{PYTHON_VERSION}", f'exec "{sys.executable}" "$@"')
    args = ("--venv", "a venv", "--wheel", wheel.relative_to(checkout.tmp))
    _assert_run(checkout.run(*args, python=False))
    assert checkout.check("--venv", "a venv")[0] == 0
    assert checkout.python("import tau; print(tau.VERSION)", checkout.tmp / "a venv") == "1.1"


def test_uv_finds_the_python_and_its_failure_ends_the_run(pip_checkout):
    checkout = pip_checkout
    checkout.pin(checkout.wheel("1.0"))
    log = checkout.tmp / "uv-calls"
    checkout.fake_uv(
        f"echo \"$*\" >> '{log}'\n[ \"$1\" = python ] && echo '{sys.executable}' && exit 0\nexit 1")
    assert "The environment was not made" in _assert_run(checkout.run(python=False), 1)
    assert log.read_text().splitlines()[0] == f"python find {PYTHON_VERSION}"
    assert checkout.check()[0] == 10


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes to each folder")
def test_folder_that_is_not_writable_is_refused(pip_checkout):
    checkout = pip_checkout
    checkout.pin(checkout.wheel("1.0"))
    closed = checkout.tmp / "closed"
    closed.mkdir()
    (closed / "pyvenv.cfg").touch()
    closed.chmod(0o555)
    try:
        assert "is not writable" in _assert_run(checkout.run("--venv", closed), 1)
        assert "was not made" in _assert_run(checkout.run("--venv", closed / "new"), 1)
    finally:
        closed.chmod(0o755)


def test_usage(pip_checkout):
    assert "Exit codes of --check" in _assert_run(pip_checkout.run("--help"))
    for args in (["--venv"], ["--venv", ""], ["--other"], ["--check", "--wheel", "a.whl"]):
        assert "usage: " in _assert_run(pip_checkout.run(*args, python=False), 2)
