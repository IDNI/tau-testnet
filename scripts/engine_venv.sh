#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
usage: scripts/engine_venv.sh [--venv <folder>] [--python <file>] [--wheel <file>]
       scripts/engine_venv.sh --check [--venv <folder>]

Make the complete Python environment of this checkout: the packages of
requirements.txt, coincurve, the tau-testnet command and the tau-lang engine
that requirements-engine.txt pins. Run it again after a change of these files.
It uses uv when uv is installed, and pip if not.

  --venv <folder>   the environment (default: venv in the root of the checkout)
  --python <file>   the Python for a new environment
  --wheel <file>    install this engine wheel in place of the pin
  --check           install nothing, and tell the state of the environment

Exit codes of a run:
  0   the environment is complete
  1   the run failed, and the message gives the reason
  2   the arguments are wrong
  3   another run works in this checkout or on this environment

Exit codes of --check:
  0   a test run may start: the last run completed the environment for this
      checkout and its files, and its engine (the pin or --wheel) loads
  2   the arguments are wrong
  10  the folder is no Python environment
  11  the environment is not complete: tau-engine.json is missing
  12  tau-engine.json is not valid
  13  the engine does not load
  14  the installed engine is not the engine of the last run
  15  the engine is not the pin of this checkout
  16  requirements.txt or pyproject.toml changed after the last run
  17  the last run was for another checkout
EOF
}

say() { echo "engine_venv: $1"; }
die() { echo "engine_venv: $1" >&2; exit "${2:-1}"; }
bad_usage() { echo "engine_venv: $1" >&2; usage >&2; exit 2; }
absolute() { case "$1" in /*) echo "$1" ;; *) echo "$PWD/$1" ;; esac; }

root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
pin_file="$root/requirements-engine.txt"
venv="$root/venv"
python= wheel= check=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --venv|--python|--wheel)
            [ -n "${2:-}" ] || bad_usage "$1 needs a value."
            case "$1" in
                --venv) venv="$(absolute "$2")" ;;
                --python) python="$(command -v -- "$2")" || die "There is no Python at $2."
                          python="$(absolute "$python")" ;;
                --wheel) wheel="$(absolute "$2")" ;;
            esac
            shift 2 ;;
        --check) check=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) bad_usage "Unknown argument: $1" ;;
    esac
done
[ -z "$check" ] || [ -z "$python$wheel" ] || bad_usage "--check takes only --venv."

# With a PYTHONPATH, pip takes a package of that folder for an installed one.
unset PYTHONPATH PYTHONHOME
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_QUIET=1
venv_python="$venv/bin/python"
mark="$venv/tau-engine.json"
# This file exists from the first step of a run until its rename to the mark.
# Until the last step, it holds the mark of the run before.
unfinished="$venv/tau-engine.json.tmp"
newline='
'

is_environment() { [ -f "$venv/pyvenv.cfg" ] || [ -f "$unfinished" ]; }
python_version() { "$1" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null; }
sha256_of() {
    "$python" -I -c 'import hashlib, sys
print(hashlib.file_digest(open(sys.argv[1], "rb"), "sha256").hexdigest())' "$1"
}
packages_sha256() {
    requirements_sha256="$(sha256_of "$root/requirements.txt")"
    pyproject_sha256="$(sha256_of "$root/pyproject.toml")"
}

# Python gives the marker values: under Rosetta, uname can differ.
pin_requirement() {
    local marker
    marker="$("$python" -I -c 'import platform, sys
print(f"sys_platform == \"{sys.platform}\" and platform_machine == \"{platform.machine()}\"")')"
    sed -n "/^tau-nanobind @ .* ; $marker --hash=sha256:[0-9a-f]\{64\}\$/p" "$pin_file"
}

# The last line of the output is "engine_venv <code>: <text>".
engine_python() {
    "$venv_python" -I - "$@" "$root" "$requirements_sha256" "$pyproject_sha256" <<'PY'
import base64, csv, hashlib, json, os, sys
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path

def end(code, text):
    print(f"\nengine_venv {code}: {text}")
    sys.exit(code)

mode, path, *facts = sys.argv[1:]
now = dict(zip(("sha256", "source", "checkout", "requirements_sha256", "pyproject_sha256"), facts, strict=True))
if mode != "write":
    try:
        with open(path, encoding="utf-8") as f:
            mark = json.load(f)
        if mark["source"] not in ("pin", "file") or mark.keys() != {*now, "version", "record_sha256"}:
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        end(12, "tau-engine.json is not valid. Run scripts/engine_venv.sh again.")
try:
    installed = distribution("tau-nanobind")
    import tau
    if not os.path.samefile(tau.__file__, installed.locate_file("tau/__init__.py")):
        raise ImportError(f"another module has the name tau: {tau.__file__}")
except PackageNotFoundError:
    end(13, "The engine does not load: tau-nanobind is not installed.")
except (Exception, SystemExit) as e:
    end(13, f"The engine does not load: {' '.join((str(e) if isinstance(e, Exception) else repr(e)).split())}")
now["version"] = installed.version
record = installed.read_text("RECORD") or ""
now["record_sha256"] = hashlib.sha256(record.encode()).hexdigest()

def wrong_files():
    known = set()
    for name, digest, _ in csv.reader(record.splitlines()):
        path = Path(installed.locate_file(name))
        known.add(path)
        # Python makes and removes the files of __pycache__ itself.
        if path.parent.name == "__pycache__" or (not digest and path.parent.suffix == ".dist-info"
                and path.name in ("RECORD", "INSTALLER", "REQUESTED", "direct_url.json")):
            continue
        try:
            with open(path, "rb") as f:
                found = base64.urlsafe_b64encode(hashlib.file_digest(f, "sha256").digest()).decode().rstrip("=")
        except OSError:
            found = None
        if digest != f"sha256={found}":
            yield path
    for path in Path(installed.locate_file("tau")).rglob("*"):
        if path not in known and path.parent.name != "__pycache__" and (path.is_symlink() or not path.is_dir()):
            yield path

for path in wrong_files():
    end(14, f"The file {str(path)!r} differs from the engine wheel. " + (
        "Remove it and run scripts/engine_venv.sh again, or give another folder with --venv."
        if mode == "write" else "Run scripts/engine_venv.sh again."))
if mode == "write":
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(now, f, indent=2)
            f.write("\n")
    except OSError as e:
        end(12, f"tau-engine.json was not written: {e}")
    mark = now

def changed(*keys):
    return any(mark[key] != now[key] for key in keys)

again = "Run scripts/engine_venv.sh again."
if changed("version", "record_sha256"):
    end(14, f"The installed engine {installed.version} is not the engine of the last run. {again}")
if mode == "check" and changed("checkout"):
    end(17, f"The last run was for the checkout {mark['checkout']!r}. Give another folder with --venv.")
if changed("sha256") and (mode == "keep" or mark["source"] == "pin"):
    end(15, f"The engine {installed.version} is not the pin of this checkout. {again}")
if mode == "check" and changed("requirements_sha256", "pyproject_sha256"):
    end(16, f"requirements.txt or pyproject.toml changed after the last run. {again}")
end(0, f"The engine {installed.version} is ready ({'the pin' if mark['source'] == 'pin' else 'from --wheel'}).")
PY
}

# engine_state <mode> <mark file> <sha256 of the wanted wheel> <its source>
# Modes: check gives the text and the code of --check, keep gives 0 when the
# installed engine is the wanted wheel, write makes the mark for that engine.
engine_state() {
    local out rc=0
    # The shell writes its own text to stderr when a crash stops Python.
    out="$( { engine_python "$@"; } 2>/dev/null)" || rc=$?
    # An engine can end Python at import with each exit code.
    out="${out##*$newline}"
    case "$out" in
        "engine_venv $rc: "*) say "${out#*: }"; return "$rc" ;;
    esac
    say "The engine does not load: Python stopped with exit code $rc."
    return 13
}

if [ -n "$check" ]; then
    is_environment && python_version "$venv_python" >/dev/null \
        || { say "$venv is no Python environment."; exit 10; }
    [ -f "$mark" ] || { say "The environment is not complete. Run scripts/engine_venv.sh again."; exit 11; }
    python="$venv_python"
    # A missing file gives an empty value, which no mark has.
    packages_sha256 2>/dev/null || true
    pin="$(pin_requirement 2>/dev/null || true)"
    rc=0
    engine_state check "$mark" "${pin##*:}" pin || rc=$?
    exit "$rc"
fi

for file in requirements-engine.txt requirements.txt pyproject.toml; do
    [ -f "$root/$file" ] || die "$root/$file is missing."
done
if [ -n "$wheel" ]; then
    [ -f "$wheel" ] || die "There is no wheel at $wheel."
    case "${wheel##*/}" in
        tau_nanobind-*.whl) ;;
        *) die "${wheel##*/} is no engine wheel. Its name must be tau_nanobind-<version>-<tags>.whl." ;;
    esac
fi
if [ -e "$venv" ] || [ -L "$venv" ]; then
    is_environment || die "$venv exists and is no Python environment. Give another folder with --venv."
fi

# The file name of the wheel gives the one Python version that can load it.
wheel_python() { sed -n 's/.*tau_nanobind-[^ ]*-cp3\([0-9]*\)-.*/3.\1/p' | head -n 1; }
need="$(echo "${wheel##*/}" | wheel_python)"
[ -n "$need" ] || need="$(sed -n '/^tau-nanobind @ /p' "$pin_file" | wheel_python)"
[ -n "$need" ] || die "requirements-engine.txt names no engine wheel."

uv="$(command -v uv || true)"
has="$(python_version "$venv_python" || true)"
if [ -n "$has" ]; then
    [ "$has" = "$need" ] \
        || die "$venv has Python $has, but the engine needs Python $need. Give another folder with --venv."
    [ -n "$python" ] || python="$venv_python"
elif [ -z "$python" ]; then
    python="$(command -v "python$need" || { [ -n "$uv" ] && "$uv" python find "$need" 2>/dev/null; } || true)"
    [ -n "$python" ] || die "Python $need is missing. Install it, or name it with --python."
fi
has="$(python_version "$python" || true)"
[ "$has" = "$need" ] || die "$python is Python ${has:-of an unknown version}, but the engine needs Python $need."

if [ -n "$wheel" ]; then
    source=file
    requirement="tau-nanobind @ $("$python" -I -c 'import pathlib, sys
print(pathlib.Path(sys.argv[1]).as_uri())' "$wheel") --hash=sha256:$(sha256_of "$wheel")"
else
    source=pin
    requirement="$(pin_requirement)"
    [ -n "$requirement" ] || die "requirements-engine.txt has no engine wheel for this platform. \
Build tau-lang from source (README.md, \"Run from source\") and give its wheel with --wheel."
fi
sha256="${requirement##*:}"
packages_sha256

# lock <descriptor> <its file> <the place of the other run>
lock() {
    "$python" -I -c 'import fcntl, sys
try:
    fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(3)' "$1" || { [ "$?" = 3 ] && die "Another run works $3. Wait for its end." 3
        die "The lock of $2 failed."; }
}
# A child of a stopped run keeps the descriptors 8 and 9, so each lock holds
# until its end.
exec 9<"$pin_file"
lock 9 requirements-engine.txt "in this checkout"

# With these traps, the shell waits for its child, and starts no further step.
trap 'exit 143' TERM HUP
trap 'exit 130' INT

install() {
    if [ -n "$uv" ]; then
        "$uv" pip install --quiet --python "$venv_python" "$@"
    else
        "$venv_python" -m pip install "$@"
    fi
}
install_engine() {
    if [ -n "$uv" ]; then
        # The cache of uv can hold an edited engine file, and a link to the
        # cache takes an edit into other environments.
        install --no-cache --link-mode copy --reinstall-package tau-nanobind --no-deps --require-hashes "$@"
    else
        install --force-reinstall --no-deps --require-hashes "$@"
    fi
}

cd "$root"
[ -d "$venv" ] || mkdir -p "$venv" || die "The folder $venv was not made."
# Two checkouts can share one environment.
exec 8<"$venv"
lock 8 "$venv" "on the environment $venv"
if [ -f "$mark" ]; then mv -f "$mark" "$unfinished"; else : >> "$unfinished"; fi \
    || die "The folder $venv is not writable."

if ! "$venv_python" -m pip --version >/dev/null 2>&1; then
    say "makes the environment $venv with Python $need"
    if [ -n "$uv" ]; then
        "$uv" venv --quiet --seed --allow-existing --python "$python" "$venv"
    else
        # uv takes the newest pip too.
        "$python" -m venv --upgrade-deps "$venv"
    fi || die "The environment was not made."
fi

say "installs coincurve"
# The build tools of coincurve stay out of the environment.
PATH="$venv/bin:$PATH" "$root/scripts/install_coincurve.sh" --build-only || die "The build of coincurve failed."
PATH="$venv/bin:$PATH" "$root/scripts/install_coincurve.sh" || die "The install of coincurve failed."

say "installs the packages of requirements.txt and the tau-testnet command"
install -r "$root/requirements.txt" -e "$root" || die "The install of the packages failed."

if ! engine_state keep "$unfinished" "$sha256" "$source" >/dev/null; then
    say "installs the engine"
    : > "$unfinished"
    # The pin file can change during the run, so this line is the source.
    echo "$requirement" | install_engine -r /dev/stdin \
        || die "The install of the engine failed. When this system cannot use the wheel, \
build tau-lang from source and give its wheel with --wheel."
fi
engine_state write "$unfinished" "$sha256" "$source" || die "The environment is not complete."
mv -f "$unfinished" "$mark"
