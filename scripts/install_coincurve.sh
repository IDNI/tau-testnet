#!/bin/sh
# coincurve 21.0.0 has no cp315 wheel, and its sdist build hook cannot find the
# LICENSE that cffi 2.x ships under dist-info/licenses/; patch the hook and build locally.
#
# usage: scripts/install_coincurve.sh [--build-only]
# --build-only builds a missing wheel into the cache, and installs nothing.
set -eu
build_only=
case "$#:${1:-}" in
    0:|1:) ;;
    1:--build-only) build_only=1 ;;
    *) echo "usage: scripts/install_coincurve.sh [--build-only]" >&2; exit 2 ;;
esac
VERSION="${COINCURVE_VERSION:-21.0.0}"
CACHE="${COINCURVE_WHEEL_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/coincurve-wheels}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/coincurve.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# With these traps, the shell waits for its child before it removes the folder.
trap 'exit 143' TERM HUP
trap 'exit 130' INT

# pip itself decides wheel/interpreter compatibility; the second pass only pulls dependencies.
if [ -n "$build_only" ]; then
    if python -m pip download --no-index --no-deps --find-links "$CACHE" --dest "$WORK/found" \
        "coincurve==$VERSION" >/dev/null 2>&1; then
        exit 0
    fi
    # Some systems have a Python with no ensurepip.
    python -m venv --without-pip "$WORK/venv"
    python -m pip --python "$WORK/venv/bin/python" install pip
    PATH="$WORK/venv/bin:$PATH"
elif python -m pip install --no-index --no-deps --find-links "$CACHE" "coincurve==$VERSION" 2>/dev/null; then
    python -m pip install --find-links "$CACHE" "coincurve==$VERSION"
    exit 0
fi

python -m pip install --upgrade pip
python -m pip install "cffi==2.0.0" setuptools hatchling "scikit-build-core>=0.9.0" cmake ninja
python - "$VERSION" "$WORK" <<'PY'
import hashlib, json, sys, urllib.request
version, work = sys.argv[1:]
with urllib.request.urlopen(f"https://pypi.org/pypi/coincurve/{version}/json") as r:
    sdist = next(u for u in json.load(r)["urls"] if u["packagetype"] == "sdist")
data = urllib.request.urlopen(sdist["url"]).read()
assert hashlib.sha256(data).hexdigest() == sdist["digests"]["sha256"]
open(f"{work}/coincurve-{version}.tar.gz", "wb").write(data)
PY
tar -xzf "$WORK"/coincurve-"$VERSION".tar.gz -C "$WORK"
SRC="$WORK/coincurve-$VERSION"
sed -i.bak 's/f\.parent\.name\.endswith("\.dist-info")/".dist-info" in str(f.parent)/' "$SRC/hatch_build.py"
grep -q '".dist-info" in str(f.parent)' "$SRC/hatch_build.py"
python -m pip wheel --no-build-isolation --no-deps "$SRC" -w "$WORK/wheels"
mkdir -p "$CACHE"
cp "$WORK"/wheels/coincurve-*.whl "$CACHE"/
[ -z "$build_only" ] || exit 0
python -m pip install "$WORK"/wheels/coincurve-*.whl
