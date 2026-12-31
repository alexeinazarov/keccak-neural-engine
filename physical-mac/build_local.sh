#!/bin/bash
# Build from a trusted clean fork/clone using pinned packages, no sudo or uploads.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$#" == 1 ]] || { echo 'Usage: bash physical-mac/build_local.sh /absolute/path/to/new-kit'; exit 2; }
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || { echo 'Use a non-root session on a native Apple Silicon Mac'; exit 2; }
PYTHON=${KECCAK_PYTHON:-python3.12}
"$PYTHON" -I -c 'import platform,sys; sys.exit(0 if sys.version_info[:2]==(3,12) and platform.machine()=="arm64" else 2)' || { echo 'Install trusted native arm64 Python 3.12'; exit 2; }
OUT="$("$PYTHON" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$1")"
case "$OUT/" in "$ROOT/"*) echo 'Choose an output path outside the source checkout';exit 2;; esac
[[ ! -e "$OUT" && ! -e "$OUT.env" ]] || { echo 'Choose a new output directory';exit 2; }
xcrun --find coremlcompiler >/dev/null
xcrun --find swiftc >/dev/null
[[ -z "$(git -C "$ROOT" status --porcelain --untracked-files=normal)" ]] || { echo 'Build requires a clean source checkout';exit 2; }
COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
"$PYTHON" -m venv "$OUT.env"
"$OUT.env/bin/python" -m pip install --only-binary=:all: --require-hashes --index-url https://pypi.org/simple -r "$ROOT/physical-mac/requirements-mac-hashes.lock"
"$OUT.env/bin/python" -m pip check
export PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE= OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 PYTHONHASHSEED=0
TEMPLATE="$ROOT/physical-mac/combined.tracetemplate"
if [[ -f "$TEMPLATE" ]]; then
  git -C "$ROOT" ls-files --error-unmatch physical-mac/combined.tracetemplate >/dev/null
  "$OUT.env/bin/python" "$ROOT/physical-mac/build_bundle.py" --out "$OUT" --source-commit "$COMMIT" --control-template "$TEMPLATE"
else
  "$OUT.env/bin/python" "$ROOT/physical-mac/build_bundle.py" --out "$OUT" --source-commit "$COMMIT"
fi
printf 'Verified kit: %s\nReusable environment: %s\n' "$OUT" "$OUT.env"
