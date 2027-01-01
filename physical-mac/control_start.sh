#!/bin/bash
# Called only by Start Research.command. Bash 3.2 compatible. No network upload.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")" && pwd -P)"
export PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE= OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
unset PYTHONHOME PYTHONPATH
stop() { printf 'Stopped: %s\n' "$1" >&2; exit 2; }
[[ "$#" == 0 || ( "$#" == 1 && "$1" == --vvv ) ]] || stop 'Expected only the optional --vvv switch.'
if [[ "$#" == 1 ]]; then
  echo 'Verbose diagnostics requested. A recording requires a sealed template and local consent. Output stays private.' >&2
fi
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || stop 'Native non-root Apple Silicon Mac required.'
[[ -z "${CI:-}" && -z "${GITHUB_ACTIONS:-}" ]] || stop 'This entry is not for CI.'
[[ "$(/usr/sbin/sysctl -n kern.hv_vmm_present)" == 0 ]] || stop 'Physical Mac required.'
/usr/bin/xcrun --find coremlcompiler >/dev/null || stop 'Full Xcode required.'
PYTHON=${KECCAK_PYTHON:-python3.12}
"$PYTHON" -IB -c 'import platform,sys; sys.exit(0 if sys.version_info[:2]==(3,12) and platform.machine()=="arm64" else 2)' || stop 'Native Python 3.12 required.'
BASE="$(cd "$HOME" && pwd -P)"
case "$BASE/" in "$ROOT/"*) stop 'Choose a home directory outside the kit.';; esac
if git -C "$BASE" rev-parse --is-inside-work-tree >/dev/null 2>&1; then stop 'Home is inside a Git worktree.'; fi
if [[ -f "$ROOT/combined.tracetemplate" ]]; then
  echo 'Recording build. One private control capture. No target runs or uploads.'
else
  echo 'Untraced build. Control outputs only. No recording, target runs or uploads.'
fi
if [[ ! -f "$ROOT/BUILD.json" ]]; then
  # The source route always builds outside the checkout.
  [[ -f "$ROOT/build_local.sh" ]] || stop 'Source builder missing.'
  git -C "$ROOT" rev-parse --verify HEAD || stop 'Clean checkout required.'
  echo 'Local build: pinned wheels from PyPI; build and verify an app with eight synthetic CPU-only control predictions.'
  printf 'Type BUILD to approve that setup, or Return to cancel: '
  IFS= read -r answer || exit 2
  [[ "$answer" == BUILD ]] || stop 'Setup declined.'
  B=$(mktemp -d "$BASE/Mac-build.XXXXXXXX")
  KIT="$B/kit"
  echo "Private build directory: $B"
  bash "$ROOT/build_local.sh" "$KIT" >"$B/build.log" 2>&1 || stop 'Build failed. Keep build.log private; do not retry automatically.'
  export KECCAK_PYTHON="$KIT.env/bin/python"
  bash "$ROOT/make_control_app.sh" "$KIT" "$B/built-app" >"$B/app.log" 2>&1 || stop 'App build or CPU verification failed. Keep app.log private.'
  exec "$B/built-app/relocated test/Mac Control.app/Contents/MacOS/MacControl" "$@"
else
  KIT="$ROOT"
  "$PYTHON" -IB "$KIT/verify_bundle.py" "$KIT" || stop 'Kit verification failed.'
  VENV=${KECCAK_EXISTING_VENV:-$KIT.env}
  if [[ ! -x "$VENV/bin/python" ]]; then
    echo 'The locked Python environment is missing. Setup downloads pinned wheels from PyPI.'
    printf 'Type SETUP to approve a private environment, or Return to cancel: '
    IFS= read -r answer || exit 2
    [[ "$answer" == SETUP ]] || stop 'Setup declined.'
    B=$(mktemp -d "$BASE/Mac-setup.XXXXXXXX")
    VENV="$B/env"
    "$PYTHON" -m venv "$VENV"
    "$VENV/bin/python" -m pip install --only-binary=:all: --require-hashes --index-url https://pypi.org/simple -r "$KIT/requirements-mac-hashes.lock" >"$B/setup.log" 2>&1 || stop 'Setup failed.'
  fi
  "$VENV/bin/python" -m pip check
  export KECCAK_PYTHON="$VENV/bin/python"
fi
if [[ -f "$KIT/combined.tracetemplate" ]]; then
  exec bash "$KIT/run.sh" one "$@"
fi
exec bash "$KIT/run.sh" one --check "$@"
