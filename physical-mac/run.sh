#!/bin/bash
# Portable kit entry point: only the optional xctrace subsystem may ask for diagnostic permissions.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")" && pwd)"
if [[ "${1:-}" == one ]]; then
  shift
  unset PYTHONPATH PYTHONHOME PYTHONOPTIMIZE
  export PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
  if [[ "$#" == 1 && "$1" == --rehearse ]] ||
     [[ "$#" == 2 && ( "$1" == --rehearse && "$2" == --vvv || "$1" == --vvv && "$2" == --rehearse ) ]]; then
    exec "${KECCAK_PYTHON:-python3}" -IB "$ROOT/one_run.py" "$@"
  fi
  exec "${KECCAK_PYTHON:-python3.12}" -IB "$ROOT/one_run.py" "$@"
fi
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] || { echo 'Native Apple Silicon Mac required'; exit 2; }
[[ "$(id -u)" != 0 ]] || { echo 'Do not run the entire research kit as root'; exit 2; }
PYTHON=${KECCAK_PYTHON:-python3.12}
"$PYTHON" -I -c 'import platform,sys; sys.exit(0 if sys.version_info[:2]==(3,12) and platform.machine()=="arm64" else 2)' || { echo 'Install trusted native arm64 Python 3.12 and Xcode before proceeding'; exit 2; }
"$PYTHON" "$ROOT/verify_bundle.py" "$ROOT"
export PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE= OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 PYTHONHASHSEED=0
if [[ "${1:-}" == native-tools ]]; then
  shift
  exec "$PYTHON" "$ROOT/mac/native_tooling.py" "$@"
fi
if [[ "${1:-}" == commission ]]; then
  shift
  exec "$PYTHON" "$ROOT/commission.py" "$@"
fi
exec "$PYTHON" "$ROOT/launch.py" "$@"
