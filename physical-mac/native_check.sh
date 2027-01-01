#!/bin/bash
# Developer synthetic checks only. No Instruments, app launch or prediction.
set -euo pipefail
umask 077
[[ $# == 1 && "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] || exit 2
ROOT="$(cd "$(dirname "$0")" && pwd -P)"
PY="${KECCAK_PYTHON:-python3.12}"
exec "$PY" -IB "$ROOT/native_contract.py" --native "$1"
