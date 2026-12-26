#!/usr/bin/env bash
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/study/results/ane-core"
[[ ! -e "$OUT" ]] || { echo "Existing experimental evidence; refuse overwrite"; exit 2; }
mkdir -p "$OUT"
D=$(mktemp -d)
trap 'rm -rf -- "$D"' EXIT
cp "$ROOT/experiments/ane-core/"*.py "$D/"
mkdir -p "$D/analysis"
export PYTHONPATH="$ROOT/study:$ROOT/ci" PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE= OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 PYTHONHASHSEED=0
python "$ROOT/ci/host_inventory.py" --output "$OUT/host-inventory.json"
python -m pip freeze > "$OUT/dependencies.txt"
python -m pip check > "$OUT/dependency-check.log"
python - "$ROOT/experiments/ane-core" "$OUT/source-sha256.json" <<'PY'
import sys,hashlib,json
from pathlib import Path
p=Path(sys.argv[1]); Path(sys.argv[2]).write_text(json.dumps({f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(p.glob('*.py'))},indent=2)+'\n')
PY
cd "$D"
copy_evidence() {
  for f in analysis/*.csv analysis/*.json; do
    if [[ -f "$f" ]]; then cp "$f" "$OUT/" || return 1; fi
  done
  for m in artifacts/*; do
    [[ -d "$m" ]] || continue
    label=${m##*/}; graph="$ROOT/study/graphs/experimental-$label"; [[ ! -e "$graph" ]] || return 1
    mkdir -p "$graph" || return 1
    cp -R "$m/." "$graph/" || return 1
  done
}
trap 'rc=$?; trap - EXIT; set +e; copy_evidence; copy_rc=$?; rm -rf -- "$D"; if [[ "$rc" -eq 0 ]]; then rc=$copy_rc; fi; exit "$rc"' EXIT
python -u export_models.py W1 W8 W32 V8 V32 Control 2>&1 | tee "$OUT/export.log"
python -u verify_core.py W1 W8 W32 V8 V32 Control 2>&1 | tee "$OUT/verify.log"
python -u compare.py 2>&1 | tee "$OUT/compare.log"
