#!/usr/bin/env bash
# Pure implementation stays untouched. This entry point collects observations.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
output=${1:-study/results}
variant_run=${2:-}
variant_args=()
if [[ -n "$variant_run" ]]; then variant_args=(--variant-run "$variant_run"); fi
mkdir -p "$output"
if [[ -f "$output/native-telemetry.sqlite" || -f "$output/native-characterization.json" ]]; then
  echo "Refusing to overwrite previous native evidence: $output" >&2; exit 1
fi
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 PYTHONOPTIMIZE= PYTHONHASHSEED=0
export PYTHONPATH="$repo/study${PYTHONPATH:+:$PYTHONPATH}"
python ci/host_inventory.py --output "$output/host-inventory.json"
python ci/artifact_identity.py --output "$output/artifact-identity.json"
python -m pip freeze > "$output/dependencies.txt"
set +e
python -u ci/native_probe.py --output "$output" "${variant_args[@]}" 2>&1 | tee "$output/native-probe.log"
status=${PIPESTATUS[0]}
set -e
# A bounded separately traced workload, explicitly not part of latency samples.
if [[ "$status" == 0 && "${KECCAK_TRACES:-1}" == 1 ]]; then
  python -u ci/trace_probe.py --output "$output" "${variant_args[@]}" 2>&1 | tee "$output/instruments.log"
else
  printf '{"status":"skipped","reason":"native correctness gate failed or traces disabled"}\n' > "$output/instruments-summary.json"
fi
python ci/telemetry_db.py "$output"
exit "$status"
