#!/bin/bash
# Double-click from Finder. Does not use sudo, upload, install a service or change security policy.
set -u
umask 077
export PATH="/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
ROOT="$(cd "$(dirname "$0")" && pwd)" || exit 2
BASE="${KECCAK_OUTPUT_ROOT:-$HOME/Downloads}"
if [[ ! -d "$BASE" ]]; then BASE="$HOME"; fi
OUT=$(mktemp -d "$BASE/Keccak-Research.XXXXXXXX") || exit 2
ARCH=$(/usr/bin/uname -m)
OS=$(/usr/bin/sw_vers -productVersion 2>/dev/null || echo unknown)
BUILD=$(/usr/bin/sw_vers -buildVersion 2>/dev/null || echo unknown)
MODEL=$(/usr/sbin/sysctl -n hw.model 2>/dev/null || echo unknown)
CHIP=$(/usr/sbin/sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)
RAM=$(/usr/sbin/sysctl -n hw.memsize 2>/dev/null || echo unknown)
CORES=$(/usr/sbin/sysctl -n hw.logicalcpu 2>/dev/null || echo unknown)
VM=$(/usr/sbin/sysctl -n kern.hv_vmm_present 2>/dev/null || echo unknown)
# Values must be technical tokens; unknown rather than copying arbitrary output.
clean() { local val="$1"; if [[ "$val" =~ ^[A-Za-z0-9._,\ \(\)@+-]{1,100}$ && "$val" != *@* ]]; then printf '%s' "$val"; else printf unknown; fi; }
ARCH=$(clean "$ARCH"); OS=$(clean "$OS"); BUILD=$(clean "$BUILD"); MODEL=$(clean "$MODEL"); CHIP=$(clean "$CHIP"); RAM=$(clean "$RAM"); CORES=$(clean "$CORES"); VM=$(clean "$VM")
SOURCE=$(/usr/bin/awk -F'"' '/"source_commit"/ {print $4;exit}' "$ROOT/BUILD.json")
[[ "$SOURCE" =~ ^[0-9a-f]{40}$ ]] || SOURCE=unknown
RUN_ID=$(/usr/bin/uuidgen 2>/dev/null | tr '[:upper:]' '[:lower:]')
[[ "$RUN_ID" =~ ^[0-9a-f-]{36}$ ]] || RUN_ID=unknown
RUN_UTC=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
STATUS=READY
strict_rc=not_run; adaptive_rc=not_run
strict_screen=NOT_RUN; adaptive_screen=NOT_RUN
ane_exposed=unknown; gpu_exposed=unknown
report() {
  printf '{"schema":1,"run_id":"%s","run_utc":"%s","source_commit":"%s","status":"%s","architecture":"%s","os":"%s","build":"%s","machine_model":"%s","chip_reported":"%s","memory_bytes_reported":"%s","logical_cores_reported":"%s","virtualization_flag_reported":"%s","strict_exit":"%s","adaptive_exit":"%s","strict_screen":"%s","adaptive_screen":"%s","ane_exposed":"%s","gpu_exposed":"%s","placement":"NOT DEMONSTRATED"}\n' "$RUN_ID" "$RUN_UTC" "$SOURCE" "$STATUS" "$ARCH" "$OS" "$BUILD" "$MODEL" "$CHIP" "$RAM" "$CORES" "$VM" "$strict_rc" "$adaptive_rc" "$strict_screen" "$adaptive_screen" "$ane_exposed" "$gpu_exposed" > "$OUT/compatibility.json"
  # The return container includes only the explicitly selected result archives.
  local files=(compatibility.json)
  [[ "$strict_screen" == ACCEPTED ]] && files+=(strict.zip)
  [[ "$adaptive_screen" == ACCEPTED ]] && files+=(adaptive.zip)
  (cd "$OUT" && /usr/bin/shasum -a 256 "${files[@]}" > SHA256SUMS && /usr/bin/zip -q "$OUT-results.zip" "${files[@]}" SHA256SUMS) || { echo 'Could not create ZIP; keep compatibility.json privately.'; return 2; }
  printf '\nResults for private review: %s\nRaw diagnostics remain private in %s\n' "$OUT-results.zip" "$OUT"
  if [[ ${KECCAK_NO_OPEN:-0} != 1 ]]; then /usr/bin/open -R "$OUT-results.zip" 2>/dev/null || true; fi
}
if [[ "$(/usr/bin/uname -s)" != Darwin ]]; then STATUS=NOT_MACOS
elif [[ "$(id -u)" == 0 ]]; then STATUS=ROOT_NOT_SUPPORTED
elif [[ "$ARCH" != arm64 ]]; then STATUS=NATIVE_ARM64_REQUIRED
elif [[ ! "$OS" =~ ^([0-9]+)(\.|$) ]] || [[ ${BASH_REMATCH[1]} -lt 15 ]]; then STATUS=MACOS_15_REQUIRED
elif ! /usr/bin/xcrun --find coremlcompiler >/dev/null 2>&1; then STATUS=COREML_COMPILER_REQUIRED
fi
PYTHON=${KECCAK_PYTHON:-python3.12}
if [[ "$STATUS" == READY ]] && ! "$PYTHON" -I -c 'import sys,platform; sys.exit(0 if sys.version_info[:2]==(3,12) and platform.machine()=="arm64" else 2)' >/dev/null 2>&1; then STATUS=NATIVE_PYTHON_312_REQUIRED; fi
if [[ "$STATUS" != READY ]]; then
  echo "This Mac cannot start the current native experiment: $STATUS."
  echo 'The compatibility report is still useful. See README for native tool setup; no security settings were changed.'
  case "$STATUS" in
    NATIVE_PYTHON_312_REQUIRED) echo 'Native Python 3.12: https://www.python.org/downloads/macos/' ;;
    COREML_COMPILER_REQUIRED) echo 'Apple Xcode: https://developer.apple.com/xcode/' ;;
  esac
  report; exit 2
fi
if [[ ${KECCAK_PREFLIGHT_ONLY:-0} == 1 ]]; then STATUS=PREFLIGHT_ONLY; report; exit $?; fi
printf 'Keccak accelerator study\nThis runs two separate experiments and records only technical research information.\nNo data is uploaded. Raw diagnostic files remain private.\nPython may download hash-pinned dependencies (~100 MB) from PyPI.\n'
if [[ ${KECCAK_CI:-0} != 1 ]]; then
  printf 'Type y and press Return to consent to installing the local environment and running tests: '
  read -r answer || answer=n
  if [[ "$answer" != y && "$answer" != Y ]]; then STATUS=PARTICIPANT_DECLINED; report; exit 2; fi
fi
# Keep the raw trace directory local. Optional diagnostic permissions remain explicit.
export KECCAK_PYTHON="$PYTHON"
strict_args=(--out "$OUT/strict" --profile strict --trace-scope pilot)
[[ -n ${KECCAK_EXISTING_VENV:-} ]] && strict_args+=(--venv "$KECCAK_EXISTING_VENV")
bash "$ROOT/run.sh" "${strict_args[@]}"; strict_rc=$?
venv=${KECCAK_EXISTING_VENV:-$OUT/strict/venv}
if [[ -x "$venv/bin/python" ]]; then
  bash "$ROOT/run.sh" --out "$OUT/adaptive" --profile adaptive --trace-scope pilot --venv "$venv"; adaptive_rc=$?
else adaptive_rc=environment_unavailable; fi
# Do not share a receipt that fails the closed, trusted-kit consistency screen.
# Full local archive, including failures, is retained without modification.
export PYTHONDONTWRITEBYTECODE=1
for track in strict adaptive; do
  result=NOT_PRODUCED
  if [[ -f "$OUT/$track.zip" ]]; then
    if "$PYTHON" "$ROOT/screen_result.py" "$OUT/$track.zip" "$ROOT" >/dev/null 2>&1; then result=ACCEPTED; else result=PRIVATE_REVIEW_REQUIRED; fi
  fi
  if [[ "$track" == strict ]]; then strict_screen=$result; else adaptive_screen=$result; fi
done
# Direct device-query result is a fixed enumerated status; never copy arbitrary output.
if [[ -f "$OUT/strict/capability.json" ]]; then
  flags=$("$PYTHON" -I -c 'import json,sys; v=json.load(open(sys.argv[1])); s=v.get("status"); d=v.get("devices",[]); print(" ".join(("yes" if x in d else "no") if s=="queried" else "unknown" for x in ("MLNeuralEngineComputeDevice","MLGPUComputeDevice")))' "$OUT/strict/capability.json" 2>/dev/null || echo 'unknown unknown')
  read -r ane_exposed gpu_exposed <<< "$flags"
  [[ "$ane_exposed" =~ ^(yes|no|unknown)$ ]] || ane_exposed=unknown
  [[ "$gpu_exposed" =~ ^(yes|no|unknown)$ ]] || gpu_exposed=unknown
fi
if [[ "$ane_exposed" == no && "$strict_screen" != ACCEPTED ]]; then strict_screen=NOT_EXPOSED; fi
STATUS=RUN_FINISHED_REVIEW_REQUIRED
report || exit 2
[[ "$adaptive_rc" == 0 && "$adaptive_screen" == ACCEPTED ]] || exit 2
# Strict failure/absence is never concealed: see separate receipt.
[[ "$strict_rc" == 0 && "$strict_screen" == ACCEPTED ]] || exit 2
