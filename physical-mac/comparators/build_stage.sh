#!/bin/bash
# Called by build_mac.sh. Logs and exact argv remain private by default.
record_build_stage() {
  local out="$1" key="$2" rc
  shift 2
  printf '%q ' "$@" > "$out/$key.argv"
  printf '\n' >> "$out/$key.argv"
  printf 'Comparator build: %s\n' "$key" >&2
  if "$@" > "$out/$key.log" 2>&1; then
    rc=0
  else
    rc=$?
  fi
  printf '%s\n' "$rc" > "$out/$key.exit"
  if [[ "$rc" != 0 ]]; then
    printf 'Comparator build failed: %s (exit %s); inspect local %s.log\n' "$key" "$rc" "$key" >&2
  fi
  return "$rc"
}
