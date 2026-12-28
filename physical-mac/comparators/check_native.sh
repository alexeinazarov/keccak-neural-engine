#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
python3 "$ROOT/corpus.py" "$WORK/corpus"
for mode in portable simulate-arm-sha3; do
  # macOS still ships Bash 3.2, whose nounset handling rejects some empty arrays.
  # Use positional arguments instead of an optional array; both modes keep the same flags.
  compile() { "${CC:-cc}" -std=c11 -O3 -Wall -Wextra -Werror -fno-lto "$@" "$ROOT/native/native.c" "$ROOT/native/kernel.c" -o "$WORK/native"; }
  if [[ "$mode" == simulate-arm-sha3 ]]; then compile -DSIMULATE_SHA3; else compile; fi
  for b in 1 3 8 32 64 128; do
    for backend in scalar pair; do
      printf '%s B%s %s: ' "$mode" "$b" "$backend"
      "$WORK/native" check "$backend" "$b" "$WORK/corpus/B$b.x.bin" "$WORK/corpus/B$b.y.bin" 8
    done
  done
  cp "$WORK/corpus/B8.y.bin" "$WORK/bad.bin"
  python3 - "$WORK/bad.bin" <<'PY'
import sys
from pathlib import Path
p=Path(sys.argv[1]);b=bytearray(p.read_bytes());b[0]^=1;p.write_bytes(b)
PY
  if "$WORK/native" check pair 8 "$WORK/corpus/B8.x.bin" "$WORK/bad.bin" 8; then echo 'Corruption accepted' >&2; exit 2; fi
done
