#!/bin/bash
# Standalone comparators, not linked to the strict probe. Private output, no upload.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")" && pwd)"
[[ "$#" == 1 && ! -e "$1" && "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || { echo 'Usage on non-root native macOS: build_mac.sh NEW_OUT'; exit 2; }
OUT="$1"; mkdir "$OUT"; OUT="$(cd "$OUT" && pwd)"
# Record real launched compiler commands, flags, and outputs locally.
run() { local key="$1"; shift; printf '%q ' "$@" > "$OUT/$key.argv"; printf '\n' >> "$OUT/$key.argv"; "$@" > "$OUT/$key.log" 2>&1; }
run xcode xcodebuild -version
run clang-version xcrun clang --version
run swift-version xcrun swiftc --version
run sdk xcrun --sdk macosx --show-sdk-version
run feature xcrun clang -mcpu=native -dM -E -x c /dev/null
run native xcrun clang -O3 -mcpu=native -std=c11 -Wall -Wextra -Werror -fno-lto "$ROOT/native/native.c" "$ROOT/native/kernel.c" -o "$OUT/native"
if [[ "$(/usr/sbin/sysctl -n hw.optional.arm.FEAT_SHA3 2>/dev/null || true)" == 1 ]] && grep -q '^#define __ARM_FEATURE_SHA3 1' "$OUT/feature.log"; then
  run native-arm xcrun clang -O3 -mcpu=native -std=c11 -Wall -Wextra -Werror -fno-lto -DUSE_ARM_SHA3 "$ROOT/native/native.c" "$ROOT/native/kernel.c" -o "$OUT/native-arm"
  run disasm-native-arm xcrun otool -arch arm64 -tvV "$OUT/native-arm"
else printf 'FEAT_SHA3 not positively identified; skipped\n' > "$OUT/native-arm.status"; fi
run corebench xcrun --sdk macosx swiftc -O -g -target arm64-apple-macos15.0 "$ROOT/native/CoreBench.swift" -framework CoreML -o "$OUT/corebench"
run gpu xcrun --sdk macosx swiftc -O -g -target arm64-apple-macos15.0 "$ROOT/gpu/Driver.swift" -framework Metal -o "$OUT/gpu"
for exe in native corebench gpu; do
  run "disasm-$exe" xcrun otool -arch arm64 -tvV "$OUT/$exe"
  run "symbols-$exe" xcrun nm -arch arm64 -nm "$OUT/$exe"
done
# All inputs are synthetic/public; source and generated executable digests are independent.
python3 - "$ROOT" "$OUT" <<'PY'
import sys,hashlib,json
from pathlib import Path
r,o=map(Path,sys.argv[1:]); sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
sources={p.relative_to(r).as_posix():sha(p) for p in sorted(r.rglob('*')) if p.is_file() and '__pycache__' not in p.parts}
outputs={p.relative_to(o).as_posix():sha(p) for p in sorted(o.iterdir()) if p.is_file()}
(o/'build.json').write_text(json.dumps({'schema':'comparators/1','sources':sources,'outputs':outputs,'placement':'NOT DEMONSTRATED'},indent=2)+'\n')
PY
