#!/usr/bin/env bash
set -euo pipefail
[[ $# == 1 && ! -e "$1" ]] || { echo 'Usage: fetch_public_receipts.sh NEW_OUTPUT_DIR' >&2; exit 2; }
root='https://raw.githubusercontent.com/pirajoke/keccak-neural-engine/48e2aa5a9ac11901d461530416dcada90c9050fc/results/physical/b72f882dfd875270ce420f200226b3d70ffa4e7d/mac-67bb0422ff6b/fafb67bf35044af0a4985995762a1e88'
mkdir -p "$1"
for cell in 00-Control-CPU_AND_NE 01-W8-CPU_AND_NE 02-V32-CPU_AND_NE; do
  mkdir "$1/$cell"
  for file in untraced.json report.json exact.json; do
    curl --fail --silent --show-error --location --max-time 60 "$root/$cell/$file" -o "$1/$cell/$file"
  done
done
