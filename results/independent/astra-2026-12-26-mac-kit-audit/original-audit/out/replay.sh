#!/usr/bin/env bash
# From the parent of out/, with inspected repo and public inputs from fetch.sh. Separate from any native run.
set -euo pipefail
umask 077
export PYTHONHASHSEED=0 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE= GIT_TERMINAL_PROMPT=0
unset PYTHONPATH
mkdir -p private-work
printf 'start_utc\tfinish_utc\texit\tcommand\n' > out/commands.tsv
record_local() {
    local rc start name
    name="$1"; shift; start=$(date -u +%FT%TZ)
    if "$@" > "out/$name.log" 2>&1; then rc=0; else rc=$?; fi
    printf '%s\t%s\t%s\t%s\n' "$start" "$(date -u +%FT%TZ)" "$rc" "$*" | tee -a out/commands.tsv
    return "$rc"
}
record_local git-fsck git -C repo fsck --full --no-dangling
record_local source-before git -C repo status --porcelain=v1 --untracked-files=all
record_local check-patch git -C repo apply --check ../out/hardening.patch
test ! -e private-work/replay-copy
record_local clone-patch git -c advice.detachedHead=false clone --quiet --local repo private-work/replay-copy
record_local apply git -C private-work/replay-copy apply ../../out/hardening.patch
if test -e private-work/patched; then
    git -C private-work/patched diff >private-work/diff
    cmp out/hardening.patch private-work/diff
else
    mv private-work/replay-copy private-work/patched
fi
record_local integrity python out/integrity.py
record_local reference python out/reference.py
record_local vm python out/vm.py
record_local models python out/models.py
record_local suites python out/suites.py
record_local challenge python out/challenge.py --screen
record_local candidate python out/challenge.py --patched --screen
record_local integration python out/integration.py --patched
record_local source-after git -C repo status --porcelain=v1 --untracked-files=all
test ! -s out/source-before.log
test ! -s out/source-after.log
git -C private-work/patched diff --check

record_local wiring python out/wiring.py
record_local differences python out/differences.py
record_local diagnostics python out/diagnostics.py
record_local last-status git -C repo status --porcelain=v1 --untracked-files=all
test ! -s out/last-status.log
