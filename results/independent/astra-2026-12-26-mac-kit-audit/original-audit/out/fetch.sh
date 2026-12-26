#!/usr/bin/env bash
# Public, anonymous GET and detached Git only. Run in a new private directory with out/ present.
set -euo pipefail
umask 077
export GIT_TERMINAL_PROMPT=0
base=https://github.com/alexeinazarov/keccak-neural-engine
api=https://api.github.com/repos/alexeinazarov/keccak-neural-engine
rev=e551ea803aaf0ca9c938b4675d857e4a3181973e
doc=946217acdd940f46a6f3f8a237cc46caf0481169
pub=280f4685ff08c9a9b7fb61dc19e16f1c728b5074
fail=9ad645a4e11b6319aab828971321bb4546326bb1
tag=mac-kit-v0.1.0
mkdir logs data
test ! -e repo
git -c credential.helper= -c protocol.version=0 clone --no-checkout --single-branch "$base.git" repo
git -C repo checkout --detach "$rev"
git -C repo fsck --full --no-dangling
git -C repo rev-parse HEAD "$tag^{}"
test "$(git -C repo rev-parse "$tag^{}")" = "$rev"
git -C repo status --porcelain
fetch_public() {
    curl -q --proto '=https' --proto-redir '=https' -sSL --retry 1 --max-time 120 -w '%{http_code}' -o "data/$1" "$2" >"logs/$1.http"
    printf '%s %s\n' "$1" "$(cat "logs/$1.http")"
}
fetch_public repository "$base"
fetch_public source "$base/tree/$rev"
fetch_public docs "$base/tree/$doc"
fetch_public build "$base/actions/runs/51951344621"
fetch_public oldbuild "$base/actions/runs/51947340323"
fetch_public success "$base/tree/$pub/results/runs/51951344621-1"
fetch_public failure "$base/tree/$fail/results/runs/51947340323-1"
fetch_public release "$base/releases/tag/$tag"
fetch_public assetlist "$base/releases/expanded_assets/$tag"
fetch_public api-release "$api/releases/tags/$tag"
for a in keccak-mac-kit.zip keccak-mac-kit.zip.sha256; do fetch_public "$a" "$base/releases/download/$tag/$a"; done
for run in 51945156576 51947340323 51951344621; do fetch_public "runs-$run-jobs" "$api/actions/runs/$run/jobs"; done
fetch_public runs-51951344621-artifacts "$api/actions/runs/51951344621/artifacts"
for id in 17913456963 17913118096; do fetch_public "artifact-$id" "$api/actions/artifacts/$id/zip"; done
fetch_public nist https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA3-256_Msg0.pdf
echo '2697347bc5c2b371a3c4f2364a17865a05560307f940179f7f9c09c4d065467d  data/keccak-mac-kit.zip' | sha256sum -c -
echo '72c5a5d37ed639058421b0a292775605a6be1631cfc4c156a2fb4739e68f8e9c  data/nist.pdf' | sha256sum -c -

