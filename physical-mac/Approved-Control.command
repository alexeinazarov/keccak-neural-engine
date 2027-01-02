#!/bin/bash
# Future release checkout only. Four pins must come from the separate owner approval.
# Does not fetch, build, install or request a new privilege.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
stop() { printf '%s\n' "$1" >&2; exit 2; }
[[ $# == 4 ]] || stop HOLD
head=$1; src=$2; sha=$3; profile=$4
[[ "$head" =~ ^[0-9a-f]{40}$ && "$src" =~ ^[0-9a-f]{40}$ && "$sha" =~ ^[0-9a-f]{64}$ ]] || stop HOLD
[[ "$profile" == RECORD || "$profile" == CHECK ]] || stop HOLD
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || stop HOST
[[ -z "${CI:-}${GITHUB_ACTIONS:-}" ]] || stop HOST
cd "$(dirname "$0")/.."
[[ "$(git rev-parse --verify HEAD)" == "$head" && "$(git rev-parse --verify refs/remotes/origin/main)" == "$head" ]] || stop REVISION
git merge-base --is-ancestor "$src" "$head" || stop SOURCE
dirty=$(git status --porcelain --untracked-files=all) || stop CHECKOUT
[[ -z "$dirty" ]] || stop CHECKOUT
payload=physical-mac/release/Mac-Control.zip
git ls-files --error-unmatch "$payload" >/dev/null || stop MISSING
[[ -f "$payload" && ! -L "$payload" ]] || stop MISSING
got=$(/usr/bin/shasum -a 256 <"$payload") || stop DIGEST
[[ "$got" == "$sha  -" ]] || stop DIGEST
base=$(cd "$HOME" && pwd -P)
case "$base/" in "$PWD/"*) stop OUTPUT;; esac
out=$(mktemp -d "$base/ApprovedControl.XXXXXXXX") || stop OUTPUT
/usr/bin/ditto -x -k "$payload" "$out" || stop PACKAGE
app="$out/Mac Control.app"
/usr/bin/codesign --verify --deep --strict "$app" || stop SIGNATURE
/usr/sbin/spctl --assess --type execute "$app" || stop TRUST
m="$app/Contents/Resources/manifest.json"
[[ "$(/usr/bin/plutil -extract source raw "$m")" == "$src" ]] || stop SOURCE
[[ "$(/usr/bin/plutil -extract profile raw "$m")" == "$profile" ]] || stop PROFILE
# Use the same signed executable as the local checkout launcher. Waiting
# for a GUI window alone does not assert a successful measurement. Never
# launch if any pin, code-signing or platform assessment above failed.
bin="$app/Contents/MacOS/MacControl"
[[ "$(/usr/bin/plutil -extract CFBundleExecutable raw "$app/Contents/Info.plist")" == MacControl ]] || stop EXECUTABLE
[[ -f "$bin" && -x "$bin" && ! -L "$bin" ]] || stop EXECUTABLE
exec "$bin"
