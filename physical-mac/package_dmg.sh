#!/bin/bash
# Native CI packaging, never mount an unverified third-party image.
set -euo pipefail
umask 077
[[ $# == 3 ]] || { echo 'Usage: package_dmg.sh KIT OUT_DMG PYTHON'; exit 2; }
KIT=$1; DMG=$2; PYTHON=$3
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || exit 2
[[ ! -e "$DMG" ]] || { echo 'Refuse replacing distribution'; exit 2; }
export PYTHONDONTWRITEBYTECODE=1
"$PYTHON" "$KIT/verify_bundle.py" "$KIT"
/usr/bin/hdiutil create -quiet -volname 'Keccak Research Kit' -srcfolder "$KIT" -format UDZO -fs HFS+ "$DMG"
/usr/bin/hdiutil verify "$DMG"
(cd "$(dirname "$DMG")"; /usr/bin/shasum -a 256 "$(basename "$DMG")" > "$(basename "$DMG").sha256")
