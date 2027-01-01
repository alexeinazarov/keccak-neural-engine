#!/bin/bash
# Developer packaging. There is no signing identity, distribution or release here.
set -euo pipefail
umask 077
[[ $# == 2 && "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || exit 2
ROOT="$(cd "$(dirname "$0")" && pwd -P)"
KIT="$(cd "$1" && pwd -P)"
OUT="$2"
[[ "$OUT" == /* && ! -e "$OUT" && ! -L "$OUT" ]] || exit 2
PY="${KECCAK_PYTHON:-python3.12}"
"$PY" -IB "$KIT/verify_bundle.py" "$KIT"
mkdir -m 700 "$OUT"
A="$OUT/Mac Control.app"
C="$A/Contents"
R="$C/Resources"
D="$R/inputs"
mkdir -p "$D" "$C/MacOS" "$C/Helpers"
cp "$KIT/bin/probe" "$C/Helpers/probe"
chmod 755 "$C/Helpers/probe"
cp -R "$KIT/artifacts/ANEControl/vectors" "$D/vectors"
cp "$KIT/artifacts/ANEControl/ops.json" "$D/control-ops.json"
mkdir -m 700 "$OUT/private-build"
AUDIT="$OUT/private-build"
/usr/bin/xcrun --sdk macosx --show-sdk-version >"$AUDIT/sdk.txt"
/usr/bin/xcrun swiftc --version >"$AUDIT/swift.txt"
/usr/bin/xcrun xcodebuild -version >"$AUDIT/xcode.txt"
# Compile the fixed synthetic calibration graph only. No target model is bundled.
/usr/bin/xcrun coremlcompiler compile "$KIT/artifacts/ANEControl/model.mlpackage" "$D" >"$AUDIT/compile.log" 2>&1
test -d "$D/model.mlmodelc"
# Build host dependency, never installed on the volunteer machine.
/usr/bin/xcrun --sdk macosx metal -c "$ROOT/known.metal" -o "$OUT/known.air" >"$AUDIT/metal.log" 2>&1
/usr/bin/xcrun --sdk macosx metallib "$OUT/known.air" -o "$D/known.metallib" >"$AUDIT/metallib.log" 2>&1
test -s "$D/known.metallib"
/usr/bin/xcrun --sdk macosx swiftc -v -g -Xlinker -map -Xlinker "$AUDIT/app.map" -swift-version 5 -target arm64-apple-macos15.0 -O -framework AppKit -framework CryptoKit -framework CoreML -framework Metal "$ROOT/MacControl.swift" -o "$AUDIT/MacControl" >"$AUDIT/driver.log" 2>&1
if [[ ! -d "$AUDIT/MacControl.dSYM" ]]; then
  /usr/bin/xcrun dsymutil "$AUDIT/MacControl" -o "$AUDIT/MacControl.dSYM"
fi
cp "$AUDIT/MacControl" "$C/MacOS/MacControl"
/usr/bin/xcrun dwarfdump --uuid "$C/MacOS/MacControl" >"$AUDIT/app.uuid"
/usr/bin/xcrun dwarfdump --uuid "$AUDIT/MacControl.dSYM" >"$AUDIT/dsym.uuid"
# macOS uses the ad-hoc signature for local validation only. Never change OS trust settings.
/usr/bin/codesign --verify --strict "$C/Helpers/probe"
"$PY" -IB - "$KIT" "$C" "$ROOT" <<'PY'
from pathlib import Path
import sys,hashlib,plistlib,json,shutil
kit,c,root=map(Path,sys.argv[1:])
r=c/'Resources';d=r/'inputs'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(x):
    if not x:raise ValueError('control app identity failed')
def save(p,v):
    with p.open('x') as out:json.dump(v,out,sort_keys=True,indent=2)
b=json.loads((kit/'BUILD.json').read_text())
obs=json.loads((kit/'build-observation.json').read_text())
need(sha(kit/'build-observation.json')==b['build_observation_sha256'])
need(b['binary_sha256']==sha(c/'Helpers/probe')==obs['binary_sha256'])
need(sha(root/'runtime/mac/Probe.swift')==obs['probe_source'] and obs['dsym_uuid_matches'] is True)
g=json.loads((kit/'artifacts/ANEControl/build.json').read_text())
need(g['package_sha256']==b['packages']['ANEControl'] and g['stats']['shape']==[1,128,32,128])
save(d/'binding.json',dict(label='ANEControl',policy='CPU_ONLY',program=g['stats'],
                          package_sha256=g['package_sha256'],metal_sha256=sha(d/'known.metallib')))
need(not any(p.is_symlink() for p in d.rglob('*')))
audit=c.parent.parent/'private-build'
app_id=(audit/'app.uuid').read_text().split()
debug_id=(audit/'dsym.uuid').read_text().split()
need(len(app_id)>2 and app_id[:3]==debug_id[:3] and app_id[0]=='UUID:')
manifest=dict(build_sdk=(audit/'sdk.txt').read_text().strip(),
              app_uuid=app_id[1],app_driver=sha(audit/'driver.log'),
              app_link_map_sha256=sha(audit/'app.map'),profile='CHECK',source=b['source_commit'],build_observation=b['build_observation_sha256'],
              package_sha256=g['package_sha256'],metal_source=sha(root/'known.metal'),probe=sha(c/'Helpers/probe'),
              app_source=sha(root/'MacControl.swift'),link_observed=obs['actual_ld_exact'],
              files={p.relative_to(d).as_posix():sha(p) for p in d.rglob('*') if p.is_file()})
if 'control_template_sha256' in b:
    need(obs['actual_ld_exact'] is True and sha(kit/'combined.tracetemplate')==b['control_template_sha256'])
    shutil.copyfile(kit/'combined.tracetemplate',r/'combined.tracetemplate')
    manifest['template']=b['control_template_sha256']
    manifest['profile']='RECORD'
    # Capture an exact build tuple. Separate qualification of this tuple is mandatory.
    import subprocess
    manifest['toolchain']=subprocess.check_output(['/usr/bin/xcrun','xcodebuild','-version']).decode().strip()
    manifest['os_build']=subprocess.check_output(['/usr/bin/sw_vers','-buildVersion']).decode().strip()
save(r/'manifest.json',manifest)
info=dict(CFBundleExecutable='MacControl',CFBundleIdentifier='org.keccak.study.MacControl',
          CFBundlePackageType='APPL',CFBundleName='Mac Control',CFBundleVersion='1',
          CFBundleShortVersionString='0.1',LSMinimumSystemVersion='15.0',
          NSHighResolutionCapable=True,NSPrincipalClass='NSApplication')
with (c/'Info.plist').open('xb') as f:plistlib.dump(info,f)
PY
/usr/bin/codesign --force --sign - --timestamp=none "$A"
/usr/bin/codesign --verify --deep --strict "$A"
/usr/bin/ditto -c -k --keepParent "$A" "$OUT/Mac-Control-development.zip"
/usr/bin/ditto -x -k "$OUT/Mac-Control-development.zip" "$OUT/relocated test"
B="$OUT/relocated test/Mac Control.app"
/usr/bin/codesign --verify --deep --strict "$B"
# No default UI launch or recording in CI. Exercise the exact packaged helper after relocation.
"$B/Contents/MacOS/MacControl" --package-test >"$OUT/self-check.txt"
grep -Fxq 'PACKAGE_CPU_EXACT' "$OUT/self-check.txt"
"$PY" -IB - "$OUT" <<'PY'
from pathlib import Path
import hashlib,json,sys
d=Path(sys.argv[1]);app=d/'relocated test/Mac Control.app/Contents'
m=json.loads((app/'Resources/manifest.json').read_text())
h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
v=dict(schema='mac-app-review/1',source=m['source'],probe=m['probe'],app_source=m['app_source'],
       app_binary=h(app/'MacOS/MacControl'),zip=h(d/'Mac-Control-development.zip'),template='template' in m,
       signature='ad-hoc test only',notarized=False,policy='CPU_ONLY',calls=8,exact=True,
       recording='NOT RUN',placement='UNRESOLVED')
with (d/'app-review.json').open('x') as f:json.dump(v,f,sort_keys=True,indent=2)
PY
printf 'Packaged CPU test passed. Internal development app only; no release.\n'
