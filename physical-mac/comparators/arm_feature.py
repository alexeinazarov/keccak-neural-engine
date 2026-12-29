"""Independent, fail-closed guest/physical CPU instruction capability evidence.
The OS feature query and compiler target macro are separate observations.
Neither observation establishes actual execution, physical CPU identity or ANE use.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess as sp

SCHEMA = 'arm-sha3-feature/1'
KERNEL = ['/usr/sbin/sysctl', '-n', 'hw.optional.arm.FEAT_SHA3']
COMPILER = ['xcrun', 'clang', '-mcpu=native', '-dM', '-E', '-x', 'c', '/dev/null']
MAX_SIZE = 256 * 1024

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_bytes(path, limit=MAX_SIZE):
    p = Path(path)
    need(p.is_file() and not p.is_symlink() and p.stat().st_size <= limit, 'missing, linked or oversized evidence')
    return p.read_bytes()

def parse_kernel(rc, data):
    if rc != 0:
        return 'unknown', 'command_failed_or_unavailable'
    val = data.strip()
    if val == b'1':
        return 'supported', 'exact_one'
    if val == b'0':
        return 'unsupported', 'exact_zero'
    return 'unknown', 'unexpected_output'

def parse_compiler(rc, data):
    if rc != 0:
        return 'unknown', 'command_failed_or_unavailable'
    lines = data.splitlines()
    def values(name):
        return [s.group(1).strip() for line in lines
                if (s := re.fullmatch(rb'\s*#define\s+' + name + rb'(?:\s+(.*))?', line)) and s.group(1) is not None]
    # Absence counts as negative only in a well-formed AArch64 macro listing.
    if len([line for line in lines if re.match(rb'\s*#\s*define\s+__aarch64__(?:\b|\()',line)])!=1 or values(b'__aarch64__') != [b'1']:
        return 'unknown', 'not_positive_aarch64_macro_listing'
    matches = [line for line in lines if re.match(rb'\s*#\s*define\s+__ARM_FEATURE_SHA3(?:\b|\()', line)]
    if not matches:
        return 'unsupported', 'macro_absent'
    if len(matches) == 1 and values(b'__ARM_FEATURE_SHA3') == [b'1']:
        return 'supported', 'exact_one'
    if len(matches) == 1 and values(b'__ARM_FEATURE_SHA3') == [b'0']:
        return 'unsupported', 'exact_zero'
    return 'unknown', 'ambiguous_macro'

def observation(rc, data, parser):
    if len(data) > MAX_SIZE:
        return {'exit': rc, 'state': 'unknown', 'reason': 'oversize', 'sha256': sha(data)}
    state, reason = parser(rc, data)
    return {'exit': rc, 'state': state, 'reason': reason, 'sha256': sha(data)}

def verdict(kernel, compiler):
    eligible = kernel['state'] == compiler['state'] == 'supported'
    return {'schema': SCHEMA, 'kernel': kernel, 'compiler': compiler,
            'eligible': eligible, 'scope': 'exposed Instruction Set only; not physical identity or execution',
            'status': 'eligible' if eligible else ('unsupported' if 'unsupported' in (kernel['state'], compiler['state']) else 'unresolved')}

def from_logs(root):
    root = Path(root)
    def stage(key, parser):
        try:
            raw = file_bytes(root / (key + '.exit'), 32).strip()
            need(re.fullmatch(rb'[0-9]{1,3}', raw) and int(raw) <= 255, 'invalid stage exit')
            return observation(int(raw), file_bytes(root / (key + '.log')), parser)
        except (OSError, ValueError):
            return {'exit': None, 'state': 'unknown', 'reason': 'missing_or_invalid_stage', 'sha256': None}
    return verdict(stage('feature-kernel', parse_kernel), stage('feature', parse_compiler))

def live(run=sp.run):
    def probe(argv, parser):
        try:
            r = run(argv, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=15, check=False)
        except (OSError, sp.TimeoutExpired):
            return {'exit': None, 'state': 'unknown', 'reason': 'unavailable_or_timeout', 'sha256': None}
        return observation(r.returncode, r.stdout, parser)
    return verdict(probe(KERNEL, parse_kernel), probe(COMPILER, parse_compiler))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('build',type=Path);p.add_argument('out',type=Path);a=p.parse_args()
    result=from_logs(a.build)
    with a.out.open('x') as out: json.dump(result,out,sort_keys=True,indent=2);out.write('\n')
    print('ARM SHA-3 gate:', result['status'], 'kernel='+result['kernel']['state'], 'compiler='+result['compiler']['state'])
    # Report status independently; the optional build is selected by this exit code.
    return 0 if result['eligible'] else 3

if __name__=='__main__': raise SystemExit(main())
