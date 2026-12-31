"""Versioned, offline source-checkout adapter. Not a commissioning action.

No subprocess, Core ML, privilege, session creation, files written or release
token. The old kit and Probe.swift corpus contract deliberately remain separate.
"""
from pathlib import Path
import argparse
import hashlib
import shutil
import types
import json
import sys

HERE = Path(__file__).resolve().parent
# A sealed kit's BUILD marker wins, including if shortlist/ was removed.
# Source mode requires the fixed physical-mac checkout layout.
RELOCATED = ((HERE/'BUILD.json').exists() or HERE.name!='physical-mac'
             or not (HERE.parent/'.github/workflows/experimental-ci.yml').is_file())
PANEL = HERE / 'shortlist' if RELOCATED else HERE.parent / 'experiments/ane-core/native-shortlist'
FULL_MANIFEST = 'a71088a0c0e07f6bf0685ecf45cdcb0442a504929b6fbf8c8b83c88e56137068'
KIT_MANIFEST = '5bbcd46831a02653e2adf05ff5b402ad20df191c48a6da5cdade59c035280820'
VERIFIER = '1f0a68e84a09a03a00c0887ef3175ca6e7d5b2c1325f6f0affd252b922689150'
FILES = {'verify_panel.py','index.json','independent-oracle.json','panel.x','panel.y'}
SCHEMA = 'physical-shortlist-preflight/1'
SUBSETS = {'core-7/1': frozenset({'primary', 'reference'}),
           'expanded-10/1': frozenset({'primary', 'reference', 'contingent'})}
STRIDE = 32 * 200


def need(v, msg):
    if not v:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_panel():
    # Audit the exact source inventory before loading any verifier code.
    need(not PANEL.is_symlink() and PANEL.is_dir(), 'unsafe panel root')
    for f in PANEL.rglob('*'):
        need(not f.is_symlink() and (f.is_file() or f.is_dir()), 'unsafe panel member')
        need(f.name != 'SHA256SUMS' or f.parent == PANEL, 'nested manifest')
    manifest = (PANEL/'SHA256SUMS').read_bytes()
    need(sha(manifest) == (KIT_MANIFEST if RELOCATED else FULL_MANIFEST), 'untrusted panel manifest')
    code = (PANEL/'verify_panel.py').read_bytes()
    need(sha(code)==VERIFIER, 'untrusted verifier')
    verifier = types.ModuleType('shortlist_frozen_verifier')
    verifier.__file__ = str(PANEL/'verify_panel.py')
    exec(compile(code, verifier.__file__, 'exec'), verifier.__dict__)
    return verifier.preflight(PANEL)


def copy_into_kit(out):
    """Build-time copy of the exact 65 required files. No whole-tree copy."""
    need(not RELOCATED, 'source checkout required')
    read_panel()
    dest = out/'shortlist'
    dest.mkdir()
    lines = []
    for line in (PANEL/'SHA256SUMS').read_text().splitlines():
        digest, name = line.split('  ',1)
        if name not in FILES and not name.startswith('models/'):
            continue
        data = (PANEL/name).read_bytes()
        need(sha(data)==digest,'source changed during copy')
        target = dest/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(data)
        lines.append(line+'\n')
    manifest = ''.join(lines).encode()
    need(sha(manifest)==KIT_MANIFEST,'copy manifest mismatch')
    (dest/'SHA256SUMS').write_bytes(manifest)
    shutil.copyfile(__file__,out/'shortlist_preflight.py')


def no_duplicates(pairs):
    result = {}
    for k,v in pairs:
        need(k not in result, 'duplicate JSON field')
        result[k]=v
    return result


def ordered_batches(binding):
    """Yield canonical raw states, in 64 distinct full batches, no modulo."""
    x = (PANEL/'panel.x').read_bytes()
    y = (PANEL/'panel.y').read_bytes()
    need(len(x) == len(y) == 64 * STRIDE, 'corpus length')
    need(len(binding['batches']) == 64, 'batch count')
    seen = set()
    for i, row in enumerate(binding['batches']):
        a, b = x[i*STRIDE:(i+1)*STRIDE], y[i*STRIDE:(i+1)*STRIDE]
        actual = dict(call=i, offset=i*STRIDE, input=sha(a), expected=sha(b))
        need(json.dumps(actual, sort_keys=True) == json.dumps(row, sort_keys=True), 'batch identity')
        need(actual['input'] not in seen, 'repeated input batch')
        seen.add(actual['input'])
        yield i, a, b


def preflight(subset):
    need(subset in SUBSETS, 'explicit versioned subset required')
    if RELOCATED:
        need((HERE/'BUILD.json').is_file(),'missing sealed build marker')
        from verify_bundle import verify
        verify(HERE)
    binding = read_panel()
    models = [m for m in binding['models'] if m['role'] in SUBSETS[subset]]
    need(len(models) == (7 if subset == 'core-7/1' else 10), 'subset size')
    for m in models:
        need((m['layout'], m['alphabet'], m['batch']) == ('W', 'signed', 32), 'unsupported format')
    rows = [dict(call=i, offset=i*STRIDE, input=sha(x), expected=sha(y))
            for i, x, y in ordered_batches(binding)]
    return dict(schema=SCHEMA, subset=subset, authorized=False, placement='UNRESOLVED',
                scope='offline preflight only; no physical commission',
                format=dict(layout='W', alphabet='signed', shape=[1,25,32,64],
                            tensor_dtype='float16', bit_order='LSB-first within byte',
                            state_bytes=200, batch=32, zero_value=1, one_value=-1),
                models=models, batches=rows, calls_per_model=64, states_per_model=2048)


def check(proposed, subset):
    # The expected subset is an independent caller argument, never taken from
    # the proposed plan (otherwise a seven-model plan could satisfy ten-model intent).
    need(json.dumps(proposed, sort_keys=True) == json.dumps(preflight(subset), sort_keys=True),
         'preflight identity mismatch')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--subset', required=True, choices=sorted(SUBSETS))
    p.add_argument('--check', type=Path, help='validate an offline plan, never execute')
    a = p.parse_args()
    try:
        if a.check:
            check(json.loads(a.check.read_text(),object_pairs_hook=no_duplicates), a.subset)
        print(json.dumps(preflight(a.subset), sort_keys=True, indent=2))
    except (ValueError, KeyError, OSError, TypeError) as e:
        print('Offline shortlist preflight blocked:', e, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
