"""Validate the actual native comparator executables, not a surrogate rebuild.
Only bounded synthetic CPU permutation checks; never measures ANE or GPU.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess as sp
import sys
import tempfile
from arm_feature import from_logs, live, need

SCHEMA = 'built-native-oracle/1'
BATCHES = (1, 3, 8, 32, 64, 128)
OPCODES = ('eor3', 'rax1', 'xar', 'bcax')
ROOT = Path(__file__).resolve().parent

def sha(path):
    p = Path(path)
    need(p.is_file() and not p.is_symlink(), 'unsafe evidence file')
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def json_file(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4*1024**2, 'invalid JSON evidence')
    return json.loads(path.read_text())

def opcode_census(text):
    # otool -arch arm64 -tvV lines: address, mnemonic, operands. Also accept
    # optional one-word encoded opcode; do not count symbol names/comments.
    # A legitimate outline of the pair kernel is allowed, but unrelated code
    # is not. Deliberately conservative; unrecognized output is inconclusive.
    counts = dict.fromkeys(OPCODES, 0)
    scope = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.fullmatch(r'[_.$A-Za-z][\w.$@]*:', stripped):
            if not stripped.startswith(('LBB', 'Ltmp', '.L')):
                scope = stripped in ('_permute_batch:', 'permute_batch:', '_round_two:', 'round_two:')
        if scope:
            match = re.match(r'^\s*(?:0x)?[0-9a-fA-F]{8,16}\s+(?:[0-9a-fA-F]{8}\s+)?([a-zA-Z0-9_]+)(?:\.[a-zA-Z0-9]+)?\s+([^;]+)',line)
            if match and match.group(1).lower() in counts:
                counts[match.group(1).lower()] += 1
    return counts

def native_screen(build,bound,current):
    """The ordinary pair path may also contain SHA3. This screens four named
    opcodes in compiler output. It does not certify target-wide ISA safety."""
    manifest=json_file(build/'build.json')
    need(sha(build/'build.json')==bound['build_sha256'],'build changed')
    for key in ('disasm-native.log','disasm-native.exit'):
        need(sha(build/key)==manifest['outputs'][key],'ordinary disassembly changed')
    path=build/'disasm-native.log'
    need((build/'disasm-native.exit').read_text().strip()=='0' and path.stat().st_size<=32*1024**2,'ordinary disassembly unavailable')
    text=path.read_text()
    need(re.search(r'(?m)^_?permute_batch:\s*$',text) and
         re.search(r'(?m)^\s*[a-fA-F0-9]{8,16}\s+\S+',text) and
         not re.search(r'<unknown>|\bunknown opcode\b|\s\.(?:long|word)\s',text,re.I),
         'ordinary disassembly unresolved')
    counts=opcode_census(text)
    # A site outside this named scope also requires positive evidence.
    seen=bool(re.search(r'(?im)^\s*(?:0x)?[a-f0-9]{8,16}\s+(?:[a-f0-9]{8}\s+)?(?:eor3|rax1|bcax|xar)\b',text))
    if seen or any(counts.values()):
        need(bound['build_gate']['eligible'] is True and current['eligible'] is True,
             'ordinary executable contains SHA3 without positive build and current feature gates')
    return {'any_sha3_site':seen,'kernel_sites':counts,'disasm_sha256':sha(path)}

def binding(build):
    meta = json_file(build/'build.json')
    need(meta.get('schema') == 'comparators/1', 'unknown build')
    expected = meta['outputs']
    keys = ('native', 'arm-feature.json', 'feature.log', 'feature.exit', 'feature-kernel.log', 'feature-kernel.exit')
    # Missing optional sysctl/clang executable still produces exit/log; absence of
    # either evidence file is an interrupted build, not a negative feature result.
    for key in keys:
        need(sha(build/key) == expected[key], 'build file changed: '+key)
    gate = from_logs(build)
    need(gate == json_file(build/'arm-feature.json'), 'feature receipt changed or parser disagrees')
    # Bind the actual source used for both compiled executables, not just filenames.
    for key in ('native/native.c','native/kernel.c','build_mac.sh','arm_feature.py','check_built_native.py','corpus.py','oracle.py'):
        need(sha(ROOT/key) == meta['sources'][key], 'comparator source changed: '+key)
    result = {'build_sha256': sha(build/'build.json'), 'portable_sha256': sha(build/'native'), 'build_gate':gate}
    if gate['eligible']:
        for key in ('native-arm', 'disasm-native-arm.log', 'disasm-native-arm.exit'):
            need(sha(build/key) == expected[key], 'ARM build file changed: '+key)
        need((build/'disasm-native-arm.exit').read_text().strip()=='0','disassembler failed')
        disasm = build/'disasm-native-arm.log'
        need(disasm.stat().st_size <= 32*1024**2, 'disassembly too large')
        census = opcode_census(disasm.read_text())
        need(all(census.values()), 'not all four expected SHA-3 mnemonics found in pair kernel')
        need(not (build/'native-arm.status').exists(), 'contradictory skipped marker')
        result.update(arm_sha256=sha(build/'native-arm'), disasm_sha256=sha(disasm), opcodes=census)
    else:
        need(not (build/'native-arm').exists(), 'ineligible build contains ARM binary')
        need(sha(build/'native-arm.status') == expected['native-arm.status'], 'missing or changed skip receipt')
    return result

def canonical_corpus(path):
    manifest=json_file(path/'corpus.json')
    need(manifest.get('schema')=='synthetic-heldout-v1','unknown corpus')
    expected={f'B{b}.{k}.bin' for b in BATCHES for k in ('x','y')}
    need(set(manifest['sha256'])==expected,'wrong corpus inventory')
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)/'fresh'
        r=sp.run([sys.executable,'-B',str(ROOT/'corpus.py'),str(dest)], timeout=120,check=False)
        need(r.returncode==0 and json_file(dest/'corpus.json')==manifest,'corpus is not independently regenerated canonical data')
    for name,digest in manifest['sha256'].items():
        b=int(name[1:].split('.')[0]); member=path/name
        need(sha(member)==digest and member.stat().st_size==b*8*200,'bad corpus member')
    return {'manifest_sha256':sha(path/'corpus.json'),'files':manifest['sha256']}

def checked_execution(exe, expected_sha, path, corpus, execute=sp.run, cases=None):
    if cases is None: cases=[]
    def one(b,backend,x,y,negative=False):
        need(sha(exe)==expected_sha,'binary changed before invocation')
        row={'batch':b,'backend':backend,'negative':negative,'status':'started',
             'input_sha256':sha(x),'expected_sha256':sha(y)}
        cases.append(row)
        try: result=execute([str(exe),'check',backend,str(b),str(x),str(y),'8'],capture_output=True,timeout=30,check=False)
        except (OSError,sp.TimeoutExpired) as e:
            row['status']=type(e).__name__;raise
        row.update(exit=result.returncode,stdout_sha256=hashlib.sha256(result.stdout).hexdigest(),
                   stderr_sha256=hashlib.sha256(result.stderr).hexdigest(),status='output_unverified')
        need(sha(exe)==expected_sha,'binary changed after invocation')
        if negative:
            need(result.returncode==2 and result.stdout==b'' and result.stderr==b'preflight mismatch\n','negative control did not reject for expected reason')
        else:
            need(result.returncode==0 and result.stdout==b'exact 8/8\n' and result.stderr==b'','native exactness or output protocol failed')
        row.update(status='verified_rejection' if negative else 'exact',exact_batches=0 if negative else 8)
    for b in BATCHES:
        x,y=(path/f'B{b}.{k}.bin' for k in ('x','y'))
        for k,f in [('x',x),('y',y)]:need(sha(f)==corpus['files'][f'B{b}.{k}.bin'],'corpus changed')
        for backend in ('scalar','pair'):one(b,backend,x,y)
        for k,f in [('x',x),('y',y)]:need(sha(f)==corpus['files'][f'B{b}.{k}.bin'],'corpus changed during check')
    with tempfile.TemporaryDirectory() as tmp:
        damaged=Path(tmp)/'wrong.bin';y=bytearray((path/'B8.y.bin').read_bytes());y[0]^=1;damaged.write_bytes(y)
        one(8,'pair',path/'B8.x.bin',damaged,True)
    return cases

def validate_case_records(cases, corpus, path):
    expected=[(b,k,False) for b in BATCHES for k in ('scalar','pair')]+[(8,'pair',True)]
    need(isinstance(cases,list) and len(cases)==len(expected),'incomplete native check census')
    keys={'batch','backend','negative','status','input_sha256','expected_sha256','exit','stdout_sha256','stderr_sha256','exact_batches'}
    for row,(b,k,negative) in zip(cases,expected):
        need(set(row)==keys and type(row['batch']) is int and row['batch']==b and row['backend']==k and row['negative'] is negative,
             'native check order or fields differ')
        need(row['input_sha256']==corpus['files'][f'B{b}.x.bin'],'native check input binding')
        if negative:
            y=bytearray((path/'B8.y.bin').read_bytes());need(hashlib.sha256(y).hexdigest()==corpus['files']['B8.y.bin'],'negative reference mismatch');y[0]^=1
            need(row['expected_sha256']==hashlib.sha256(y).hexdigest() and row['exit']==2 and row['status']=='verified_rejection' and row['exact_batches']==0 and row['stdout_sha256']==hashlib.sha256(b'').hexdigest() and row['stderr_sha256']==hashlib.sha256(b'preflight mismatch\n').hexdigest(),'bad negative receipt')
        else:
            need(row['expected_sha256']==corpus['files'][f'B{b}.y.bin'] and row['exit']==0 and row['status']=='exact' and row['exact_batches']==8 and row['stdout_sha256']==hashlib.sha256(b'exact 8/8\n').hexdigest() and row['stderr_sha256']==hashlib.sha256(b'').hexdigest(),'bad positive receipt')
    return True

def run(build, corpus_path, out, scope):
    need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'non-root native Apple arm64 context required')
    need(scope=='hosted-virtual' or not os.environ.get('CI'),'physical check scope cannot be declared in CI')
    need(build.is_dir() and not build.is_symlink() and corpus_path.is_dir() and not corpus_path.is_symlink(),'unsafe input root')
    out=out.absolute();need(out.resolve()==out and not out.exists(),'use new output file')
    r={'schema':SCHEMA,'scope':scope,'placement':'NOT DEMONSTRATED','status':'started'}
    try:
        b=binding(build);c=canonical_corpus(corpus_path);g=live();r.update(binding=b,corpus=c,execution_gate=g)
        r['ordinary_screen']=native_screen(build,b,g)
        r['portable']={'status':'checking','cases':[]}
        checked_execution(build/'native',b['portable_sha256'],corpus_path,c,cases=r['portable']['cases'])
        validate_case_records(r['portable']['cases'],c,corpus_path)
        r['portable']['status']='exact'
        if b['build_gate']['eligible']:
            need(g['eligible'],'current ARM capability is not positive; rebuild or investigate')
            r['arm']={'status':'checking','cases':[]}
            checked_execution(build/'native-arm',b['arm_sha256'],corpus_path,c,cases=r['arm']['cases'])
            validate_case_records(r['arm']['cases'],c,corpus_path)
            r['arm']['status']='exact'
        else:
            # Even if the new context is capable, no binary was built: never fabricate success.
            r['arm']={'status':'not_built','build_gate_status':b['build_gate']['status'],'current_gate_status':g['status']}
        need(binding(build)==b,'build changed during check')
        need(sha(corpus_path/'corpus.json')==c['manifest_sha256'],'corpus manifest changed')
        r['status']='exact_available_cpu_comparators; no placement claim'
        code=0
    except (ValueError, KeyError, OSError, sp.TimeoutExpired, json.JSONDecodeError) as e:
        r['status']='failed_or_unresolved';r['failure']=type(e).__name__
        # Do not export arbitrary file names/error strings. Local terminal may be inspected.
        print('Native validation refused:', type(e).__name__, str(e), file=sys.stderr);code=2
    with out.open('x') as h: json.dump(r,h,sort_keys=True,indent=2);h.write('\n')
    return code

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--corpus',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--scope',choices=('hosted-virtual','physical-candidate'),required=True);a=p.parse_args()
    os.umask(0o077);return run(a.build.absolute(),a.corpus.absolute(),a.out,a.scope)

if __name__=='__main__':raise SystemExit(main())
