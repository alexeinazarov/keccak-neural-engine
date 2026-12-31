"""Opt-in CPU-only study for a trusted local Apple Silicon checkout or sealed kit.

No downloaded executable is run. Existing fixed_target_probe stays inspection-only.
Outputs contain local compiler paths and power context; keep them private.
"""
from pathlib import Path
import argparse
import csv
import hashlib
import io
import json
import os
import platform
import random
import statistics
import subprocess as sp
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
import shortlist_preflight as panel
from arm_feature import live, need, parse_compiler
from check_built_native import (canonical_corpus, checked_execution, opcode_census,
                                sha, validate_case_records)
from explicit_target_probe import observe, run_command
from fixed_target_probe import ARMS, compile_argv
from measure import power_context
from sha3_macho_audit import audit, compare_primary_text

BATCH, CALLS, SEED = 32, 256, 20261231
CHUNK = 8 * BATCH * 200
SOURCE = ('native/native.c', 'native/kernel.c', 'cpu_baselines.py', 'fixed_target_probe.py',
          'check_built_native.py', 'explicit_target_probe.py', 'sha3_macho_audit.py',
          'measure.py', 'arm_feature.py', 'corpus.py', 'oracle.py')
RULE = 'minimum median of block medians, ns/B32; deterministic label tie-break'
SCOPE = 'CPU only; no ANE, GPU, physical-device certification or instruction retirement claim'


def save(path, data):
    with path.open('x') as f:
        json.dump(data, f, allow_nan=False, sort_keys=True, indent=2)
        f.write('\n')


def sources():
    result = {name: sha(ROOT/name) for name in SOURCE}
    result['shortlist_preflight.py'] = sha(ROOT.parent/'shortlist_preflight.py')
    return result


def gate():
    g = live()
    need(g['kernel']['state'] == 'supported', 'FEAT_SHA3 not positively exposed')
    need(g['compiler']['state'] in ('supported', 'unsupported'), 'native macro unknown')
    return g


def flags_for(g):
    # The fixed +sha3 targets must pass their OWN compiler, kernel and code checks.
    # A missing native macro never grants permission for the native intrinsics arm.
    opts = list(ARMS) + [('host', '-mcpu=native', False, g['compiler']['state'])]
    if g['eligible']:
        opts.append(('host-arm', '-mcpu=native', True, 'supported'))
    return opts


def commands(name, flag, intrinsics, exe):
    if name not in ('host', 'host-arm'):
        return compile_argv(flag, intrinsics, exe)
    need(flag == '-mcpu=native' and intrinsics == (name == 'host-arm'), 'invalid native mode')
    return ['xcrun', 'clang', '-O3', flag, '-std=c11', '-Wall', '-Wextra', '-Werror',
            '-fno-lto'] + (['-DUSE_ARM_SHA3'] if intrinsics else []) + [
                str(ROOT/'native/native.c'), str(ROOT/'native/kernel.c'), '-o', str(exe)]


def code_identity(raw, scan, listing, name, macro):
    # Require the disassembler and raw scan to agree, including zero and boundaries.
    need(hashlib.sha256(raw).hexdigest()==scan['binary_sha256'], 'binary changed after audit')
    n = compare_primary_text(scan, listing)
    need(not any(s in listing.lower() for s in ('<unknown>', 'unknown opcode', '\t.long\t', '\t.word\t')),
         'unresolved disassembly')
    kernel = opcode_census(listing)
    total = sum(scan['counts'].values())
    if macro == 'unsupported':
        need(total == 0, 'disabled target emitted SHA3')
    elif macro == 'supported':
        if name != 'host':
            need(n > 0 and sum(kernel.values()) > 0, 'no SHA3 in enabled kernel')
        if name in ('intrinsic-positive', 'host-arm'):
            need(all(kernel.values()), 'incomplete intrinsic kernel')
    else:
        raise ValueError('unknown compiler macro')
    # The parsed Mach-O section address is a VM address, not a byte offset.
    from sha3_macho_audit import HEADER, SEGMENT, SECTION
    import struct
    pos = HEADER.size
    text = []
    for _ in range(HEADER.unpack_from(raw)[4]):
        tag, length = struct.unpack_from('<II', raw, pos)
        if tag == 0x19:
            for j in range(SEGMENT.unpack_from(raw, pos)[-2]):
                sec, seg, _, size, offset = SECTION.unpack_from(raw, pos+SEGMENT.size+j*SECTION.size)[:5]
                if (seg.rstrip(b'\0'), sec.rstrip(b'\0')) == (b'__TEXT', b'__text'):
                    text.append(hashlib.sha256(raw[offset:offset+size]).hexdigest())
        pos += length
    need(len(text) == 1, 'ambiguous primary text')
    return dict(primary_text_sha256=text[0], static_sites=n, named_kernel=kernel, scan=scan)


def build_local(out, g, corpus, manifest):
    built = {}
    def command(key, argv, timeout=60):
        receipt = run_command(argv, out, key, timeout)
        save(out/(key+'.json'), receipt)
        need(receipt.get('exit') == 0 and sha(out/(key+'.log')) == receipt['sha256'],
             'failed or changed command: '+key)
        return receipt
    command('compiler', ['xcrun', 'clang', '--version'])
    command('sdk', ['xcrun', '--sdk', 'macosx', '--show-sdk-version'])
    for name, flag, intrinsics, state in flags_for(g):
        exe = out/name
        log = name+'-macro'
        q = command(log, ['xcrun', 'clang', flag, '-dM', '-E', '-x', 'c', '/dev/null'])
        macro = observe(q, out/(log+'.log'), parse_compiler)
        need(macro['state'] == state, 'unqualified target: '+name)
        argv = commands(name, flag, intrinsics, exe)
        command(name+'-driver', argv[:2]+['-###']+argv[2:])
        command(name+'-compile', argv)
        digest = sha(exe)
        scan = audit(exe, digest)
        command(name+'-disasm', ['xcrun', 'otool', '-arch', 'arm64', '-tvV', str(exe)])
        dis = out/(name+'-disasm.log')
        need(dis.stat().st_size <= 32*1024**2, 'oversize disassembly')
        proof = code_identity(exe.read_bytes(), scan, dis.read_text(), name, state)
        proof.update(flag=flag, intrinsics=intrinsics, macro=macro, listing_sha256=sha(dis))
        save(out/(name+'-identity.json'), proof)
        built[name] = digest
    # Admit no timing until every locally built comparator passes the full check.
    need(gate() == g, 'CPU gate changed before correctness checks')
    for name, digest in built.items():
        cases = checked_execution(out/name, digest, corpus, manifest)
        validate_case_records(cases, manifest, corpus)
        save(out/(name+'-correctness.json'), cases)
        # Match the confirmation boundary: corruption of the very last state
        # of the last batch must also fail the unmodified C preflight.
        tail = out/'confirm-7.y'
        bad = bytearray(tail.read_bytes())
        need(len(bad)==CHUNK, 'incomplete tail fixture')
        bad[-1] ^= 1
        wrong = out/(name+'-bad-tail.y')
        with wrong.open('xb') as f:
            f.write(bad)
        need(sha(out/name)==digest, 'binary changed before negative check')
        p=sp.run([str(out/name),'check','pair',str(BATCH),str(out/'confirm-7.x'),
                  str(wrong),'8'],capture_output=True,timeout=30)
        need(p.returncode==2 and not p.stdout and p.stderr==b'preflight mismatch\n',
             'last-byte corruption not specifically rejected')
        save(out/(name+'-tail-rejection.json'),dict(binary=digest,wrong_sha256=sha(wrong),
             exit=p.returncode,error=p.stderr.decode().strip()))
    return built


def schedule(names, seed, shards):
    """Shuffle complete cyclic rotations within each shard, then mix their order."""
    rng = random.Random(seed)
    need(len(names) >= 2 and len(set(names)) == len(names), 'bad arm set')
    blocks = []
    for shard in shards:
        order = sorted(names)
        rng.shuffle(order)
        for i in range(len(order)):
            blocks.append(dict(shard=shard, order=order[i:]+order[:i]))
    rng.shuffle(blocks)
    return blocks


def parse_times(data):
    rows = list(csv.reader(io.StringIO(data.decode('ascii')), strict=True))
    need(len(rows) == CALLS+1 and rows[0] == ['iteration','batch','ns'], 'invalid timing table')
    ns = []
    for i, row in enumerate(rows[1:]):
        need(len(row) == 3 and row[:2] == [str(i), str(BATCH)] and row[2].isdecimal()
             and 0 < int(row[2]) < 2**63, 'invalid timing row')
        ns.append(int(row[2]))
    return statistics.median(ns)


def timed(exe, digest, backend, xy, result):
    x, y, hx, hy = xy
    def seal():
        need((sha(exe), sha(x), sha(y)) == (digest, hx, hy), 'binary or input changed')
    seal()
    cmd = [str(exe), 'latency', backend, str(BATCH), str(x), str(y), str(CALLS)]
    p = sp.run(cmd, capture_output=True, timeout=30, check=False)
    with result.open('xb') as f:
        f.write(p.stdout)
    if p.stderr:
        result.with_suffix('.err').write_bytes(p.stderr)
    need(p.returncode == 0 and not p.stderr, 'driver failure: '+result.name)
    seal()
    return parse_times(p.stdout)


def phase(out, name, blocks, inputs, arms, built):
    runs = []
    folder = out/name
    folder.mkdir()
    for b, block in enumerate(blocks):
        times = {}
        for label in block['order']:
            binary, mode = arms[label]
            times[label] = timed(out/binary, built[binary], mode, inputs[block['shard']],
                                 folder/f'{b:03d}-{label}.csv')
        runs.append(times)
    save(folder/'blocks.json', runs)
    return runs


def summary(blocks, rows, labels):
    need(len(rows)==len(blocks)>0, 'incomplete blocks')
    for b, row in zip(blocks, rows):
        need(set(row)==set(labels) and list(row)==b['order'], 'arm order or membership mismatch')
        need(all(type(v) in (float,int) and 0<v<2**63 for v in row.values()), 'bad block median')
    return {k:statistics.median(r[k] for r in rows) for k in labels}


def choose(medians):
    return min(medians, key=lambda k:(medians[k], k))


def report(discovery, frozen, scores, rows):
    need(choose(discovery)==frozen, 'selection changed')
    need(set(discovery)==set(scores) and {'negative','auto-positive','intrinsic-positive'}<=scores.keys(),
         'arms changed')
    def ratio(a,b):
        values = [r[a]/r[b] for r in rows]
        return dict(median=statistics.median(values), minimum=min(values), maximum=max(values),
                    faster_blocks_for_denominator=sum(v>1 for v in values), blocks=len(values))
    return dict(selected=frozen, confirmation_ns_per_B32=scores[frozen],
                confirmation_medians_ns=scores,
                confirmation_rank=1+sum(t<scores[frozen] for t in scores.values()),
                feature_off_over_on=ratio('negative','auto-positive'),
                auto_over_intrinsics=ratio('auto-positive','intrinsic-positive'),
                scope=SCOPE, status='CPU_ONLY_COMPLETE')


def split_panel(out, plan, training):
    # The confirmation set is public and deterministic, but disjoint from selection.
    chunks = list(panel.ordered_batches(plan))
    need(len(chunks)==64, 'short confirmation panel')
    train = training.read_bytes()
    prior = {train[i:i+200] for i in range(0,len(train),200)}
    need(len(train)==CHUNK and len(prior)==256, 'invalid screening inputs')
    seen=set()
    result = {}
    for j in range(8):
        paths=[]
        for k, ext in [(1,'x'),(2,'y')]:
            data = b''.join(item[k] for item in chunks[8*j:8*j+8])
            need(len(data)==CHUNK, 'invalid panel chunk')
            if k==1:
                states={data[i:i+200] for i in range(0,len(data),200)}
                need(len(states)==256 and not (states & (prior|seen)), 'overlapping confirmation states')
                seen.update(states)
            p=out/f'confirm-{j}.{ext}'
            with p.open('xb') as f:
                f.write(data)
            paths.append(p)
        result[j]=(*paths,sha(paths[0]),sha(paths[1]))
    return result


def replay(out):
    """Reconstruct the decision from every recorded row and the predeclared order.
    Integrity checks detect drift; an unsigned record is not an attestation.
    """
    design=json.loads((out/'design.json').read_bytes())
    selection=json.loads((out/'selection.json').read_bytes())
    arms=design['arms']
    names={'negative','auto-positive','intrinsic-positive','host','host-scalar'}
    need(set(arms) in (names,names|{'host-arm'}), 'wrong CPU panel')
    need(arms=={k:(['host','scalar'] if k=='host-scalar' else [k,'pair']) for k in arms},
         'wrong code path')
    need(set(design['binaries'])==set(arms)-{'host-scalar'},'incomplete binary roster')
    for exe,digest in design['binaries'].items():
        need(sha(out/exe)==digest,'binary changed during experiment')
    need(design['calls']==CALLS and design['batch']==BATCH and design['seed']==SEED
         and design['rule']==RULE and design['scope']==SCOPE
         and design['panel_sha256']==sha(out/'confirmation-plan.json'),'design drift')
    chunks=json.loads((out/'confirmation-plan.json').read_bytes())
    for i in range(8):
        for suffix,field in [('x','input'),('y','expected')]:
            data=(out/f'confirm-{i}.{suffix}').read_bytes()
            need(len(data)==CHUNK,'confirmation data truncated')
            for n in range(8):
                size=BATCH*200
                need(hashlib.sha256(data[n*size:(n+1)*size]).hexdigest()
                     ==chunks['batches'][i*8+n][field], 'confirmation data drift')
    for suffix in 'xy':
        path=out/'screening'/f'B32.{suffix}.bin'
        need(sha(path)==design['screening_sha256'][suffix], 'screening data drift')
    def recover(phase_name, blocks):
        need(design[phase_name]==blocks,'design order drift')
        folder=out/phase_name
        expected={f'{i:03d}-{k}.csv' for i in range(len(blocks)) for k in arms}
        need({p.name for p in folder.iterdir()}==expected|{'blocks.json'},'timing inventory')
        rows=[{k:parse_times((folder/f'{i:03d}-{k}.csv').read_bytes()) for k in b['order']}
              for i,b in enumerate(blocks)]
        need(rows==json.loads((folder/'blocks.json').read_bytes()),'timing data drift')
        return summary(blocks,rows,arms),rows
    discovery,_=recover('screen',schedule(arms, SEED, [0,0]))
    frozen=choose(discovery)
    need(selection==dict(rule=RULE,design=sha(out/'design.json'),screen_ns=discovery,
         selected=frozen,binary_sha256=design['binaries'][arms[frozen][0]]), 'selection drift')
    scores,rows=recover('confirm',schedule(arms, SEED+1, range(8)))
    return report(discovery,frozen,scores,rows)


def experiment(out, data):
    g=gate()
    original=sources()
    profile=panel.preflight('expanded-10/1')
    save(out/'confirmation-plan.json',profile)
    corpus=out/'screening'
    sp.run([sys.executable,'-B',str(ROOT/'corpus.py'),str(corpus)],check=True,timeout=120)
    manifest=canonical_corpus(corpus)
    x,y=[corpus/f'B32.{s}.bin' for s in 'xy']
    training={0:(x,y,manifest['files'][x.name],manifest['files'][y.name])}
    validation=split_panel(out,profile,x)
    data.update(gate=g,sources=original,corpus=manifest,
                native_arm='included' if g['eligible'] else 'compiler macro absent, not substituted')
    built=build_local(out,g,corpus,manifest)
    need(set(built)=={row[0] for row in flags_for(g)},'declared arm missing')
    arms={label:(label,'pair') for label in built}
    arms['host-scalar']=('host','scalar')
    first=schedule(arms, SEED, [0,0])
    second=schedule(arms, SEED+1, range(8))
    save(out/'design.json',dict(schema='cpu-baselines/1',rule=RULE,seed=SEED,arms=arms,
         binaries=built,calls=CALLS,batch=BATCH,screen=first,confirm=second,
         screening_sha256={'x':training[0][2],'y':training[0][3]},
         panel_sha256=sha(out/'confirmation-plan.json'),scope=SCOPE))
    data['power_before']=power_context(out,'before')
    need(gate()==g and sources()==original,'source or gate changed')
    discovery=summary(first,phase(out,'screen',first,training,arms,built),arms)
    frozen=choose(discovery)
    save(out/'selection.json',dict(rule=RULE,design=sha(out/'design.json'),
         screen_ns=discovery,selected=frozen,binary_sha256=built[arms[frozen][0]]))
    selection=sha(out/'selection.json')
    need(gate()==g and sources()==original,'source or gate changed before confirmation')
    rows=phase(out,'confirm',second,validation,arms,built)
    scores=summary(second,rows,arms)
    data['power_after']=power_context(out,'after')
    need(gate()==g and sources()==original and sha(out/'selection.json')==selection,
         'selection, gate or source changed')
    computed=report(discovery,frozen,scores,rows)
    need(replay(out)==computed,'replay mismatch')
    data.update(computed,selection_sha256=selection,raw_timing_replay=True)


def run(out):
    need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.geteuid()!=0,
         'non-root Apple Silicon Mac required')
    need(not any(os.environ.get(k) for k in ('CI','GITHUB_ACTIONS','RUNNER_ENVIRONMENT')),
         'not for hosted CI')
    need(out.is_absolute() and out==out.resolve() and not out.exists() and not out.is_symlink(),
         'new absolute canonical path required')
    need(not out.is_relative_to(ROOT.parent), 'output inside kit refused')
    out.mkdir(mode=0o700)
    record=dict(schema='cpu-baselines/1',scope=SCOPE,status='INCOMPLETE',started_ns=time.time_ns())
    try:
        experiment(out,record)
    except BaseException as ex:
        record.update(status='INCOMPLETE',error=type(ex).__name__,reason=str(ex))
        raise
    finally:
        record['finished_ns']=time.time_ns()
        save(out/'receipt.json',record)
        with (out/'SHA256SUMS').open('x') as f:
            for p in sorted(out.rglob('*')):
                if p.is_file() and p!=out/'SHA256SUMS':
                    print(sha(p),' '+p.relative_to(out).as_posix(),file=f)
    print(json.dumps({k:record[k] for k in ('status','selected','confirmation_ns_per_B32',
                                            'confirmation_rank','feature_off_over_on','scope')},indent=2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute-cpu',action='store_true',help='local opt-in only, never on a hosted runner')
    parser.add_argument('--out',type=Path)
    args=parser.parse_args()
    if not args.execute_cpu:
        print('Plan only: B32, matched generic -/+sha3, intrinsics, native pair/scalar; '+RULE+'. '+SCOPE)
        return 0
    if args.out is None:
        parser.error('--execute-cpu requires --out')
    try:
        run(args.out)
    except (OSError,ValueError,TypeError,KeyError,sp.SubprocessError,csv.Error) as ex:
        print('CPU comparison stopped:',ex,file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    os.umask(0o077)
    sys.exit(main())
