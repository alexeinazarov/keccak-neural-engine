"""One command. Diagnostic capture only: never a commissioning seal or target release."""
import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT/'runtime/mac'), str(ROOT/'mac'),
                str(ROOT/'study'), str(ROOT/'ci')]
import shortlist_preflight as panel
from commission_state import need, sha, read, write_once, files
from verify_bundle import verify

SUBSET = 'expanded-10/1'
SHAPE = [1, 25, 32, 64]
UNKNOWN = 'UNRESOLVED'
# Byte -> eight little-endian FP16 values: +1 for 0 and -1 for 1.
LUT = tuple(b''.join(b'\x00\xbc' if x & 1 << bit else b'\x00\x3c'
                     for bit in range(8)) for x in range(256))


def packed(raw):
    need(len(raw) == panel.STRIDE, 'raw size')
    return b''.join(LUT[raw[slot*200 + lane*8 + j]]
                    for lane in range(25) for slot in range(32) for j in range(8))


def make_vectors(dst, plan):
    dst.mkdir(mode=0o700)
    rows = []
    for i, x, y in panel.ordered_batches(plan):
        obj = {'call': i, 'raw_input': panel.sha(x), 'raw_expected': panel.sha(y)}
        for prefix, raw, key in [('x', x, 'input'), ('y', y, 'actual')]:
            data = packed(raw)
            path = dst/f'{prefix}{i}.bin'
            with path.open('xb') as f:
                f.write(data)
            obj[key] = panel.sha(data)
            need(sha(path) == obj[key], 'tensor write')
        rows.append(obj)
    need(len(rows) == len({r['input'] for r in rows}) == 64, 'tensor count')
    return rows


def duration(row, i, prev):
    a, b = row['start_ns'], row['end_ns']
    need(type(row['iteration']) is int and row['iteration'] == i and row['exact'] is True
         and type(a) is type(b) is int and prev <= a < b, 'call identity or clock')
    return b


def check_prediction(row, i, prev, vector, x, y, policy):
    b = duration(row, i, prev)
    need(type(row['vector']) is int and row['vector'] == vector
         and row['input'] == x and row['actual'] == y and row['policy'] == policy
         and type(row['predict_ns']) is int and row['predict_ns'] == b-row['start_ns'],
         'prediction mismatch')
    return b


def verify_64(receipt, key, vectors):
    need(receipt['mode'] == 'panel-cpu' and receipt['traced'] is False
         and receipt['binding'] == key and len(receipt['calls']) == len(vectors) == 64,
         'wrong panel receipt')
    last = 0
    for i, row in enumerate(receipt['calls']):
        v = vectors[i]
        last = check_prediction(row, i, last, i, v['input'], v['actual'], 'CPU_ONLY')
    need(len({c['input'] for c in receipt['calls']}) == 64, 'repeated tensor')


def verify_timing_cell(data,key):
    # Existing vector and exactness checks do not distinguish timing series.
    cells=data['calls']
    need(len(cells)==64 and all(c.get('cell_binding')==key for c in cells),'wrong timing series')
    need('gap_before_ns' not in cells[0],'foreign first gap')
    post=('after_call_ns','read_ns','compare_ns','digest_ns')
    pre=('between_ns','pack_ns','provider_ns','pacing_window_ns','before_call_ns')
    for a,b in zip(cells,cells[1:]):
        gap=b['start_ns']-a['end_ns']
        parts=[a[k] for k in post]+[b[k] for k in pre]
        need(all(type(v) is int and v>=0 for v in parts),'invalid phase')
        need(type(b.get('gap_before_ns')) is int and b['gap_before_ns']==gap==sum(parts),'unreconciled gap')


def plan_panel(work):
    plan = panel.preflight(SUBSET)
    panel.check(plan, SUBSET)
    signatures = panel.audit_requests(plan, panel.dry_requests(plan))
    vectors = make_vectors(work/'vectors', plan)
    need(len(signatures) == 10 and all(r['batches'] == 64 for r in signatures), 'route count')
    write_once(work/'vectors.json', vectors)
    write_once(work/'plan.json', plan)
    return plan, vectors, signatures


def directory_hash(root):
    need(root.is_dir() and not root.is_symlink(), 'model directory')
    rows = files(root, root)
    return panel.sha(''.join(f'{v}  {k}\n' for k,v in sorted(rows.items())).encode())


def sysctl(key):
    return sp.check_output(['/usr/sbin/sysctl','-n',key], text=True, timeout=8).strip()


def require_vm():
    need(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
         and sysctl('kern.hv_vmm_present') == '1', 'hosted CPU check requires a reported GitHub VM')


def hosted(work, plan, vectors, build):
    """Separate hosted compatibility route. Never accept a device or model override."""
    require_vm()
    probe = ROOT/'bin/probe'
    result = []
    for i, m in enumerate(plan['models']):
        cell = work/f'model-{i:02d}'
        cell.mkdir(mode=0o700)
        package = panel.PANEL/m['path']
        need(directory_hash(package) == m['package_inventory_sha256'], 'package identity')
        with (cell/'compiler.log').open('xb') as log:
            sp.run(['/usr/bin/xcrun','coremlcompiler','compile',str(package),str(cell)],
                   stdout=log, stderr=sp.STDOUT, check=True, timeout=240)
        compiled = cell/'model.mlmodelc'
        stamp = directory_hash(compiled)
        # One copy of the vectors per model. Never symlink evidence.
        shutil.copytree(work/'vectors',cell/'vectors')
        write_once(cell/'binding.json', dict(schema='panel-cpu/1', label=m['label'],
                   program={'shape':SHAPE}, policy='CPU_ONLY', compiled_sha256=stamp,
                   package=m['package_inventory_sha256'], vectors=sha(work/'vectors.json')))
        key = sha(cell/'binding.json')
        need(sha(probe) == build['binary_sha256'], 'binary changed')
        with (cell/'probe.log').open('xb') as log:
            sp.run([str(probe),'panel-cpu',str(cell),str(cell/'calls.json'),'plain','64'],
                   stdout=log, stderr=sp.STDOUT, check=True, timeout=240)
        data = read(cell/'calls.json')
        verify_64(data, key, vectors)
        verify_timing_cell(data,key)
        need(directory_hash(compiled) == stamp and sha(cell/'binding.json') == key
             and sha(probe) == build['binary_sha256'], 'hosted identity changed')
        result.append(dict(label=m['label'], compiled_sha256=stamp, binding=key,
                           calls=data['calls'], receipt_sha256=sha(cell/'calls.json')))
    panel.check(plan, SUBSET)
    return dict(schema='hosted-panel-cpu/1', models=result, calls=640, states=20480,
                policy='CPU_ONLY', placement=UNKNOWN, source=build['source_commit'])


def challenge():
    bits = [secrets.randbelow(2) for _ in range(8)]
    return bits + [1-b for b in bits]


def check_pair(receipt, key, order, order_hash, expected, *, traced=True):
    from eligibility import anchors
    need(receipt['schema']=='paired-calibration/1' and receipt['mode']=='predict'
         and receipt['traced'] is traced and receipt['binding']==key
         and receipt['order_sha256']==order_hash and len(receipt['calls'])==32
         and len(expected)==8 and len(order)==16 and all(type(x) is int and x in [0,1] for x in order)
         and all(order[i]+order[i+8]==1 for i in range(8)), 'paired binding')
    tok = receipt.get('capture')
    last = 0
    tokens = {tok}
    need(set(receipt['controls'])=={'cpu','gpu'},'known controls')
    timeline = []
    for mode in ('cpu','gpu'):
        controls = receipt['controls'][mode]
        need(len(controls)==2,'missing control')
        token = controls[0].get('token')
        tokens.add(token)
        for i,row in enumerate(controls):
            last = duration(row,i,last)
            need(row['route']==mode and row.get('token')==token,'control identity')
            timeline.append(row)
    if traced:
        need(len(tokens)==3 and all(re.fullmatch('[a-f0-9]{32}',x) for x in tokens),'control tokens')
    else:
        need(tokens=={None},'unexpected trace')
    for i,row in enumerate(receipt['calls']):
        f = (i//2)%8
        policy = 'CPU_ONLY' if (i%2==0)==bool(order[i//2]) else 'CPU_AND_NE'
        need(row.get('token')==tok,'different capture')
        last = check_prediction(row,i,last,f,expected[f]['input'],expected[f]['expected'],policy)
        timeline.append(row)
    if traced:
        anchors(timeline)


def inspect_transport(d, idx, receipt, *, diagnostic=None):
    """Reconcile observer and retained XML tokens. Never infer operation placement."""
    from stream_v2 import verify_raw, pairs
    from observer_census import observe
    from witness_v2 import verify_instances, xml_bind, FAMILIES
    need(idx['valid_record'] and idx['status']=='enumerated' and
         idx['workload_receipt']==sha(d/'traced.json') and
         sha(d/'toc.xml')==idx['toc_sha256'], 'missing trace or TOC')
    toc=ET.parse(d/'toc.xml').getroot()
    verify_instances(toc,idx['tables'])
    need(len(list(toc.iter('run')))==1,'multiple trace runs')
    xml = xml_bind(d,idx,require_selector_echo=True)
    obs=idx['observer']
    need(not obs.get('failure') and all(obs.get(k) is True for k in
         ('ready','alive_after','tail_ping','matched')), 'observer failed')
    verify_raw(d,idx,receipt['capture'],'predict')
    tokens = read(d/'observer-private/observer-tokens.json')
    for mode in ('cpu','gpu'):
        pairs(tokens,receipt['controls'][mode][0]['token'],mode,2)
    identities={receipt['capture']:'predict', **{
        receipt['controls'][m][0]['token']:m for m in ('cpu','gpu')}}
    need(observe(d,idx,receipt,paired=True)['state']=='STRUCTURE_ONLY',
         'observer cohort order or identity unresolved')
    from telemetry_diag import screen,complete
    need(len(identities)==3,'overlapping capture tokens')
    locations=[]
    screens={}
    for tok,mode in identities.items():
        count=32 if mode=='predict' else 2
        screens[mode]=screen(d,xml,tok,mode,count,locators=locations)
    distinct_rows=len({(x[0],x[1]) for x in locations})
    marker_tables=len({x[0] for x in locations})
    # Retain transport counts even for an unqualified union. No decoder or
    # device claim follows from matching row literals across projections.
    if diagnostic is not None:
        diagnostic.update(binding='LITERALS_ONLY',placement='UNRESOLVED',
                          marker_tables_with_literals=marker_tables,
                          literal_locations=len(locations),distinct_rows=distinct_rows,
                          per_mode=screens)
    need(all(complete(screens[m],32 if m=='predict' else 2) for m in screens),
         'trace marker literals unresolved')
    # The same ordinal in different files identifies distinct rows; a row
    # reused across roles is invalid. The narrow profile also requires
    # the complete cohort to be in ONE marker-bearing table, as in Swift.
    need(len(locations)==distinct_rows==72,'trace marker row reused across roles')
    need(marker_tables==1,'multiple marker-bearing tables; profile unqualified')
    return 64


def controls(work, build, *, traced, phase):
    """One diagnostic recording only, outside the formal commissioning journal."""
    import commission
    from device import tree
    from report import binding
    import record, stream_v2
    template=ROOT/'combined.tracetemplate'
    phase[0]='NATIVE_SETUP'
    if traced:
        need(sha(template)==build['control_template_sha256'],'template changed')
    need(commission.checked_build()==build, 'unverified native build')
    devices=commission.physical_preflight()
    phase[0]='TOOL_INVENTORY'
    commission.capability_receipt(work)
    write_once(work/'devices.json',devices)
    cell=work/'diagnostic'
    cell.mkdir(mode=0o700)
    probe=cell/'probe'
    shutil.copy2(ROOT/'bin/probe',probe)
    phase[0]='COMPILE_CONTROL'
    commission.invoke([sys.executable,ROOT/'mac/device.py','ANEControl','CPU_ONLY',cell],
                      cell/'compile.log',1800)
    v,key=binding(cell)
    need(v['label']=='ANEControl' and v['policy']=='CPU_ONLY' and
         v['package_sha256']==build['packages']['ANEControl'] and
         sha(probe)==build['binary_sha256'],'control changed')
    order=challenge()
    write_once(cell/'order.json',{'cpu_first':order})
    order_hash=sha(cell/'order.json')
    # Never derive roles from the trace under test. Retain the answer key privately.
    write_once(cell/'commitment.json',dict(order=order_hash,model=v['compiled_sha256'],binding=key))
    d=cell/'recording'
    d.mkdir(mode=0o700)
    calls=d/'traced.json'
    trace=d/'activity.trace'
    private=d/'observer-private'
    private.mkdir(mode=0o700)
    if not traced:
        phase[0]='PLAIN_CONTROLS'
        local=cell/'plain.json'
        commission.invoke([probe,'paired',cell,local,'plain',32],cell/'plain.log',180)
        need(binding(cell)[1]==key and sha(cell/'order.json')==order_hash,'changed during checks')
        check_pair(read(local),key,order,order_hash,read(cell/'vectors/expected.json'),traced=False)
        return dict(calls=32,matched_pairs=16,known_cpu=2,known_gpu=2,
                    status='UNTRACED_CONTROL_OUTPUTS_EXACT',recording='NONE')
    phase[0]='CAPTURE'
    print('Settling for 60 seconds before one control recording.',flush=True)
    time.sleep(60)
    def launch():
        need(sha(probe)==build['binary_sha256'] and sha(template)==build['control_template_sha256']
             and sha(cell/'order.json')==order_hash and sha(cell/'binding.json')==key and
             tree(cell/'model.mlmodelc')[0]==v['compiled_sha256'],'capture input changed')
        return record.invoke(['/usr/bin/xcrun','xctrace','record','--template',str(template),
                 '--output',str(trace),'--time-limit','60s','--launch','--',str(probe),
                 'paired',str(cell),str(calls),'trace','32'],d/'record.log',100)
    rec,obs=stream_v2.run(probe,'predict',launch,private,calls)
    idx=dict(record=rec,observer=obs,observer_files=files(private,private),
             binding=key,template_sha256=build['control_template_sha256'],
             workload_receipt=sha(calls) if calls.is_file() else None,
             valid_record=rec['exit']==0 and trace.is_dir() and calls.is_file())
    write_once(d/'capture.json',idx)
    need(idx['valid_record'],'control capture failed')
    phase[0]='CONTROL_OUTPUTS'
    receipt=read(calls)
    check_pair(receipt,key,order,order_hash,read(cell/'vectors/expected.json'))
    # Retain this private, bounded observation even when export is interrupted.
    from observer_census import observe
    write_once(d/'private-observer-screen.json',observe(d,idx,receipt,paired=True))
    phase[0]='EXPORT'
    idx.update(record.census(d,trace))
    write_once(d/'index.json',idx)
    need(binding(cell)[1]==key and sha(cell/'order.json')==order_hash
         and sha(template)==idx['template_sha256'],'changed during capture')
    phase[0]='MARKER_CHECK'
    screening={}
    try:
        n=inspect_transport(d,idx,receipt,diagnostic=screening)
    finally:
        if screening:write_once(d/'private-xml-screen.json',screening)
    return dict(calls=32,matched_pairs=16,xml_prediction_tokens=n,
                known_cpu=2,known_gpu=2,mixed_request='NOT ESTABLISHED',
                exclusive_ane='NOT DEMONSTRATED',event_loss='UNKNOWN',
                markers='PRESENCE ONLY',status='CONTROL_CAPTURE_NEEDS_REVIEW')


STAGES={'PREFLIGHT','NATIVE_SETUP','TOOL_INVENTORY','COMPILE_CONTROL','PLAIN_CONTROLS',
        'CAPTURE','EXPORT','CONTROL_OUTPUTS','MARKER_CHECK','FINAL_INTEGRITY'}


def outbound(source, traced, *, stopped=None):
    need(type(source) is str and re.fullmatch('[a-f0-9]{40}',source)
         and type(traced) is bool,'bad return identity')
    result=dict(schema='mac-return/1',source=source,placement=UNKNOWN,
                target_calls=0,recordings_requested=int(traced))
    if stopped is not None:
        need(type(stopped) is str and stopped in STAGES,'invalid stop code')
        return dict(result,status='STOPPED',stage=stopped)
    result.update(calls=32,matched_pairs=16,known_cpu=2,known_gpu=2)
    if traced:
        return dict(result,xml_prediction_tokens=64,mixed_request='NOT ESTABLISHED',
                    exclusive_ane='NOT DEMONSTRATED',event_loss='UNKNOWN',
                    markers='PRESENCE ONLY',status='CONTROL_CAPTURE_NEEDS_REVIEW')
    return dict(result,status='UNTRACED_CONTROL_OUTPUTS_EXACT',recording='NONE')


def validate_return(obj, source, traced):
    # Compare canonical bytes, not Python equality (True == 1).
    permitted=outbound(source,traced,stopped=obj.get('stage'))
    canonical=lambda x:json.dumps(x,sort_keys=True,allow_nan=False)
    need(canonical(obj)==canonical(permitted),'return blocked: unapproved fields or values')
    return permitted


def private_base(base):
    path=base.resolve(strict=True)
    need(path.is_dir() and not path.is_relative_to(ROOT),'output inside kit')
    for parent in (path,*path.parents):
        need(not (parent/'.git').exists() and not (parent/'.git').is_symlink(),
             'output inside repository')
    return path


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument('--rehearse',action='store_true')
    modes.add_argument('--hosted-cpu',action='store_true')
    modes.add_argument('--check',action='store_true',help='Approved untraced controls only, no Instruments')
    a=p.parse_args(argv)
    os.umask(0o077)
    if a.rehearse:
        with tempfile.TemporaryDirectory() as tmp:
            plan,vectors,sigs=plan_panel(Path(tmp))
            print(json.dumps(dict(mode='offline',models=len(sigs),ordered_batches=len(vectors),
                     routes=len(sigs)*len(vectors),model_calls_executed=0,placement=UNKNOWN)))
        return 0
    need(panel.RELOCATED and (ROOT/'BUILD.json').is_file(), 'sealed Mac kit required')
    need(sys.platform=='darwin' and platform.machine()=='arm64' and os.geteuid()!=0
         and sys.version_info[:2]==(3,12) and __debug__, 'native non-root Mac and Python 3.12 required')
    verify(ROOT)
    build=read(ROOT/'BUILD.json')
    need(sha(ROOT/'bin/probe')==build['binary_sha256'],'unbound probe')
    if a.hosted_cpu:
        require_vm()
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp)
            plan,vectors,_=plan_panel(work)
            print(json.dumps(hosted(work,plan,vectors,build),sort_keys=True))
        return 0
    need(not os.environ.get('CI') and not os.environ.get('GITHUB_ACTIONS'),'not a physical session')
    if not a.check:
        need(build.get('control_template_sha256') and sha(ROOT/'combined.tracetemplate')==
             build['control_template_sha256'],'no sealed combined template; no recording')
    need(sys.stdin.isatty(),'interactive consent required')
    print('One private diagnostic: CPU, Metal and 32 small Core ML control predictions.')
    print('No target models or uploads.','No recording.' if a.check else
          'Recording up to 60 s; export takes additional time. Trace may include unrelated activity.')
    print('Use stable AC power. Close only unrelated apps you choose. Do not pause OS services.')
    word='CHECK' if a.check else 'RECORD'
    need(input(f'With owner and project approval, type {word} to proceed: ')==word,'declined')
    base=private_base(Path.home())
    need(shutil.disk_usage(base).free>=5*1024**3,'low disk')
    work=Path(tempfile.mkdtemp(prefix='Mac-controls-',dir=base))
    source=build['source_commit']
    traced=not a.check
    phase=['PREFLIGHT']
    result=outbound(source,traced,stopped=phase[0])
    print('Private output:',work,flush=True)
    rc=2
    try:
        # Keep all path-bearing diagnostics private. This directory is never uploaded.
        plan_panel(work)
        observed=controls(work,build,traced=traced,phase=phase)
        phase[0]='FINAL_INTEGRITY'
        verify(ROOT)
        # This small data table reveals policy order. Keep it private until blind review ends.
        from evidence_extract import control
        raw=work/'diagnostic'/('recording/traced.json' if traced else 'plain.json')
        write_once(work/'private-review-table.json',control(raw.read_bytes(),traced=traced))
        write_once(work/'private-inventory.json',files(work,work))
        candidate=dict(schema='mac-return/1',source=source,placement=UNKNOWN,target_calls=0,
                       recordings_requested=int(traced),**observed)
        result=validate_return(candidate,source,traced)
        rc=0
    except (Exception,KeyboardInterrupt) as exc:
        result=outbound(source,traced,stopped=phase[0])
        (work/'private-error.txt').write_text(str(exc))
    finally:
        private_base(work)
        write_once(work/'return.json',validate_return(result,source,traced))
        validate_return(read(work/'return.json'),source,traced)
        print(result['status'],'| Share only if approved:',work/'return.json')
    return rc


if __name__=='__main__':
    try:
        sys.exit(main())
    except (Exception,KeyboardInterrupt) as exc:
        print('Stopped:',exc,file=sys.stderr)
        sys.exit(2)
