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


# Optional prose generated solely from already-retained, validated workload
# receipts. This is not a new verification or placement gate.
def _say(message):
    print('[vvv] '+message, file=sys.stderr)


def _stop_notice(message):
    # A broken diagnostic stream or second interruption must not replace the
    # already observed stop.
    try:print(message,file=sys.stderr,flush=True)
    except (Exception,KeyboardInterrupt):pass


def _verbose(enabled, reporter, *args):
    if enabled:
        try:
            reporter(*args)
        except Exception:
            # Reporting must never change successful verification, expose a
            # private exception or stop the existing capture/export route.
            try:
                _say('Additional explanation unavailable; original checks and evidence unchanged.')
            except Exception:
                pass


def _uint(v):
    return type(v) is int and 0<=v<1<<64


def _cpu_sample(row, key, elapsed):
    data=row.get(key)
    if data is None or data=={'status':'UNKNOWN'}:
        return 'unavailable',None
    if type(data) is not dict or data.get('status')!='SAMPLED':
        return 'invalid',None
    fields=('process_ns','thread_ns','elapsed_lower_ns','elapsed_upper_ns')
    if not all(_uint(data.get(k)) for k in fields):
        return 'invalid',None
    process,thread,lower,upper=(data[k] for k in fields)
    # Caller clocks are sequential; cumulative process time may overlap
    # across workers and exceed elapsed time. No arbitrary clock tolerance.
    interior=key=='gap_cpu'
    if lower>upper or thread>upper or (
            interior and upper>elapsed or not interior and lower<elapsed):
        return 'invalid',None
    # For an interior sample, the measured gap includes both tails; an enclosing
    # sample may include caller work outside the prediction.
    off_lower=max(0,lower-thread) if interior else max(0,elapsed-thread)
    off_upper=elapsed-thread if interior else elapsed-max(0,thread-(upper-elapsed))
    return 'sampled',(process,thread,lower,upper,off_lower,off_upper)


def _timing_explanation(cells):
    """The ordinal is derived from enumeration, not receipt metadata."""
    pred=[]
    gaps=[]
    for m,rows in enumerate(cells):
        if type(rows) is not list:
            raise ValueError('bad receipt series')
        prev=None
        for i,row in enumerate(rows):
            elapsed=row.get('predict_ns')
            if not (_uint(elapsed) and elapsed>0 and _uint(row.get('start_ns'))
                    and _uint(row.get('end_ns')) and row['end_ns']-row['start_ns']==elapsed):
                raise ValueError('bad receipt duration')
            state,sample=_cpu_sample(row,'prediction_cpu',elapsed)
            pred.append((m,i,elapsed,state,sample))
            if prev is not None:
                gap=row['start_ns']-prev['end_ns']
                if not _uint(gap) or ('gap_before_ns' in row and (
                        not _uint(row['gap_before_ns']) or row['gap_before_ns']!=gap)):
                    raise ValueError('bad receipt gap')
                state,sample=_cpu_sample(row,'gap_cpu',gap)
                gaps.append((m,i,gap,state,sample))
            prev=row
    _say('Elapsed is monotonic wall time; process CPU sums execution charged to all process threads; caller CPU is only the prediction-calling thread.')
    _say('Process CPU may exceed wall time. CPU clocks are read sequentially; prediction samples enclose the call, gap samples are interior. Their tails and clock-read uncertainty matter.')
    _say('A wall-minus-process difference is arithmetic, not a measured wait or idle interval. Caller residual bounds are conditional on coherent sampled clocks, not an attribution to scheduling, blocking or any accelerator.')
    for name,items in (('Prediction',pred),('Inter-prediction gap',gaps)):
        sampled=sum(x[3]=='sampled' for x in items)
        invalid=sum(x[3]=='invalid' for x in items)
        _say(f'{name} samples: {sampled}/{len(items)} coherent, {len(items)-sampled-invalid} unavailable, {invalid} invalid; invalid/unavailable clocks excluded from CPU comparisons.')
    def show(title,x):
        m,i,w,state,sample=x
        _say(f'{title} (zero-based model {m}, call {i}): elapsed {w} ns; CPU sample status: {state}.')
        if 'gap' in title and i>0:
            previous,current=cells[m][i-1:i+1]
            parts=tuple((previous,k) for k in ('after_call_ns','read_ns','compare_ns','digest_ns'))+tuple(
                (current,k) for k in ('between_ns','pack_ns','provider_ns','pacing_window_ns','before_call_ns'))
            if all(_uint(row.get(k)) for row,k in parts) and sum(row[k] for row,k in parts)==w:
                _say('  Gap phases (ns; previous post-call + current pre-call): '+', '.join(
                    f'{k.removesuffix("_ns")}={row[k]}' for row,k in parts)+'.')
            else:
                _say('  Complete numeric phase reconciliation unavailable.')
        if sample is not None:
            p,t,l,h,lo,hi=sample
            _say(f'  Process CPU {p} ns; caller CPU {t} ns; sample elapsed bounds [{l}, {h}] ns; wall-minus-process {w-p} ns; elapsed not on caller bounds [{lo}, {hi}] ns.')
    if pred:
        show('Largest prediction by elapsed',max(pred,key=lambda x:x[2]))
    if gaps:
        show('Largest gap by elapsed (before call)',max(gaps,key=lambda x:x[2]))
        good=[x for x in gaps if x[4] is not None]
        if good:
            show('Largest wall-minus-process gap among coherent samples (before call)',
                 max(good,key=lambda x:x[2]-x[4][0]))
        else:
            _say('Largest wall-minus-process gap unavailable: no coherent gap CPU sample.')


def _hosted_explanation(result):
    _say('Hosted panel completed compiled-model identity and exact output checks under the reported VM gate; prediction configuration was CPU_ONLY.')
    _say('This route measures predictions and host-side gaps; it does not record Instruments, thread states, run-queue events, context switches, page faults or physical ANE activity. Those data are not exposed by this receipt, not proven impossible on the VM.')
    _say('Compiled-model and executable hashes establish checked file identity, not operation placement. Pack/read durations include index validation and copy; these costs are not separated by this receipt.')
    _timing_explanation([m['calls'] for m in result['models']])


def _host_samples(rows):
    # Check sample wall brackets independently; do not identify a thread
    # switch or fault from a process-wide cumulative counter.
    snapshots=[]
    last=0
    for row in rows:
        a,b=row.get('host_before'),row.get('host_after')
        if (type(a) is dict and type(b) is dict and
                all(_uint(x.get(k)) for x in (a,b) for k in ('lo_ns','hi_ns')) and
                last<=a['lo_ns']<=a['hi_ns']<=row['start_ns']<row['end_ns']<=b['lo_ns']<=b['hi_ns']):
            snapshots.extend((a,b))
            last=b['hi_ns']
        else:
            snapshots.extend((None,None))
    _say('Process-wide getrusage snapshots surround host processing and predictions, not just prediction internals. A successful API call does not establish that each field is implemented.')
    counters=(('minor_faults_raw','Minor faults'),('major_faults_raw','Major faults'),
              ('voluntary_switches_raw','Voluntary context switches'),
              ('involuntary_switches_raw','Involuntary context switches'),
              ('user_us','User CPU (microseconds)'),('system_us','System CPU (microseconds)'),
              ('peak_rss_bytes','Peak resident bytes (high-water mark)'))
    for key,label in counters:
        vals=[x.get(key) if x is not None and x.get('rusage_ok') is True else None
              for x in snapshots]
        valid=[x for x in vals if _uint(x)]
        if len(valid)!=len(vals) or not valid:
            _say(f'{label}: unavailable/incomplete ({len(valid)}/{len(vals)} usable snapshots); negative or missing readings are not zero events.')
        elif any(a>b for a,b in zip(valid,valid[1:])):
            _say(f'{label}: regressing counter; no cumulative difference established.')
        elif valid[-1]==valid[0]:
            _say(f'{label}: constant reading; support and actual event count remain unverified.')
        else:
            _say(f'{label}: cumulative reported increase {valid[-1]-valid[0]} across {len(valid)} snapshots; not a per-call or per-thread attribution.')


def _paired_explanation(receipt):
    _say('Paired control outputs verified under the existing blinded order. CPU_AND_NE is a requested policy, not observed ANE placement.')
    _timing_explanation([receipt['calls']])
    _host_samples(receipt['calls'])
    if receipt['traced'] is True:
        enabled=sum(row.get('enabled') is True and row.get('enabled_end') is True for row in receipt['calls'])
        _say(f'Signpost producer enabled at both endpoints: {enabled}/{len(receipt["calls"])} predictions; not proof of observer delivery.')
    else:
        _say('Plain check: no trace, captured thread states, or signpost-delivery test requested.')


def _capture_explanation(idx):
    _say('Capture result: '+('recording and workload receipt reported present' if idx.get('valid_record') is True else
                            'recording or workload receipt not established')+'.')
    obs=idx.get('observer')
    if type(obs) is dict:
        count=sum(obs.get(k) is True for k in ('ready','alive_after','tail_ping','matched'))
        _say(f'Observer readiness, survival, tail ping and match flags: {count}/4 true. Independent identity/transport checks still required.')


def _trace_explanation(idx):
    if idx.get('status')!='enumerated':
        _say('Trace table inventory unavailable; no conclusion that the device lacks any instrumentation.')
        return
    tables=idx.get('tables',[])
    if type(tables) is not list:
        raise ValueError('bad trace table inventory')
    def describe(label,selected):
        from collections import Counter
        states=Counter()
        rows=0
        for t in selected:
            st=t.get('status')
            if st in ('rows','empty'):
                n=t.get('rows')
                if _uint(n) and ((st=='rows')==(n>0)):
                    rows+=n
                else:
                    st='inconsistent'
            elif st=='export_failed':
                tool=t.get('tool_state')
                if tool in ('os_denied','timeout','spawn_error','tool_exit','missing_output'):
                    st=tool
            elif st not in ('time_omitted','disk_omitted','oversize','outside_filter',
                            'unrecognized_schema','parse_failed'):
                st='unknown'
            states[st]+=1
        exported=states['rows']+states['empty']
        _say(f'{label}: {len(selected)} matching table names advertised, {exported} exported with recorded row counts, {rows} rows. Empty/unexported tables do not establish zero events.')
        if states:
            _say('  Table outcomes: '+', '.join(f'{k}={v}' for k,v in sorted(states.items()))+'.')
        if rows:
            _say('  Rows present. This count does not link them to our process, thread or call.')
        elif not selected:
            _say('  No recognized name in this inventory. Hardware support remains unknown.')
    # This is only a name census. No names copied to output; no unsupported
    # Apple schema assumption or assertion of causality.
    from witness_v2 import FAMILIES
    def name(t):
        return t['schema'].casefold() if type(t.get('schema')) is str else ''
    describe('Signpost table census',[t for t in tables if name(t) in FAMILIES['os']|FAMILIES['os_args']])
    describe('CPU profile table census',[t for t in tables if name(t) in FAMILIES['cpu']])
    describe('Thread-state/scheduler name candidates',
             [t for t in tables if re.search(r'thread[-_. ]+(state|sched)|context[-_. ]+switch|scheduler',name(t))])
    _say('The scheduler-name census is heuristic; it cannot establish which process ran, why a thread waited, event loss, or whether the VM or physical host exposes other instruments.')


def _observer_explanation(report):
    frame=report.get('frame',{})
    if frame.get('interior') in ('EXACT_68','EXACT_76','INVALID'):
        shape=frame.get('shape',{})
        _say(f'Observer framing census: interior {frame["interior"]}; framing shape does not qualify physical replay or loss.')
        if shape.get('loss_scope')=='NOT_REPORTED':
            _say('The footer does not report loss; event loss remains UNKNOWN.')
    elif report.get('malformed_lines',0):
        _say('Observer has malformed lines; no recognized fixed framing census.')


def _marker_explanation(screen):
    if screen.get('interrupted') is True:_say('Marker checks interrupted; transport not established.')
    if screen.get('observer_failure') in ('READINESS','RAW_REPLAY','CONTROL_PAIRS','COHORT','FINAL_INVENTORY'):
        _say(f'Observer check failed at {screen["observer_failure"]}. Independent XML counts cannot qualify transport.')
    if screen.get('xml_status') in ('INPUT_UNVERIFIED','SCREEN_FAILED','INTERRUPTED',
                                    'LITERAL_GAP','ROW_REUSED','MULTIPLE_TABLES'):
        _say(f'XML literal check: {screen["xml_status"]}.')
    if all(_uint(screen.get(k)) for k in ('literal_locations','distinct_rows','marker_tables_with_literals')):
        _say(f'Literal screen: {screen["literal_locations"]} locations, {screen["distinct_rows"]} distinct rows, {screen["marker_tables_with_literals"]} marker-bearing tables. Presence alone does not establish loss or placement.')
    else:
        _say('Literal screen unavailable or incomplete; marker transport not established.')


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


def _check_observer(d,idx,receipt,progress):
    from stream_v2 import verify_raw, pairs
    from observer_census import observe
    progress['stage']='READINESS'
    obs=idx['observer']
    need(not obs.get('failure') and all(obs.get(k) is True for k in
         ('ready','alive_after','tail_ping','matched')), 'observer failed')
    progress['stage']='RAW_REPLAY'
    verify_raw(d,idx,receipt['capture'],'predict')
    progress['stage']='CONTROL_PAIRS'
    tokens = read(d/'observer-private/observer-tokens.json')
    for mode in ('cpu','gpu'):
        pairs(tokens,receipt['controls'][mode][0]['token'],mode,2)
    progress['stage']='COHORT'
    need(observe(d,idx,receipt,paired=True)['state']=='STRUCTURE_ONLY',
         'observer cohort order or identity unresolved')


def _check_screen_inputs(d,idx,receipt):
    # The observer and the literal scanner reopen files by name. Check all
    # selected projections (even empty ones) and the actual decoded receipt.
    need(sha(d/'toc.xml')==idx['toc_sha256'] and
         all(sha(d/t['file'])==t['sha256'] for t in idx['tables'] if t['status']!='outside_filter'),
         'control export changed during screen')
    canonical=lambda x:json.dumps(x,sort_keys=True,allow_nan=False)
    need(sha(d/'traced.json')==idx['workload_receipt'] and
         canonical(receipt)==canonical(read(d/'traced.json')), 'control receipt changed during screen')


def _inspect_literals(d,idx,receipt,xml,diagnostic):
    # The receipt, not the observer, supplies all three workload tokens.
    diagnostic['xml_status']='SCREEN_FAILED'
    from telemetry_diag import screen,complete
    identities={receipt['capture']:'predict', **{
        receipt['controls'][m][0]['token']:m for m in ('cpu','gpu')}}
    need(len(identities)==3,'overlapping capture tokens')
    locations=[]
    screens={}
    for tok,mode in identities.items():
        count=32 if mode=='predict' else 2
        screens[mode]=screen(d,xml,tok,mode,count,locators=locations)
    distinct_rows=len({(x[0],x[1]) for x in locations})
    marker_tables=len({x[0] for x in locations})
    # The same ordinal in different files identifies distinct rows; a row
    # reused across roles is invalid. The profile also requires one table.
    status,reason='LITERALS_ONLY',None
    if not all(complete(screens[m],32 if m=='predict' else 2) for m in screens):
        status,reason='LITERAL_GAP','trace marker literals unresolved'
    elif not len(locations)==distinct_rows==72:
        status,reason='ROW_REUSED','trace marker row reused across roles'
    elif marker_tables!=1:
        status,reason='MULTIPLE_TABLES','multiple marker-bearing tables; profile unqualified'
    # Stage counts until the final digest checks, including on rejected unions.
    # Preserve the existing first marker error if rechecking also fails.
    diagnostic['xml_status']='INPUT_UNVERIFIED'
    try:
        _check_screen_inputs(d,idx,receipt)
    except Exception:
        if reason:raise ValueError(reason)
        raise
    diagnostic.update(binding='LITERALS_ONLY',xml_status=status,
                      marker_tables_with_literals=marker_tables,
                      literal_locations=len(locations),distinct_rows=distinct_rows,
                      per_mode=screens)
    if reason:raise ValueError(reason)
    return 64


def inspect_transport(d, idx, receipt, *, diagnostic=None):
    """Reconcile observer and retained XML tokens. Never infer operation placement."""
    report={} if diagnostic is None else diagnostic
    report.clear()  # A reused output object must never retain another session's counts.
    report.update(binding='UNVERIFIED',placement=UNKNOWN,xml_status='INPUT_UNVERIFIED')
    from witness_v2 import verify_instances, xml_bind
    need(idx['valid_record'] and idx['status']=='enumerated' and
         idx['workload_receipt']==sha(d/'traced.json') and
         sha(d/'toc.xml')==idx['toc_sha256'], 'missing trace or TOC')
    toc=ET.parse(d/'toc.xml').getroot()
    verify_instances(toc,idx['tables'])
    need(len(list(toc.iter('run')))==1,'multiple trace runs')
    xml = xml_bind(d,idx,require_selector_echo=True,physical_control=True)
    progress={}
    try:
        _check_observer(d,idx,receipt,progress)
    except Exception:
        # A failed observer cannot authorize transport. Retain the independent
        # screen on request, but re-raise the original observer error. Never
        # start further work on cancellation, or swallow a new cancellation.
        if diagnostic is not None:
            report['observer_failure']=progress.get('stage','READINESS')
            try:
                _check_screen_inputs(d,idx,receipt)
                _inspect_literals(d,idx,receipt,xml,report)
            except KeyboardInterrupt:
                report['xml_status']='INTERRUPTED'
                raise
            except Exception:
                pass  # The XML outcome is already recorded separately.
        raise
    n=_inspect_literals(d,idx,receipt,xml,report)
    # The observer was verified before the XML passes. Reject a late change
    # without erasing independently bound marker counts.
    private=d/'observer-private'
    expected=idx['observer_files']
    try:
        need(private.is_dir() and not private.is_symlink() and
             {p.name for p in private.iterdir()}==set(expected) and
             all(sha(private/name)==digest for name,digest in expected.items()),
             'observer inventory changed during screen')
    except Exception:
        report['observer_failure']='FINAL_INVENTORY'
        raise
    return n


def screen_and_retain(d,idx,receipt,verbose=False):
    screening={}
    complete=False
    try:
        n=inspect_transport(d,idx,receipt,diagnostic=screening)
    except (Exception,KeyboardInterrupt) as exc:
        if isinstance(exc,KeyboardInterrupt):screening['interrupted']=True
        # Optional diagnostic persistence must not replace the primary failure.
        if screening:
            try:write_once(d/'private-xml-screen.json',screening)
            except (Exception,KeyboardInterrupt):
                _stop_notice('Private marker diagnostic could not be saved; original marker failure retained.')
        raise
    else:
        if screening:write_once(d/'private-xml-screen.json',screening)
        complete=True
    finally:
        try:_verbose(verbose,_marker_explanation,screening)
        except KeyboardInterrupt:
            if complete:raise
    return n

def controls(work, build, *, traced, phase, verbose=False):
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
    _verbose(verbose,_say,'Physical control build and compiled identity checks completed; this identifies files, not hardware execution.')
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
        receipt=read(local)
        check_pair(receipt,key,order,order_hash,read(cell/'vectors/expected.json'),traced=False)
        _verbose(verbose,_paired_explanation,receipt)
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
    _verbose(verbose,_capture_explanation,idx)
    need(idx['valid_record'],'control capture failed')
    phase[0]='CONTROL_OUTPUTS'
    receipt=read(calls)
    check_pair(receipt,key,order,order_hash,read(cell/'vectors/expected.json'))
    _verbose(verbose,_paired_explanation,receipt)
    # Retain this private, bounded observation even when export is interrupted.
    from observer_census import physical_screen
    observer_screen=physical_screen(d,idx,receipt,paired=True)
    write_once(d/'private-observer-screen.json',observer_screen)
    _verbose(verbose,_observer_explanation,observer_screen)
    phase[0]='EXPORT'
    idx.update(record.census(d,trace))
    write_once(d/'index.json',idx)
    _verbose(verbose,_trace_explanation,idx)
    need(binding(cell)[1]==key and sha(cell/'order.json')==order_hash
         and sha(template)==idx['template_sha256'],'changed during capture')
    phase[0]='MARKER_CHECK'
    n=screen_and_retain(d,idx,receipt,verbose)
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
    modes.add_argument('--record',action='store_true',help='Approved physical control recording (the default)')
    p.add_argument('--vvv',action='store_true',help='Explain collected telemetry and limits on stderr; no extra instrumentation')
    a=p.parse_args(argv)
    _verbose(a.vvv,_say,'Verbose explanation only; all native, VM, build and consent gates remain in force. No extra collection, model execution or uploads are authorized.')
    os.umask(0o077)
    if a.rehearse:
        with tempfile.TemporaryDirectory() as tmp:
            plan,vectors,sigs=plan_panel(Path(tmp))
            print(json.dumps(dict(mode='offline',models=len(sigs),ordered_batches=len(vectors),
                     routes=len(sigs)*len(vectors),model_calls_executed=0,placement=UNKNOWN)))
            _verbose(a.vvv,_say,f'Offline rehearsal checked {len(sigs)*len(vectors)} routes; no compilation, prediction, clock/counter sampling, signpost or thread-state capture executed.')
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
            result=hosted(work,plan,vectors,build)
            print(json.dumps(result,sort_keys=True))
            _verbose(a.vvv,_hosted_explanation,result)
        return 0
    need(not os.environ.get('CI') and not os.environ.get('GITHUB_ACTIONS'),'not a physical session')
    if not a.check:
        _verbose(a.vvv,_say,'Physical recording requires the sealed combined template and interactive RECORD consent; a missing or mismatched seal blocks recording without silent fallback.')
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
    primary_failed=False
    try:
        # Keep all path-bearing diagnostics private. This directory is never uploaded.
        plan_panel(work)
        observed=controls(work,build,traced=traced,phase=phase,verbose=a.vvv)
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
        primary_failed=True
        rc=2
        result=outbound(source,traced,stopped=phase[0])
        try:(work/'private-error.txt').write_text(str(exc))
        except (Exception,KeyboardInterrupt):
            _stop_notice(f'Private failure details could not be saved; original stop stage {phase[0]}.')
    finally:
        try:
            private_base(work)
            write_once(work/'return.json',validate_return(result,source,traced))
            validate_return(read(work/'return.json'),source,traced)
            print(result['status'],'| Share only if approved:',work/'return.json')
        except (Exception,KeyboardInterrupt):
            # A finalization failure still blocks success, but must not hide an
            # earlier operational stop or emit a shareable success announcement.
            if not primary_failed:raise
            _stop_notice(f'STOPPED at {phase[0]}; return receipt could not be finalized.')
        if phase[0] in STAGES and rc!=0:
            try:_verbose(a.vvv,_say,f'Diagnostic stopped at {phase[0]}; later checks are not established.')
            except KeyboardInterrupt:pass
    return rc


if __name__=='__main__':
    try:
        sys.exit(main())
    except (Exception,KeyboardInterrupt) as exc:
        print('Stopped:',exc,file=sys.stderr)
        sys.exit(2)
