"""Opt-in transport check on a disposable GitHub-hosted arm64 guest, never a target.
The only artifact is an aggregate JSON receipt. Do not copy raw trace content to CI.
"""
from pathlib import Path
import json
import os
import platform
import re
import subprocess as sp
import sys
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import one_run as runner
from commission_state import need, sha, read, write_once, files
from witness_v2 import verify_instances,xml_bind,FAMILIES,family_table
from stream_v2 import normalized, verify_raw, RX
from eligibility import anchors
from native_tooling import exact_template


def choose(templates, tools, usage):
    if not exact_template(templates,'Core ML'):raise Stop('NO_TEMPLATE')
    args=['--template','Core ML']
    for name in ('os_signpost','os_signposts','OS Signpost','os_signpost Interval'):
        if exact_template(tools,name) and re.search(r'(?<!\S)--instrument(?:\s|$)',usage):
            args+=['--instrument',name]
            break
    return args


def _check_bound_stream(d,idx,receipt,progress,replay):
    progress['raw_gate']='IDENTITY'
    tok=receipt['capture']
    need(re.fullmatch('[a-f0-9]{32}',tok) and type(receipt.get('producer_pid')) is int
         and receipt['producer_pid']>0,'unbound process')
    obs=idx['observer']
    progress['raw_gate']='RAW_REPLAY'
    replay(d,idx,tok,'predict',progress)
    progress['raw_gate']='WORKLOAD_PID'
    with (d/'observer-private/observer-private.ndjson').open('rb') as f:
        for line in f:
            rec=normalized(line)
            if rec is not None and rec['token']==tok:
                need(json.loads(line).get('processID')==receipt['producer_pid'],'observer producer')
    progress['raw_gate']='LIVE_FLAGS'
    need(not obs.get('failure') and all(obs.get(k) is True for k in
         ('ready','matched','alive_after','tail_ping')),'observer transport')
    return 64


def check_stream(d,idx,receipt,*,progress=None):
    if progress is None:progress={}
    try:
        n=_check_bound_stream(d,idx,receipt,progress,
            lambda p,i,t,m,q:verify_raw(p,i,t,m,progress=q,hosted=True))
    except Exception:
        # Only examine the 68 records after a strict footer rejection, never
        # after a filter/stderr/body/tail failure. The original error ALWAYS
        # propagates. The strict gate and its verdict remain unchanged.
        if progress.get('raw_gate')=='ENVELOPE':
            q={}
            report=dict(state='REJECTED',gate='ENVELOPE',event_loss='UNKNOWN')
            try:
                from stream_v2 import diagnose_completion_raw
                from observer_census import observe,completion_candidate
                _check_bound_stream(d,idx,receipt,q,
                    lambda p,i,t,m,r:diagnose_completion_raw(p,i,t,m,progress=r))
                q['raw_gate']='COHORT'
                screen=observe(d,idx,receipt,paired=False)
                frame=screen.get('frame',{})
                need(frame.get('interior')=='EXACT_68' and completion_candidate(frame.get('shape',{}))
                     and screen.get('sequence')=='AS_EXPECTED'
                     and screen.get('lines',{}).get('counts')==dict(FILTER_LIKE=1,BLANK=1,NO_MESSAGE=1),
                     'completion frame cohort conflict')
                q['raw_gate']='INVENTORY_RECHECK'
                obs=d/'observer-private'
                need(files(obs,obs)==idx['observer_files'],'diagnostic inventory changed')
                report.update(state='EXACT_68_CHECKS_PASSED',gate='CHECKED')
            except Exception:
                # The only stage strings written by the replay are fixed internal enums.
                report['gate']=q.get('raw_gate','IDENTITY')
            progress['frame_replay']=report
        raise
    progress['raw_gate']='VERIFIED'
    return n


from telemetry_diag import Journal,Stop,diagnose,screen,category,family
from hosted_progress import RECORD_TOOL_TIMEOUT_SECONDS

def count_tokens(d,xml,token):
    return screen(d,xml,token)

def recheck_marker_inputs(d,trace,calls,receipt_stamp,receipt,index,report,native_proof,*,index_stamp=None):
    """Revisit already retained inputs only. No new trace, observer or tool.
    The observer replay is separate from the strict footer refusal.
    """
    from marker_calibration import observer_kind,same
    from observer_census import observe
    from stream_v2 import diagnose_completion_raw,verify_raw
    if not receipt or not index or receipt_stamp is None:return 'NOT_RECHECKED'
    try:
        need(trace.is_dir() and not trace.is_symlink() and calls.is_file() and not calls.is_symlink()
             and sha(calls)==receipt_stamp and same(read(calls),receipt),'marker receipt changed')
        ip=d/'index.json';toc=d/'toc.xml'
        need(same(read(ip),index) and toc.is_file() and not toc.is_symlink()
             and sha(toc)==index['toc_sha256'],'marker index changed')
        stamp=sha(ip)
        import hashlib
        canonical=(json.dumps(index,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
        need(index_stamp is not None and stamp==index_stamp==hashlib.sha256(canonical).hexdigest(),
             'marker index bytes changed')
        native=d/'native-interval-export';ntoc=native/'toc.xml';nxml=native/'table-0.xml'
        def check_native():
            need(native.is_dir() and not native.is_symlink() and ntoc.is_file() and not ntoc.is_symlink()
                 and nxml.is_file() and not nxml.is_symlink()
                 and sha(ntoc)==native_proof['toc_sha256']==index['toc_sha256']
                 and sha(nxml)==native_proof['xml_sha256'],'marker native XML changed')
        check_native()
        root=ET.parse(toc).getroot()
        verify_instances(root,index['tables'])
        # Recheck what the receipt actually cites. The public table catalogue
        # and empty Core ML count matter too, even though only point rows can
        # contribute typed markers. Never transfer an identity across tables.
        selected=[t for t in index['tables'] if t['status']!='outside_filter']
        need(any(t['schema'].casefold() in FAMILIES['os'] for t in selected),'no point XML')
        need(0<len(index['tables'])==len(report['tables'])==report['instances']<=512,
             'marker table count changed')
        for t,public in zip(index['tables'],report['tables']):
            summary=dict(ordinal=t['toc_ordinal'],run=int(t['run']),family=family(t['schema']),status=t['status'])
            if t['status']!='outside_filter':
                need(type(t['export']['exit']) is int and t['export']['exit']==0,'table exit')
                summary['rows']=t['rows']
            else:
                need(summary['family'] not in ('os','coreml','os_args'),'excluded primary')
            need(same({k:public[k] for k in summary},summary),'table catalogue mismatch')
        xml_bind(d,index,require_selector_echo=True,hosted_toc=root)
        # Replay the exact filtered 68-record body, all producer/sentinel/live
        # checks and observer inventory again, with the observed count spelling.
        obs=d/'observer-private'
        need(files(obs,obs)==index['observer_files'],'marker observer inventory changed')
        kind=observer_kind(report)
        _check_bound_stream(d,index,receipt,{},
            lambda folder,idx,token,mode,p:(diagnose_completion_raw(folder,idx,token,mode,progress=p)
                if kind=='FINISHED_COUNT_BODY_ONLY' else verify_raw(folder,idx,token,mode,progress=p,hosted=True)))
        screen=observe(d,index,receipt,paired=False)
        need(same(screen,report['observer_screen']) and observer_kind(dict(report,observer_screen=screen))==kind,
             'marker observer completion shape changed')
        need(files(obs,obs)==index['observer_files'] and sha(calls)==receipt_stamp
             and sha(ip)==stamp and sha(toc)==index['toc_sha256'],'marker private inputs changed')
        # Final individual export digests, including empty selections, bind
        # the previous typed/identity/metadata/interval passes to the same XML.
        for t in selected:
            path=d/t['file']
            need(path.is_file() and not path.is_symlink() and sha(path)==t['sha256'],'marker XML changed')
        check_native()
        return 'RECHECKED'
    except Exception:
        return 'RECHECK_FAILED'


def run(t,j):
    report=j.data
    need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'host')
    runner.require_vm()
    need(t==Path(os.environ['RUNNER_TEMP']).resolve() and not t.is_relative_to(ROOT.parent),'workspace')
    kit=t/'keccak-mac-kit'
    src=t/'smoke-result/01-W8-CPU_ONLY'
    # Never take model, probe, template or command paths from a result file.
    from verify_bundle import verify
    verify(kit)
    env=read(kit/'BUILD.json')
    need(env['source_commit']==os.environ['GITHUB_SHA'] and
         sha(src/'probe')==sha(kit/'bin/probe')==env['binary_sha256'],'probe')
    need(sha(kit/'mac/Probe.swift')==sha(ROOT/'runtime/mac/Probe.swift'),'Swift source')
    # Optional earlier same-workspace panel receipt. Snapshot before record;
    # changed/missing bytes cannot become current panel evidence.
    try:
        from hosted_assessment import remember_panel
        j.assessment_panel=remember_panel(t/'compatibility-receipt',env['source_commit'])
    except Exception:pass
    # Import the verified build's dependencies, not those from a downloaded trace.
    sys.path[:0]=[str(kit),str(kit/'study'),str(kit/'ci'),str(kit/'mac')]
    from report import binding,check_calls
    from record import census,invoke,summarize
    from telemetry_diag import tool_state
    from stream_v2 import run as observe
    meta,key=binding(src)
    need(meta['label']=='W8' and meta['policy']=='CPU_ONLY' and
         meta['package_sha256']==env['packages']['W8'],'control policy')
    def check_types(rows):
        for c in rows:
            need(all(type(c[k]) is int for k in ('iteration','vector','predict_ns','start_ns','end_ns')),'integer')
            # Ordinary W8 receipts omit this field. Do not infer a readback from its absence.
            need('policy' not in c or c['policy']=='CPU_ONLY','conflicting control policy')
    check_types(check_calls(src,src/'untraced.json',key,72,False,'predict'))
    j.mark('TEMPLATE')
    def listing(*argv):
        j.mark({('list','templates'):'LIST_TEMPLATES',('list','instruments'):'LIST_INSTRUMENTS',('help','record'):'HELP_RECORD'}[argv])
        return sp.check_output(['/usr/bin/xcrun','xctrace',*argv],text=True,
                               stderr=sp.STDOUT,timeout=20)
    templates,tools,usage=listing('list','templates'),listing('list','instruments'),listing('help','record')
    options=choose(templates,tools,usage)
    report['added_marker_instrument']='--instrument' in options
    d=t/'trace-calibration-private'
    d.mkdir(mode=0o700)
    dual=None
    try:
        from dual_paths import DualPaths
        dual=DualPaths(d,t/'compatibility-receipt/dual-path-diagnostics.json',j,sha,invoke,summarize,
                       source=ROOT/'runtime/mac',kit=kit/'mac')
        options+=dual.prepare(usage)
    except Exception:
        # The base recorder is not contingent on optional preflight.
        try:j._safe(j._emit,'Optional dual-path preflight unavailable; retaining base recording request.')
        except Exception:pass
    obsdir=d/'observer-private';obsdir.mkdir(mode=0o700)
    calls=d/'traced.json';trace=d/'activity.trace';probe=src/'probe'
    record=None
    verified_receipt=retained_index=verified_receipt_stamp=None
    try:
        j.mark('OBSERVER_START')
        def once():
            need(report['record_attempts']==0,'single recording only')
            report['record_attempts']=1
            j.mark('RECORD')
            result=invoke(['/usr/bin/xcrun','xctrace','record',*options,'--output',str(trace),
                           '--time-limit','45s','--launch','--',str(probe),'predict',str(src),
                           str(calls),'trace','32'],d/'record.log',RECORD_TOOL_TIMEOUT_SECONDS)
            report.update(record_ms=int(1000*result['elapsed']),record_result=tool_state(result,trace.is_dir()))
            j.mark('OBSERVER_TAIL')
            return result
        # One readiness attempt. Allow the consumer a short, fixed startup interval.
        record,observer=observe(probe,'predict',once,obsdir,calls,ping_attempts=1)
        report.update(pre_ping=observer.get('ready') is True,post_ping=observer.get('tail_ping') is True,
                      trace_present=trace.is_dir(),receipt_present=calls.is_file())
        for ping_key in ('pre_token','post_token'):
            attempts=observer.get('sentinel_attempts',{}).get(ping_key,[])
            report[ping_key.split('_')[0]+'_ping_result']=next((q for q in
               ('observed','disabled','producer_error','no_matching_pair') if q in attempts),'unknown')
        # A failed recorder or invalid receipt cannot become a pass. Still inspect
        # safely retained files from this attempt. Never retry or export a timed-out child.
        receipt={}
        try:
            if not report['record_attempts']:raise Stop('PRE_PING')
            j.mark('RECORD_CHECK')
            if record.get('reason')=='timeout':raise Stop('TIMEOUT')
            if record['exit']!=0:raise Stop('RECORD_FAILED')
            if not calls.is_file():raise Stop('NO_RECEIPT')
            j.mark('VERIFY_OUTPUTS')
            need(binding(src)[1]==key and sha(probe)==env['binary_sha256'],'binding changed')
            stamp=sha(calls)
            receipt=read(calls)
            rows=check_calls(src,calls,key,32,True,'predict')
            need(sha(calls)==stamp and receipt['calls']==rows,'receipt changed')
            check_types(rows)
            report['exact_cpu_calls']=32
            j.mark('CLOCK_ANCHORS')
            anchors(rows)
            j.mark('RECEIPT')
            tok=receipt.get('capture')
            first,last=(receipt.get(k) for k in ('producer_first_uptime_ns','producer_last_uptime_ns'))
            need(receipt.get('protocol')=='strict-witness/2.1' and type(tok) is str and
                 re.fullmatch('[a-f0-9]{32}',tok) and type(first) is type(last) is int and
                 0<first<last<2**64,'producer')
            seen=set()
            for c in rows:
                if 'producer_pid' in c:
                    need(type(c['producer_pid']) is int and c['producer_pid']==receipt.get('producer_pid'),'conflicting producer')
                sid=c.get('signpost_id')
                need(c.get('token')==tok and type(sid) is str and re.fullmatch('[1-9][0-9]{0,19}',sid)
                     and int(sid)<2**64 and sid not in seen,'endpoint identity')
                seen.add(sid)
                a,b=c['outer_begin'],c['outer_end']
                need(type(a) is type(b) is int and first<=c['before']['lo']<=a<=c['start_ns']
                     <c['end_ns']<=b<=c['after']['hi']<=last,'producer interval')
            if not trace.is_dir():
                j.mark('RECORD_CHECK');raise Stop('NO_TRACE')
            verified_receipt=receipt
            verified_receipt_stamp=stamp
        except Exception as e:
            report['producer_error']=dict(stage=report['phase'],reason=category(e))
            j.flush()
            if not report['record_attempts'] or record.get('exit')!=0 or record.get('reason')=='timeout':
                from observer_census import observe
                try:report['observer_screen']=observe(d,dict(observer=observer,observer_files=files(obsdir,obsdir)),{},paired=False)
                except Exception:report['observer_screen']=dict(state='UNAVAILABLE')
                raise
            if not isinstance(receipt,dict):receipt={}
        def measured_stream(folder,index,data):
            return check_stream(folder,index,data,progress=report)
        def tracked_census(*args,**kwargs):
            nonlocal retained_index
            if dual is not None:
                # The boundary receives the actual parsed TOC and finished
                # index entries, before any strict or optional decoder call.
                kwargs['audit']=lambda event,value:dual.census_boundary(
                    event,value,verified_receipt.get('producer_pid') if verified_receipt else None)
            retained_index=census(*args,**kwargs)
            return retained_index
        diagnose(d,trace,receipt,observer,j,tracked_census,files,write_once,measured_stream,sha)

    finally:
        # Keep the optional paths independently guarded. Their result is a
        # sibling aggregate only; the strict recorder error or success survives.
        exc=sys.exc_info()[0]
        try:
            if dual is not None:
                index_stamp=None
                try:
                    if retained_index is not None and read(d/'index.json')==retained_index:
                        index_stamp=sha(d/'index.json')
                except Exception:pass
                dual.receipt_stamp=verified_receipt_stamp
                dual.finish(trace,record,report.get('record_attempts',0),verified_receipt,retained_index,
                            interrupted=exc is not None and not issubclass(exc,Exception))
                # Ephemeral inputs only; keep private provenance outside the
                # legacy Journal and never infer it from a downloaded JSON.
                j.marker_dual=dual.data
                if dual.data.get('recording')=='ONE_SAVED_TRACE' and retained_index is not None:
                    j.inner_context=(dual,d,retained_index,verified_receipt)
                j.marker_binding='NOT_RECHECKED'
                if (dual.data.get('projection_metadata',{}).get('state')=='MATCHED'
                    and dual.data.get('interval_clock',{}).get('state')=='RAW_NUMERIC_EQUALITY'
                    and (report.get('frame_replay',{}).get('state')=='EXACT_68_CHECKS_PASSED'
                         or report.get('stream')=='MATCHED')):
                    dual._log('Marker-only calibration: rechecking saved private evidence; no new recording.')
                    j.marker_binding=recheck_marker_inputs(d,trace,calls,verified_receipt_stamp,
                                                           verified_receipt,retained_index,report,dual.native_proof,
                                                           index_stamp=index_stamp)
        except Exception:
            # A diagnostic failure cannot replace the original recorder outcome.
            pass


def inner_point_diagnostics(context):
    """Independent post-decision descriptive audit of the same saved exports."""
    from copy import deepcopy
    basis='BOUND_POINT_ROW_CONTAINMENT_AND_RAW_IDENTITY_ONLY'
    out=dict(state='UNAVAILABLE',basis=basis,projection_count=0,projections=[],
             placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED')
    try:
        dual,d,index,receipt=context
        dual._bound_source('inner_point_check.py')
        from inner_point_check import inspect_inner_points,PAIR_KEYS
        raw=inspect_inner_points(d,deepcopy(index),deepcopy(receipt),sha)
        from marker_calibration import integer
        need(type(raw) is dict and all(raw.get(k)==out[k] for k in ('basis','placement','event_loss','request_device_link')),
             'inner audit scope')
        state=raw['state'];count=raw['projection_count'];views=raw['projections']
        need(state in ('DESCRIPTIVE_ONLY','PARTIAL','UNAVAILABLE','SCOPE_LIMIT') and integer(count,0,16)
             and type(views) is list and len(views)==count,'inner audit shape')
        allowed={t['toc_ordinal'] for t in index['tables'] if t['schema'].casefold() in FAMILIES['os']}
        clean=[];seen=set()
        for v in views:
            ordinal=v['ordinal'];status=v['state']
            need(integer(ordinal,1,512) and ordinal in allowed and ordinal not in seen
                 and status in ('DESCRIPTIVE_ONLY','UNAVAILABLE','SCOPE_LIMIT'),'inner audit projection')
            seen.add(ordinal)
            entry=dict(ordinal=ordinal,state=status,calls=32)
            need(integer(v['calls'],32,32),'inner audit calls')
            keys=('gaps_zero','gaps_one','gaps_two','gaps_more')
            for k in keys:
                need(integer(v[k],0,32),'inner audit gaps');entry[k]=v[k]
            need(sum(entry[k] for k in keys)==32,'inner audit gaps sum')
            if status=='DESCRIPTIVE_ONLY':
                pairs=v['pair_counts'];cap=entry['gaps_two']
                need(type(pairs) is dict and set(pairs)==set(PAIR_KEYS) and pairs['pairs_checked']==cap
                     and all(integer(pairs[k],0,cap) for k in PAIR_KEYS),'inner audit pair counts')
                entry['pair_counts']={k:pairs[k] for k in PAIR_KEYS}
            clean.append(entry)
        checked=sum(v['state']=='DESCRIPTIVE_ONLY' for v in clean)
        if clean:need(state==('DESCRIPTIVE_ONLY' if checked==count else 'PARTIAL' if checked else 'UNAVAILABLE'),
                      'inner audit disposition')
        else:need(state in ('UNAVAILABLE','SCOPE_LIMIT'),'inner audit empty')
        out.update(state=state,projection_count=count,projections=clean)
    except Exception:pass
    return out


def builtin_interval_diagnostics(context):
    """One optional same-saved-trace inspection; no new native-tool call."""
    from copy import deepcopy
    out=dict(state='UNAVAILABLE',scope='SAME_SAVED_HOSTED_INTERVALS_ONLY',
             point_state='UNRESOLVED',point_projections=0,builtin=[],native=None)
    try:
        dual,d,index,receipt=context
        dual._bound_source('builtin_interval_check.py')
        from builtin_interval_check import inspect_builtin_intervals,SCHEMA,CUSTOM
        from hosted_assessment import project_builtin
        # A bound but semantically rejected export may still explain its
        # own layout. Never pass this auxiliary handle to marker recheck.
        audit_input=dual.native_audit_proof or dual.native_proof
        value=inspect_builtin_intervals(d,deepcopy(index),deepcopy(receipt),sha,deepcopy(audit_input))
        allowed={t['toc_ordinal'] for t in index['tables'] if t['schema']==SCHEMA}
        native={t['toc_ordinal'] for t in index['tables'] if t['schema']==CUSTOM}
        out=project_builtin(value,allowed,native)
    except Exception:pass
    return out


def main():
    os.umask(0o077)
    t=Path(os.environ['RUNNER_TEMP']).resolve()
    need(len(sys.argv)==2 and Path(sys.argv[1])==t and not t.is_relative_to(ROOT.parent),'unexpected root')
    d=t/'compatibility-receipt'
    need(d.is_dir() and not d.is_symlink(),'private output')
    path=d/'recorder-summary.json'
    if path.exists() or path.is_symlink():return 2
    from hosted_progress import HostedJournal
    j=HostedJournal(path,sink=sys.stderr)
    try:
        run(t,j)
        from recorder_notice import nominal
        if not nominal(read(path)):raise Stop('CONFLICT')
        rc=0
    except BaseException as e:
        j.stop(e)
        rc=2
    marker=inner=builtin=None
    # Bind output bytes when they are retained, independently of optional
    # subsequent analysis. Never echo these local receipt digests to console.
    stamps={}
    def assessment_stamp(key,path):
        try:
            if path.is_file() and not path.is_symlink():stamps[key]=sha(path)
        except Exception:pass
    assessment_stamp('recorder',path)
    if getattr(j,'marker_dual',None) is not None:assessment_stamp('dual',d/'dual-path-diagnostics.json')
    # Separate marker-only receipt and status. Errors here must not change
    # the legacy outcome, its JSON, or its exit code.
    try:
        from marker_calibration import make_receipt,fields
        marker=make_receipt(d,j.data,getattr(j,'marker_dual',{}),getattr(j,'marker_binding','NOT_RECHECKED'))
        write_once(d/'marker-calibration.json',marker)
        assessment_stamp('marker',d/'marker-calibration.json')
        j._safe(j._emit,'Marker-only calibration: '+' '.join(f'{k}={v}' for k,v in fields(marker).items()))
    except Exception:
        try:j._safe(j._emit,'Marker-only calibration unavailable; legacy recorder status retained.')
        except Exception:pass
    # The descriptive inner-point lane runs AFTER the marker decision.
    # No exception, unavailable field or result enters either verdict.
    if hasattr(j,'inner_context'):
        try:
            inner=inner_point_diagnostics(j.inner_context)
            write_once(d/'inner-point-diagnostics.json',inner)
            assessment_stamp('inner',d/'inner-point-diagnostics.json')
            try:j._safe(j._emit,f'Inner point audit: {inner["state"]}; projections={inner["projection_count"]}; no attribution.')
            except Exception:pass
        except Exception:pass
    # Independently inspect already exported singular and custom interval views.
    if hasattr(j,'inner_context'):
        try:
            builtin=builtin_interval_diagnostics(j.inner_context)
            write_once(d/'builtin-interval-diagnostics.json',builtin)
            assessment_stamp('builtin',d/'builtin-interval-diagnostics.json')
            try:j._safe(j._emit,f'Interval layout audit: {builtin["state"]}; built-in views={len(builtin["builtin"])}; no attribution.')
            except Exception:pass
        except Exception:pass
    # One final independent assessment of the existing same-session outputs.
    # This never changes the legacy result, even if a diagnostic cannot read.
    try:
        from hosted_assessment import capture,console
        assessment=capture(d,dict(recorder=j.data,dual=getattr(j,'marker_dual',None),
                           marker=marker,inner=inner,builtin=builtin,panel=getattr(j,'assessment_panel',None)),
                           getattr(j,'marker_binding','NOT_RECHECKED'),stamps=stamps)
        write_once(d/'hosted-assessment.json',assessment)
        try:j._safe(j._emit,'Hosted assessment: '+console(assessment))
        except Exception:pass
    except Exception:
        try:j._safe(j._emit,'Hosted assessment unavailable; original recorder status retained.')
        except Exception:pass
    j.finish_console(rc==0)
    print(json.dumps({k:j.data[k] for k in ('phase','state','transport')},sort_keys=True))
    return rc


if __name__=='__main__':sys.exit(main())
