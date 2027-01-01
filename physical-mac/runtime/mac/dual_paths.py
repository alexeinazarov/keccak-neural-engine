"""Independent, optional diagnostics on ONE hosted CPU control recording.

The original recorder summary, its strict parser, budget and verdict are
unchanged. A bounded sibling receipt contains only fixed states and counts.
No model/accelerator attribution follows from either path or their agreement.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import time
import xml.etree.ElementTree as ET

from witness_v2 import FAMILIES,identities,verify_instances,xml_bind

SCHEMA='keccak-study-native-prediction-interval'
TITLE='Keccak Native Interval Check'
NATIVE_STATES=set('NO_RECEIPT NOT_LISTED AMBIGUOUS_TABLE EXPORT_UNAVAILABLE PROVENANCE_ERROR LAYOUT_UNRECOGNIZED EMPTY FOREIGN_OR_CONFLICT INCOMPLETE DIAGNOSTIC_MATCHED UNBOUND_PROCESS PROVENANCE_OR_DECODE_ERROR'.split())
PREPARE_STATES=set('NON_MAC OPTIONS_UNAVAILABLE TOOL_UNAVAILABLE PACKAGES_UNAVAILABLE SOURCE_UNAVAILABLE BUILD_FAILED NO_PACKAGE BUILT BUILD_TIMEOUT PREFLIGHT_ERROR'.split())
EXPECTED=tuple((i,k) for i in range(32) for k in 'BE')
NATIVE_SECONDS=40
TOC_CAP=8*1024**2
XML_CAP=8*1024**2
TYPED_CAP=64*1024**2
TYPED_ROWS=32768


class LaneError(ValueError):
    def __init__(self,state):
        super().__init__('diagnostic lane unavailable')
        self.state=state


def need(ok):
    if not ok:raise LaneError('INVALID')


def uint(x,maximum=2**64-1):
    return type(x) is int and 0<=x<=maximum


def failure(exc):
    if isinstance(exc,LaneError) and exc.state in {
        'MISSING','EMPTY','TIMEOUT','INVALID','INCOMPLETE','CONFLICT','SCOPE_LIMIT','EXPORT_FAILED','UNAVAILABLE'}:
        return exc.state
    if isinstance(exc,(sp.TimeoutExpired,TimeoutError)):return 'TIMEOUT'
    if isinstance(exc,FileNotFoundError):return 'MISSING'
    if isinstance(exc,(ImportError,PermissionError)):return 'UNAVAILABLE'
    if isinstance(exc,(ValueError,TypeError,KeyError,IndexError,AttributeError,ET.ParseError)):return 'INVALID'
    return 'UNAVAILABLE'


def file_check(path,cap):
    if not path.is_file() or path.is_symlink():raise LaneError('MISSING')
    if path.stat().st_size>cap:raise LaneError('SCOPE_LIMIT')


def toc_info(path,sha,expected=None):
    file_check(path,TOC_CAP)
    stamp=sha(path)
    need(expected is None or stamp==expected)
    root=ET.parse(path).getroot()
    need(root.tag=='trace-toc' and len(root.findall('run'))==len(list(root.iter('run')))==1)
    run=root.find('run')
    need(len(run.findall('data'))==1 and re.fullmatch('[0-9]{1,9}',run.get('number','')))
    ids=identities(root)
    need(0<len(ids)<=512 and sha(path)==stamp)
    return root,ids,stamp


def status_for_exports(tables):
    bad=[t for t in tables if t.get('status') not in ('rows','empty')]
    if not bad:return None
    if any(t.get('tool_state')=='timeout' for t in bad):return 'TIMEOUT'
    if any(t.get('status')=='oversize' for t in bad):return 'SCOPE_LIMIT'
    if any(t.get('status') in ('parse_failed','unrecognized_schema') for t in bad):return 'INVALID'
    if any(t.get('status')=='export_failed' for t in bad):return 'EXPORT_FAILED'
    return 'INCOMPLETE'


def typed_roster(explanation):
    """Project only fixed diagnostic fields. A display/typed agreement is not a trace event ID."""
    result=dict(state='UNAVAILABLE',recognized_tables=0,exact_tables=0,endpoints=0,
                direct_agree_rows=0,reference_assisted_agree_rows=0,
                contradictory_rows=0,unresolved_rows=0)
    if explanation.get('state')=='SCOPE_LIMIT':
        result['state']='SCOPE_LIMIT'
        return result,()
    if explanation.get('state')!='STRUCTURAL_ONLY':
        return result,()
    tables=explanation['tables']
    need(type(tables) is list and len(tables)<=512)
    exact=[];other_own=False;unknown=False;conflict=False;limited=False
    for table in tables:
        rows=table['rows']
        need(uint(rows,TYPED_ROWS))
        own=table.get('row_flags',{}).get('TOKEN',0)
        need(uint(own,rows))
        ref=table.get('reference_decode')
        if type(ref) is not dict:
            unknown|=rows>0
            continue
        result['recognized_tables']+=1
        state=ref.get('state')
        if state in ('UNAVAILABLE','SCOPE_LIMIT'):
            unknown|=rows>0
            limited|=state=='SCOPE_LIMIT'
            continue
        need(state in ('EXACT_64_TYPED_SCALARS_AGREE_ONLY','INCOMPLETE_OR_CONFLICT'))
        for key in ('direct_agree_rows','reference_assisted_agree_rows','contradictory_rows','unresolved_rows'):
            n=ref[key]
            need(uint(n,rows))
            result[key]+=n
        agree=ref['typed_agreement']
        n=agree['rows']
        need(uint(n,rows))
        result['endpoints']+=n
        indirect=ref.get('possible_own_indirect_rows')
        need(uint(indirect,rows))
        conflict|=bool(ref['contradictory_rows'])
        if state!='EXACT_64_TYPED_SCALARS_AGREE_ONLY':
            other_own|=bool(own or n or indirect)
            continue
        # Independently validate the complete sequence, including the row
        # locators, not merely a positive string or a set of reconstructed IDs.
        need(n==64 and type(n) is int and agree['sequence']=='EXPECTED'
             and type(agree.get('per_call')) is list and len(agree['per_call'])==32
             and all(type(pair) is list and len(pair)==2 and all(type(x) is int and x==1 for x in pair)
                     for pair in agree['per_call'])
             and ref['direct_agree_rows']+ref['reference_assisted_agree_rows']==64
             and own==64 and ref['contradictory_rows']==ref['unresolved_rows']==indirect==0
             and ref.get('display_rows')==64 and ref.get('noncanonical_id_occurrences')==0
             and ref.get('shadowed_id_occurrences')==0 and agree.get('row_indices_omitted')==0)
        per=agree['row_indices_per_call']
        need(type(per) is list and len(per)==32)
        locations=[]
        for pair in per:
            need(type(pair) is list and len(pair)==2)
            for x in pair:
                need(type(x) is list and len(x)==1 and uint(x[0],rows) and x[0]>0)
                locations.append(x[0])
        need(all(a<b for a,b in zip(locations,locations[1:])))
        exact.append(table)
    result['exact_tables']=len(exact)
    if conflict or len(exact)>1 or (exact and other_own):
        result['state']='CONFLICT'
    elif len(exact)==1 and not unknown:
        result['state']='EXACT_64_TYPED_SCALARS_AGREE_ONLY'
        return result,EXPECTED
    elif limited:
        result['state']='SCOPE_LIMIT'
    elif result['recognized_tables']:
        result['state']='INCOMPLETE'
    else:
        result['state']='UNAVAILABLE'
    return result,()


def typed_lane(d,idx,receipt,sha,explain):
    if not idx or idx.get('status')!='enumerated':raise LaneError('MISSING')
    root,_,stamp=toc_info(d/'toc.xml',sha,idx['toc_sha256'])
    verify_instances(root,idx['tables'])
    selected=[t for t in idx['tables'] if t['schema'].casefold() in FAMILIES['os']]
    args=[t for t in idx['tables'] if t['schema'].casefold() in FAMILIES['os_args']]
    if not selected:raise LaneError('MISSING')
    status=status_for_exports(selected)
    if status:raise LaneError(status)
    total_bytes=total_rows=0
    for t in selected:
        need(type(t.get('file')) is str and re.fullmatch(r'table-[0-9]+\.xml',t['file']))
        p=d/t['file']
        file_check(p,TYPED_CAP)
        need(uint(t['rows'],TYPED_ROWS))
        total_bytes+=p.stat().st_size;total_rows+=t['rows']
    if total_bytes>TYPED_CAP or total_rows>TYPED_ROWS:raise LaneError('SCOPE_LIMIT')
    xml_bind(d,{'tables':selected},require_selector_echo=True,hosted_toc=root)
    if total_rows==0:raise LaneError('EMPTY')
    result,roster=typed_roster(explain(d,selected,receipt['capture'],root,sha))
    need(sha(d/'toc.xml')==stamp)
    result.update(message_tables=len(selected),argument_tables_not_joined=len(args))
    return result,roster


def checked_package_args(d,args):
    expected=d/'native-interval-preflight'/'prediction.instrdst'
    need(type(args) is list and args==['--package',str(expected),'--instrument',TITLE])
    need((expected.is_dir() or expected.is_file()) and not expected.is_symlink()
         and expected.resolve()==expected and expected.parent.resolve()==expected.parent)
    return list(args)


def invoke_export(invoke,trace,path,log,limit,selector=None):
    if limit<1:raise LaneError('TIMEOUT')
    args=['/usr/bin/xcrun','xctrace','export','--input',str(trace)]
    args+=['--toc'] if selector is None else ['--xpath',selector]
    args+=['--output',str(path)]
    res=invoke(args,log,limit)
    if res.get('reason')=='timeout':raise LaneError('TIMEOUT')
    if type(res.get('exit')) is not int or res['exit']!=0:raise LaneError('EXPORT_FAILED')
    file_check(path,TOC_CAP if selector is None else XML_CAP)
    return res


def native_lane(d,trace,idx,receipt,sha,invoke,summarize,reader):
    """Independent exact schema export; never alter original census or record again."""
    limit=time.monotonic()+NATIVE_SECONDS
    work=d/'native-interval-export';work.mkdir(mode=0o700)
    # Reuse the retained verified table directory when available; otherwise
    # permit ONE independent directory export from the same saved trace.
    retained=False
    try:
        if idx and idx.get('status')=='enumerated':
            _,_,stamp=toc_info(d/'toc.xml',sha,idx['toc_sha256'])
            shutil.copyfile(d/'toc.xml',work/'toc.xml')
            need(sha(work/'toc.xml')==stamp and sha(d/'toc.xml')==stamp)
            retained=True
    except Exception:
        if (work/'toc.xml').exists():(work/'toc.xml').unlink()
    if not retained:
        invoke_export(invoke,trace,work/'toc.xml',work/'toc.log',min(20,limit-time.monotonic()))
    root,ids,stamp=toc_info(work/'toc.xml',sha)
    matches=[(key,v) for key,v in ids.items() if key[1]==SCHEMA]
    if not matches:return dict(state='NOT_LISTED',rows=0,matched=0,pid_bound=0),(),{}
    if len(matches)!=1:return dict(state='AMBIGUOUS_TABLE',rows=0,matched=0,pid_bound=0),(),{}
    (rid,schema,instance),identity=matches[0]
    need(instance==1 and re.fullmatch('[0-9]{1,9}',rid))
    selector=f'/trace-toc/run[@number="{rid}"]/data/table[@schema="{SCHEMA}"]'
    path=work/'table-0.xml'
    res=invoke_export(invoke,trace,path,work/'export.log',min(20,limit-time.monotonic()),selector)
    shape=summarize(path)
    rows=shape['rows']
    need(uint(rows,1024) and shape.get('status')==('rows' if rows else 'empty'))
    table=dict(schema=SCHEMA,run=rid,instance=1,matching_tables=1,**identity,
               xpath=selector,file=path.name,status=shape['status'],rows=rows,
               sha256=sha(path),export={'exit':res['exit']})
    # Explicit selector/row/hash check as well as native parser's own provenance checks.
    xml_bind(work,{'tables':[table]},require_selector_echo=True,hosted_toc=root)
    public,private=reader(work,[table],receipt['capture'],receipt['producer_pid'])
    need(sha(work/'toc.xml')==stamp and sha(path)==table['sha256'])
    state=public.get('state')
    need(type(state) is str and state in NATIVE_STATES)
    result={'state':state}
    for key,cap in (('rows',1024),('matched',32),('pid_bound',32)):
        need(uint(public.get(key),cap))
        result[key]=public[key]
    if state not in ('DIAGNOSTIC_MATCHED','UNBOUND_PROCESS'):
        need(not private)
        return result,(),{}
    need(type(private) is dict and len(private)==32 and all(type(i) is int and 0<=i<32 for i in private)
         and result['rows']==result['matched']==32
         and (result['pid_bound']==32 if state=='DIAGNOSTIC_MATCHED' else result['pid_bound']<32))
    ordered=[]
    for i in range(32):
        pair=private[i]
        need(type(pair) in (tuple,list) and len(pair)==2 and all(uint(x) for x in pair) and pair[0]<pair[1])
        ordered.append(pair)
    need(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])))
    # Never publish interval times, token, process identity or raw rows.
    return result,tuple((i,k) for i in sorted(private) for k in 'BE'),dict(zip(range(32),map(tuple,ordered)))


def compare(typed,tokens,native,native_tokens):
    result=dict(state='NOT_COMPARABLE',basis='ENDPOINT_ROSTER_ONLY',timing_equivalence='NOT_ESTABLISHED')
    if tokens and native_tokens:
        if tokens!=native_tokens:
            result['state']='MISMATCH'
        elif native['state']=='UNBOUND_PROCESS':
            result['state']='ROSTER_MATCH_PROCESS_UNBOUND'
        else:
            result['state']='ROSTER_MATCH_DIAGNOSTIC_ONLY'
    elif typed.get('state')=='CONFLICT' or native.get('state') in ('FOREIGN_OR_CONFLICT','AMBIGUOUS_TABLE','CONFLICT'):
        result['state']='CONFLICT_REPORTED'
    return result


CLOCK_REASONS=set("""NATIVE_ROSTER_MISSING NATIVE_ROSTER_INVALID NATIVE_ORDER_INVALID FILE_MISSING
SCOPE_LIMIT STALE_DIGEST TOC_UNAVAILABLE RECEIPT_UNBOUND SINGLE_RUN_UNPROVEN TOC_IDENTITY_INVALID
OS_TABLES_INCOMPLETE FILE_UNBOUND ROW_COUNT_INVALID XML_BIND_INVALID TYPED_UNAVAILABLE
TYPED_ROSTER_INVALID TYPED_LOCATORS_INVALID TYPED_CONFLICT_OR_UNAVAILABLE TIME_TAG_UNSUPPORTED
TIME_REFERENCE_UNSUPPORTED TIME_SHAPE_UNSUPPORTED TIME_ID_UNSUPPORTED TIME_TEXT_INVALID TIME_LAYOUT_CHANGED
TIME_COLUMN_AMBIGUOUS TIME_TYPE_UNPROVEN TIME_ROW_LAYOUT_INVALID TIME_ROW_COUNT_CHANGED TIME_ORDER_INVALID
XML_MALFORMED COMPARISON_UNAVAILABLE""".split())


def clock_projection(value):
    fixed=dict(basis='RAW_NUMERIC_SAME_TRACE_PROJECTIONS_ONLY',unit_equivalence='NOT_ESTABLISHED',
               epoch_equivalence='NOT_ESTABLISHED',native_provenance='CALLER_BOUND_ROSTER',
               placement='UNRESOLVED',request_device_link='UNVERIFIED',event_loss='UNKNOWN')
    need(type(value) is dict and all(value.get(k)==v for k,v in fixed.items()))
    state=value.get('state')
    need(state in ('NOT_COMPARABLE','RAW_NUMERIC_EQUALITY','RAW_NUMERIC_MISMATCH'))
    result=dict(fixed,state=state,compared_calls=value.get('compared_calls'))
    need(type(result['compared_calls']) is int)
    if state=='NOT_COMPARABLE':
        reason=value.get('reason')
        need(result['compared_calls']==0 and type(reason) is str and reason in CLOCK_REASONS)
        return dict(result,reason=reason)
    need(result['compared_calls']==32 and value.get('single_run_checked') is True)
    for k in ('equal_start_values','equal_end_values','equal_interval_pairs','mismatched_interval_pairs'):
        need(uint(value.get(k),32))
        result[k]=value[k]
    a,b,p=(result[k] for k in ('equal_start_values','equal_end_values','equal_interval_pairs'))
    need(max(0,a+b-32)<=p<=min(a,b) and result['mismatched_interval_pairs']==32-p
         and (state=='RAW_NUMERIC_EQUALITY')==(p==32))
    return dict(result,single_run_checked=True)


class DualPaths:
    def __init__(self,d,path,j,sha,invoke,summarize,source=None,kit=None):
        self.d,self.path,self.j,self.sha,self.invoke,self.summarize=d,path,j,sha,invoke,summarize
        self.source,self.kit=source,kit
        self.data=dict(schema='hosted-dual-path/1',scope='SAME_HOSTED_CPU_CONTROL_CAPTURE',
            recording='PENDING',record_attempts=0,placement='UNRESOLVED',event_loss='UNKNOWN',
            request_device_link='UNVERIFIED',typed={'state':'PENDING'},
            native={'prepare':'PENDING','state':'PENDING'},
            comparison=compare({},(),{},()),interval_clock={'state':'NOT_COMPARABLE'})
        self.native_module=None
        self.enabled=False
        self._own_file=False
        self._flush()

    def _log(self,text):
        # Caller only supplies fixed wording and bounded state/count fields.
        try:
            self.j._safe(self.j._emit,text)
        except Exception:
            pass

    def _flush(self):
        try:
            if self.path.is_symlink() or (self.path.exists() and not self._own_file):return
            temp=self.path.with_suffix('.next')
            with temp.open('x') as out:
                json.dump(self.data,out,sort_keys=True,allow_nan=False)
                out.flush();os.fsync(out.fileno())
            os.replace(temp,self.path)
            self._own_file=True
        except Exception:
            self._log('Optional dual-path aggregate unavailable; strict receipt unchanged.')

    def _bound_source(self,*names):
        if self.source is None or self.kit is None:return # isolated test doubles
        for name in names:
            a,b=self.source/name,self.kit/name
            if (not a.is_file() or not b.is_file() or a.is_symlink() or b.is_symlink()
                    or self.sha(a)!=self.sha(b)):
                raise LaneError('UNAVAILABLE')

    def prepare(self,usage):
        self._log('Native interval package: optional local preflight; original template unchanged on failure.')
        args=[]
        state='PREFLIGHT_ERROR'
        try:
            self._bound_source('native_intervals.py','native_prediction.instrpkg')
            import native_intervals as native
            need(native.SCHEMA==SCHEMA and native.TITLE==TITLE)
            built=native.prepare(self.d,usage)
            state=built.get('state')
            need(type(state) is str and state in PREPARE_STATES)
            if state=='BUILD_FAILED':
                for key,cap,lo in (('exit_code',255,-255),('line',10000,1),('column',10000,1)):
                    value=built.get(key)
                    if type(value) is int and lo<=value<=cap:
                        self.data['native']['prepare_'+key]=value
            if state=='BUILT':
                args=checked_package_args(self.d,built.get('record_args'))
                self.native_module=native
                self.enabled=True
            else:
                need(built.get('record_args')==[])
        except Exception as e:
            state='BUILD_TIMEOUT' if failure(e)=='TIMEOUT' else 'SOURCE_UNAVAILABLE' if isinstance(e,(ImportError,LaneError)) and failure(e)=='UNAVAILABLE' else 'PREFLIGHT_ERROR'
            self.enabled=False
            args=[]
        self.data['native']['prepare']=state
        self._log(f'Native interval preflight: {state}; '+('requested for the single recording.' if args else 'not requested.'))
        self._flush()
        return args

    def finish(self,trace,record,attempts,receipt,idx,*,interrupted=False):
        self.data['record_attempts']=attempts if uint(attempts,1) else 0
        # No diagnostic export from a failed, timed-out, interrupted, or
        # unverified recording. Never retry recording with another template.
        if interrupted:
            disposition='INTERRUPTED'
        elif attempts!=1 or not record:
            disposition='NOT_RECORDED'
        elif record.get('reason')=='timeout':
            disposition='TIMEOUT'
        elif type(record.get('exit')) is not int or record['exit']!=0:
            disposition='RECORD_FAILED'
        elif not trace.is_dir() or trace.is_symlink():
            disposition='NO_TRACE'
        elif not receipt or type(receipt.get('producer_pid')) is not int or receipt['producer_pid']<=0:
            disposition='NO_VERIFIED_RECEIPT'
        else:
            disposition='ONE_SAVED_TRACE'
        self.data['recording']=disposition
        if disposition!='ONE_SAVED_TRACE':
            self.data['typed']['state']=disposition
            self.data['native']['state']=disposition if self.enabled else 'NOT_REQUESTED'
            self._log(f'Dual-path diagnostics: {disposition}; no additional recording.')
            self._flush()
            return
        self._log('Typed XML reader: independent message-projection check on the saved trace.')
        typed_tokens=native_tokens=()
        private_roster={}
        try:
            self._bound_source('marker_explain.py','message_refs.py')
            from marker_explain import explain
            typed,typed_tokens=typed_lane(self.d,idx,receipt,self.sha,explain)
        except Exception as e:
            typed={'state':failure(e)}
        self.data['typed']=typed
        self._log(f'Typed XML reader: {typed["state"]}.')
        self._flush()
        prepare=self.data['native']['prepare']
        if self.enabled:
            self._log(f'Native interval reader: independent export from the same trace, bounded to {NATIVE_SECONDS}s.')
            try:
                native,native_tokens,private_roster=native_lane(self.d,trace,idx,receipt,self.sha,self.invoke,self.summarize,
                                                  self.native_module.read_intervals)
            except Exception as e:
                native={'state':failure(e)}
        else:
            native={'state':'NOT_REQUESTED'}
        self.data['native']=dict(native,prepare=prepare,**{
            k:v for k,v in self.data['native'].items() if k in
            ('prepare_exit_code','prepare_line','prepare_column')})
        self._log(f'Native interval reader: {native["state"]}.')
        self.data['comparison']=compare(typed,typed_tokens,native,native_tokens)
        if typed_tokens==native_tokens==EXPECTED and private_roster:
            self._log('Interval clock cross-check: comparing raw diagnostic interval values only.')
            try:
                self._bound_source('interval_clock_check.py')
                from interval_clock_check import compare_intervals
                value=compare_intervals(self.d,idx,receipt,self.sha,private_roster)
                self.data['interval_clock']=clock_projection(value)
            except Exception as e:
                self.data['interval_clock']={'state':failure(e)}
            self._log(f'Interval clock cross-check: {self.data["interval_clock"]["state"]}.')
        self._log(f'Dual-path comparison: {self.data["comparison"]["state"]}; no timing-equivalence or device claim.')
        self._flush()
        if self._own_file:self._log('Optional receipt is dual-path-diagnostics.json in the compatibility artifact.')
