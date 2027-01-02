"""Private PID-control log analysis (diagnostic only).

Inspired by Yao Xu, llms-on-apple-neural-engine, revision
2d766f50f39dbfa58581bb5328318e04c7572bbe, historical G8 importer.
Independent implementation; no borrowed external code.
"""
import argparse
import base64
import calendar
from collections import Counter
import datetime as dt
import json
import math
from pathlib import Path
import re
import sys

from pid_clock_geometry import inspect as inspect_clock_series

MAX_RAW=16*1024*1024
MAX_ROWS=32768
MAX_CAPTURE=32*1024*1024
FIXED=100000
UNKNOWN='UNKNOWN'
KEYS=('processID','machTimestamp','timestamp','eventMessage','messageType','eventType',
      'subsystem','category','processImagePath','senderImagePath','threadID','activityIdentifier')
IDENTITIES=('processID','subsystem','category','processImagePath','senderImagePath',
            'threadID','activityIdentifier')
STATUS=re.compile(r'(?<![A-Za-z0-9_])ANEProgramProcessRequestDirect\(\) status=(0x[0-9a-fA-F]+)(?![A-Za-z0-9_])')
STAMP=re.compile(r'(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})\.(\d{1,9})(Z|[+-]\d{2}:?\d{2})')
FAIL_HINTS=re.compile(r'\b(?:fail(?:ed|ure|ures|ing|s)?|fall(?:ing)?[ -]+back|fallback|error(?:s)?|redact(?:ed|ion))\b',re.IGNORECASE)

def need(ok):
    if not ok:raise ValueError('invalid calibration input')

def uint(v):
    return type(v) is int and 0<=v<2**64

def floor(t,n,d):
    return t*n//d

def ceil(t,n,d):
    return -((-t*n)//d)

def intersect(bands):
    return max(a for a,b in bands),min(b for a,b in bands)

def kind(v):
    return {str:'STRING',int:'INTEGER',bool:'BOOLEAN',float:'FLOAT',list:'ARRAY',
            dict:'OBJECT',type(None):'NULL'}.get(type(v),'OTHER')

def timestamp(text):
    # No float epoch conversion; explicit timezone and decimal precision.
    m=STAMP.fullmatch(text) if isinstance(text,str) else None
    if not m:raise ValueError('timestamp')
    day,clock,fraction,zone=m.groups()
    zone='+0000' if zone=='Z' else zone.replace(':','')
    t=dt.datetime.strptime(day+' '+clock+' '+zone,'%Y-%m-%d %H:%M:%S %z')
    seconds=calendar.timegm(t.utctimetuple())
    quantum=10**(9-len(fraction))
    val=seconds*10**9+int(fraction)*quantum
    # Symmetric one-unit rounding guard; formatting contract is not proven.
    return val-(quantum-1),val+(quantum-1)

def unique_pairs(xs):
    out={}
    for k,v in xs:
        if k in out:raise ValueError('duplicate key')
        out[k]=v
    return out

def bad_constant(x):raise ValueError('nonfinite')

def finite_float(x):
    value=float(x)
    if not math.isfinite(value):raise ValueError('nonfinite')
    return value

def parse_lines(capture):
    data=capture.get('raw_log_base64')
    need(type(data) is str and len(data)<=4*((MAX_RAW+2)//3))
    raw=base64.b64decode(data,validate=True)
    need(len(raw)<=MAX_RAW)
    lines=raw.splitlines();need(len(lines)<=MAX_ROWS)
    rows=[];malformed=blank=0
    for line in lines:
        if not line.strip():blank+=1;continue
        try:
            row=json.loads(line,object_pairs_hook=unique_pairs,parse_constant=bad_constant,parse_float=finite_float)
            if type(row) is not dict:raise ValueError('not object')
            rows.append(row)
        except (ValueError,TypeError,UnicodeError,RecursionError):malformed+=1
    return rows,dict(raw_lines=len(lines),decoded_objects=len(rows),
                     malformed_lines=malformed,blank_lines=blank,unterminated_final_line=bool(raw and not raw.endswith(b'\n')))

def inventory(rows,base,capture):
    # All retained decoded rows, BEFORE PID or request-keyword selection.
    # Unknown key names and raw emitter values never escape.
    types={k:Counter() for k in (*KEYS,'OTHER_KEY')}
    ids={k:set() for k in IDENTITIES}
    unknown_keys=set()
    for row in rows:
        for k,v in row.items():
            bucket=k if k in KEYS else 'OTHER_KEY'
            types[bucket][kind(v)]+=1
            if k not in KEYS:unknown_keys.add(k)
            if k in ids and type(v) in (str,int):ids[k].add(v)
    collector={}
    for k in ('rejected_log_lines','foreign_log_lines','malformed_log_lines','truncated_log_bytes','non_event_log_lines'):
        v=capture.get(k)
        collector[k]=v if uint(v) else None
    return dict(base,scope='ALL_RETAINED_ROWS_BEFORE_CLASSIFICATION',
                collector_exclusions=collector,key_type_counts={k:dict(v) for k,v in types.items()},
                distinct_unknown_keys=len(unknown_keys),distinct_identity_values={k:len(v) for k,v in ids.items()})

def wall_calibration(raw,numer,denom,resolution):
    """No clock fit or event tolerance adjustment from log observations.

    Apple Libc 71bbe350ab79eef58113991d817ccc6165061a64 gen/clock_gettime.c:
    realtime delegates to gettimeofday; clock_getres reports one microsecond.
    Apple XNU f6217f891ac0bb64f3d375211650a4c1ff8ca1ea osfmk/kern/clock.c:
    integer conversion to microseconds. This is a scoped truncation hypothesis,
    not a calibrated guarantee for every Darwin build or wall timestamp.
    """
    before=[a for a in raw if a['phase']=='before'];after=[a for a in raw if a['phase']=='after']
    def ordered(seq,strict):
        return all(a['wall_ns']<b['wall_ns'] if strict else a['wall_ns']<=b['wall_ns']
                   for a,b in zip(seq,seq[1:]))
    def geometry(seq, q, strict):
        # Original exact wall-value arithmetic (q=1) retained unchanged.
        # With the explicit microsecond hypothesis, wall_ns is the lower
        # edge of a truncated value [w,w+999]. Absolute endpoints are converted
        # outward; one extra upper-end tick allows for the integer tick bin
        # containing the final absolute read (lower edge needs no extra tick).
        bands=[(a['wall_ns']-ceil(a['absolute_after']+(q==1000),numer,denom),
                a['wall_ns']+(q-1)-floor(a['absolute_before'],numer,denom)) for a in seq]
        lo,hi=intersect(bands)
        if not ordered(seq,strict):
            return dict(state='WALL_ORDER_CONFLICT',width_ns=max(0,hi-lo),separation_ns=max(0,lo-hi)),None
        return dict(state='FEASIBLE' if lo<=hi else 'DISJOINT',
                    width_ns=max(0,hi-lo),separation_ns=max(0,lo-hi)),(lo,hi)
    def summary(q,strict):
        b,bi=geometry(before,q,strict);a,ai=geometry(after,q,strict);c,ci=geometry(raw,q,strict)
        direction='UNRESOLVED'
        if bi is not None and ai is not None and bi[0]<=bi[1] and ai[0]<=ai[1]:
            direction='BEFORE_BELOW_AFTER' if bi[1]<ai[0] else 'AFTER_BELOW_BEFORE' if ai[1]<bi[0] else 'OVERLAP'
        return dict(before=b,after=a,combined=c,phase_separation_direction=direction),ci
    original,orig_bounds=summary(1,True)
    correction=None;corrected_bounds=None
    if resolution is None:state='MISSING'
    elif type(resolution) is not int or resolution<=0:state='INVALID'
    elif resolution not in (1,1000):state='UNSUPPORTED'
    elif resolution==1:state='VALID_1NS'
    elif len(before)!=4 or len(after)!=4:state='ANCHOR_COUNT_MISMATCH'
    elif any(a['wall_ns']%1000 for a in raw):state='ANCHOR_GRID_MISMATCH'
    else:
        state='VALID_1US';correction,corrected_bounds=summary(1000,False)
    model='ORIGINAL_ZERO_PAD' if state=='VALID_1NS' else 'MICROSECOND_TRUNCATION_HYPOTHESIS' if state=='VALID_1US' else 'NONE'
    selected=orig_bounds if model=='ORIGINAL_ZERO_PAD' else corrected_bounds if model=='MICROSECOND_TRUNCATION_HYPOTHESIS' else None
    return dict(resolution_state=state,wall_resolution_ns=resolution if type(resolution) is int and resolution in (1,1000) else None,
                selected_model=model,before_anchors=len(before),after_anchors=len(after),
                elapsed_ns=ceil(raw[-1]['absolute_after']-raw[0]['absolute_before'],numer,denom),
                original=original,corrected=correction),orig_bounds,selected

def clocks(capture):
    numer,denom=capture['timebase_numer'],capture['timebase_denom']
    need(uint(numer) and uint(denom) and 0<numer<2**32 and 0<denom<2**32)
    raw=capture['anchors'];need(type(raw) is list and 2<=len(raw)<=64)
    phases=[x['phase'] for x in raw]
    need(set(phases)=={'before','after'} and phases==sorted(phases,key=lambda p:0 if p=='before' else 1))
    cb=[];previous=-1;pc=-1
    for a in raw:
        lo,c,hi,w=(a[k] for k in ('absolute_before','continuous','absolute_after','wall_ns'))
        need(all(uint(x) for x in (lo,c,hi,w)) and previous<=lo<=hi and pc<c)
        previous,pc=hi,c
        cb.append((c-hi,c-lo))
    clo,chi=intersect(cb)
    calibration,original_wall,selected_wall=wall_calibration(raw,numer,denom,capture.get('wall_resolution_ns'))
    calls=capture['calls'];need(type(calls) is list and len(calls)==6)
    wins=[];cont=[];previous=-1;pc=-1
    for i,c in enumerate(calls):
        need(type(c['index']) is int and c['index']==i and c['exact'] is True)
        a,b,x,y=(c[k] for k in ('start_absolute','end_absolute','start_continuous','end_continuous'))
        need(all(uint(v) for v in (a,b,x,y)) and previous<=a<b and pc<=x<y)
        # Capture supplies optional converted endpoints; independently check.
        aa,bb=floor(a,numer,denom),floor(b,numer,denom)
        need(aa<bb and ('start_ns' not in c or type(c['start_ns']) is int and c['start_ns']==aa)
             and ('end_ns' not in c or type(c['end_ns']) is int and c['end_ns']==bb))
        wins.append((aa,bb));cont.append((x,y));previous,pc=b,y
    before=[a for a in raw if a['phase']=='before'];after=[a for a in raw if a['phase']=='after']
    need(before[-1]['absolute_after']<=calls[0]['start_absolute']
         and calls[-1]['end_absolute']<=after[0]['absolute_before']
         and before[-1]['continuous']<cont[0][0] and cont[-1][1]<after[0]['continuous'])
    # Distinct diagnostic clock families, not independent sensors. A changed
    # wall clock need not invalidate the continuous bridge or vice versa.
    call_low=max(c['end_continuous']-c['end_absolute'] for c in calls)
    call_high=min(c['start_continuous']-c['start_absolute'] for c in calls)
    cw=ceil(chi-clo,numer,denom) if max(clo,call_low)<=min(chi,call_high) else None
    def mach(row):
        t=row.get('machTimestamp');need(uint(t) and t>=chi)
        return floor(t-chi,numer,denom),ceil(t-clo,numer,denom)
    def wall(bounds):
        if bounds is None or bounds[0]>bounds[1]:return None,None
        wlo,whi=bounds
        def convert(row):
            a,b=timestamp(row.get('timestamp'))
            return a-whi,b-wlo
        return convert,whi-wlo
    return wins,dict(mach=(mach,cw),wall=wall(selected_wall)),calibration,wall(original_wall)


def match(interval,wins,padding):
    lo,hi=interval
    need(type(lo) is type(hi) is int and 0<=lo<=hi)
    possible=[i for i,(a,b) in enumerate(wins) if lo<=b+padding and hi>=a-padding]
    if len(possible)>1:return 'AMBIGUOUS',None
    if not possible:return 'OUTSIDE',None
    i=possible[0];a,b=wins[i]
    if lo<a-padding or hi>=b+padding:return 'PARTIAL',None
    return 'UNIQUE',i

def readiness(rows,pid,nonce):
    if not isinstance(nonce,str) or not re.fullmatch(r'[0-9a-f]{32}',nonce):
        return dict(state='INVALID_EXPECTED_NONCE',matched_rows=0,conflicting_rows=0)
    matched=conflicting=0
    expected='pid-control-ready '+nonce
    for row in rows:
        if row.get('subsystem')!='org.keccak.study.pid-control' or row.get('category')!='Readiness':
            continue
        if type(row.get('processID')) is int and row['processID']==pid and row.get('eventMessage')==expected:
            matched+=1
        else:conflicting+=1
    return dict(state='RECHECKED' if matched and not conflicting else 'CONFLICT' if conflicting else 'MISSING',
                matched_rows=matched,conflicting_rows=conflicting)

def status(row):
    m=row.get('eventMessage')
    if not isinstance(m,str):return 'MALFORMED_MESSAGE'
    if row.get('subsystem')=='org.keccak.study.pid-control' and row.get('category')=='Readiness':
        return 'READINESS_SENTINEL' if re.fullmatch(r'pid-control-ready [0-9a-f]{32}',m) else 'MALFORMED_SENTINEL'
    redacted=bool(re.search(r'<(?:private|redacted)>',m,re.IGNORECASE))
    failed=bool(FAIL_HINTS.search(m))
    codes=STATUS.findall(m)
    if len(codes)>1 or m.count('ANEProgramProcessRequestDirect()')>1:return 'AMBIGUOUS_STATUS'
    if codes:
        if len(codes[0])>18:return 'MALFORMED_STATUS'
        if int(codes[0],16)!=0:return 'STATUS_NONZERO_CANDIDATE'
        if failed or redacted:return 'CONFLICTING_ZERO_STATUS_TEXT'
        return 'STATUS_ZERO_CANDIDATE'
    if 'ANEProgramProcessRequestDirect()' in m:return 'MALFORMED_STATUS'
    if redacted:return 'REDACTED_HINT'
    if failed:return 'FAILURE_HINT'
    return 'OTHER'

def classify(rows,pid):
    counts=Counter();target=[]
    for row in rows:
        p=row.get('processID')
        if type(p) is not int or p<=0 or p>=2**31:
            counts['PID_MALFORMED']+=1;continue
        if p!=pid:
            counts['PID_FOREIGN']+=1;continue
        typ=status(row);counts[typ]+=1
        if typ=='STATUS_ZERO_CANDIDATE':
            # Detect duplicate selected row signature, even if irrelevant
            # metadata fields differ. No deduplication into a success.
            ident=json.dumps([row.get(k) for k in ('processID','machTimestamp','timestamp','eventMessage')],
                             sort_keys=True,separators=(',',':'),allow_nan=False)
            target.append((ident,row))
    n=Counter(k for k,r in target)
    dup=sum(n[k] for k in n if n[k]>1)
    return counts,[r for k,r in target if n[k]==1],dict(duplicate_signature_groups=sum(v>1 for v in n.values()),
                                                        rows_in_duplicate_groups=dup)

_SAME_WIDTH=object()
def map_rows(rows,wins,mapping,width,policy,guard_width=_SAME_WIDTH):
    if width is None:return dict(state='CLOCK_DISCONTINUITY'),None
    counts=[0]*len(wins);out=Counter();private=[]
    original_guard=guard_width is not _SAME_WIDTH
    if not original_guard:guard_width=width
    if policy=='MEASURED' and guard_width is None:return dict(state='ORIGINAL_GUARD_UNAVAILABLE'),None
    if policy=='MEASURED' and guard_width>FIXED:return dict(state='MEASURED_UNCERTAINTY_OVER_CAP'),None
    pad=0 if policy=='ZERO' else FIXED if policy=='XU_FIXED' else guard_width+1
    if policy=='MEASURED' and pad>FIXED:return dict(state='MEASURED_UNCERTAINTY_OVER_CAP'),None
    for row in rows:
        try:
            interval=mapping(row)
            # Window is already interval-valued; the measured guard is a
            # separately labelled sensitivity run, not extra clock precision.
            ans,i=match(interval,wins,pad)
        except (ValueError,OverflowError,TypeError):ans,i='MALFORMED_CLOCK',None
        out[ans]+=1;private.append((ans,i))
        if i is not None:counts[i]+=1
    return dict(state='DESCRIPTIVE_ONLY',guard_ns=pad,guard_basis=(('ORIGINAL_WIDTH_SENSITIVITY_ONLY' if original_guard else 'MEASURED_WIDTH_SENSITIVITY_ONLY') if policy=='MEASURED' else 'XU_100US_GUARD_SENSITIVITY_ONLY' if policy=='XU_FIXED' else 'UNCERTAINTY_INTERVAL_NO_EXTRA_GUARD'),events=dict(out),call_count=len(wins),
                missing_calls=sum(c==0 for c in counts),single_calls=sum(c==1 for c in counts),
                multiple_calls=sum(c>1 for c in counts),unique_assignments=sum(counts)),private

def analyze(capture):
    base=dict(schema='pid-log-analysis/1',scope='PROCESS_LIMITED_DIAGNOSTIC_ONLY',placement='UNRESOLVED',
              hardware_request_link='UNVERIFIED',emitter='UNVERIFIED',status_interpretation='LITERAL_SUBSTRING_CANDIDATE_ONLY',log_loss=UNKNOWN)
    stage='ENVELOPE'
    try:
        need(type(capture) is dict and capture.get('schema')=='pid-control-capture/1')
        pid=capture['pid'];need(type(pid) is int and 0<pid<2**31)
        stage='INVENTORY'
        rows,counts=parse_lines(capture);base['inventory']=inventory(rows,counts,capture)
        base['capture_complete']=(capture.get('capture_state')=='COMPLETE'
            and all(capture.get(k) is True for k in ('logger_started','sentinel_seen','logger_stopped_before_child_exit','capture_complete'))
            and capture.get('forced_kill',False) is False
            and not counts['malformed_lines'] and not counts['unterminated_final_line']
            and all(capture.get(k)==0 and type(capture.get(k)) is int for k in
                    ('rejected_log_lines','foreign_log_lines','malformed_log_lines','truncated_log_bytes')))
        stage='READINESS'
        base['readiness']=readiness(rows,pid,capture.get('readiness_nonce'))
        if base['readiness']['state']!='RECHECKED':
            base.update(capture_complete=False,observed_coverage=False,state='UNAVAILABLE',stage=stage)
            return base
        stage='CLASSIFICATION'
        status_counts,target,dup=classify(rows,pid);base.update(status_counts=dict(status_counts),duplicates=dup)
        if status_counts['PID_FOREIGN'] or status_counts['PID_MALFORMED']:base['capture_complete']=False
        observed=sum(n for k,n in status_counts.items() if k not in ('PID_FOREIGN','PID_MALFORMED','READINESS_SENTINEL','MALFORMED_SENTINEL','MALFORMED_MESSAGE','MALFORMED_STATUS','AMBIGUOUS_STATUS','REDACTED_HINT'))
        base['observed_nonreadiness_message_rows']=observed
        base['observed_coverage_scope']='NONREADINESS_MESSAGE_OBSERVATION_ONLY'
        base['observed_coverage']=bool(observed) and not counts['blank_lines'] and not counts['malformed_lines']
        if not rows or counts['blank_lines'] or status_counts['MALFORMED_SENTINEL']:base['capture_complete']=False
        stage='CLOCKS'
        base['clock_series']=inspect_clock_series(capture)
        wins,mappings,wall_meta,original_wall=clocks(capture)
        base['wall_calibration']=wall_meta
        wall_meta['original_policies']={p:map_rows(target,wins,*original_wall,p)[0] for p in ('ZERO','XU_FIXED','MEASURED')}
        base['mappings']={};private={}
        for name,(mapping,width) in mappings.items():
            policies={};private[name]={}
            for p in ('ZERO','XU_FIXED','MEASURED'):
                guard=(original_wall[1] if name=='wall' and wall_meta['selected_model']=='MICROSECOND_TRUNCATION_HYPOTHESIS' else _SAME_WIDTH)
                policies[p],private[name][p]=map_rows(target,wins,mapping,width,p,guard)
                if name=='wall' and wall_meta['selected_model']=='NONE':
                    policies[p]={'state':'CLOCK_RESOLUTION_UNQUALIFIED'}
            base['mappings'][name]=dict(measured_width_ns=width,clock_semantics='HYPOTHETICAL_NOT_ESTABLISHED',policies=policies)
        base['cross_clock']={}
        for p in ('ZERO','XU_FIXED','MEASURED'):
            m,w=private['mach'][p],private['wall'][p]
            if m is None or w is None:
                base['cross_clock'][p]=dict(state='NOT_COMPARABLE');continue
            outcomes=Counter()
            for a,b in zip(m,w,strict=True):
                if a[0]==b[0]=='UNIQUE':
                    key='SAME_CALL' if a[1]==b[1] else 'DIFFERENT_CALL'
                elif a[0]==b[0]:key='SAME_NONUNIQUE_CLASS'
                elif a[0]=='UNIQUE':key='MACH_ONLY_UNIQUE'
                elif b[0]=='UNIQUE':key='WALL_ONLY_UNIQUE'
                else:key='DIFFERENT_NONUNIQUE_CLASSES'
                outcomes[key]+=1
            base['cross_clock'][p]=dict(state='ROW_LEVEL_COUNTS_ONLY',events=len(m),outcomes=dict(outcomes))
        base['clock_comparability_basis']='HYPOTHETICAL_NUMERIC_MAPPINGS_ONLY'
        base['clock_comparability']='BOTH' if all(width is not None for mapping,width in mappings.values()) else 'PARTIAL_OR_UNAVAILABLE'
        base['state']='DESCRIPTIVE_ONLY' if base['capture_complete'] else 'INCOMPLETE_DIAGNOSTIC_ONLY'
        return base
    except Exception:
        return dict(base,state='UNAVAILABLE',stage=stage)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('capture',help='private JSON path, or - for bounded stdin replay')
    a=p.parse_args()
    try:
        if a.capture=='-':
            raw=sys.stdin.buffer.read(MAX_CAPTURE+1)
        else:
            with Path(a.capture).open('rb') as f:raw=f.read(MAX_CAPTURE+1)
        need(len(raw)<=MAX_CAPTURE)
        captured=json.loads(raw,object_pairs_hook=unique_pairs,parse_constant=bad_constant,parse_float=finite_float)
        output=analyze(captured)
    except Exception:output=dict(schema='pid-log-analysis/1',state='UNAVAILABLE',stage='INPUT_FILE',placement='UNRESOLVED')
    print(json.dumps(output,sort_keys=True,indent=2))
    return 0 if output['state']!='UNAVAILABLE' else 2

if __name__=='__main__':sys.exit(main())
