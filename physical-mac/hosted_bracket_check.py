"""Hosted-only post-verdict geometric consistency, not a clock calibration.

Only an equal-unit hypothesis is tested. Closed bounds reflect finite timer
resolution; each call and its trace interval must have positive duration.
No raw endpoints, offsets, identifiers, paths, or exception messages escape.
"""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

SCHEMA='hosted-bracket-check/1'
BASIS='HYPOTHETICAL_EQUAL_RAW_UNIT_ADDITIVE_OFFSET_ONLY'

def result(state):
    return dict(schema=SCHEMA,state=state,basis=BASIS,unit_equivalence='NOT_ESTABLISHED',
                epoch_equivalence='NOT_ESTABLISHED',event_loss='UNKNOWN',placement='UNRESOLVED',
                request_device_link='UNVERIFIED')

def need(ok):
    if not ok:raise ValueError('invalid bracket inputs')

def scalar(x):
    return type(x) is int and 0<=x<2**64

def intersection(bands):
    return max(a for a,b in bands),min(b for a,b in bands)

def geometry(bands):
    lo,hi=intersection(bands)
    return dict(endpoints=len(bands),feasible=lo<=hi,width=max(0,hi-lo),
                mismatch=max(0,lo-hi))

def calculate(rows,roster):
    """Pure numeric calculation, only called after independent qualification."""
    need(type(rows) is list and len(rows)==32 and type(roster) is dict
         and len(roster)==32 and all(type(i) is int and 0<=i<32 for i in roster))
    bands=[];previous_host=previous_trace=None
    for i,c in enumerate(rows):
        need(type(c) is dict and type(c.get('iteration')) is int and c['iteration']==i
             and c.get('exact') is True and c.get('enabled') is c.get('enabled_end') is True)
        a,s,e,b=(c[k] for k in ('outer_begin','start_ns','end_ns','outer_end'))
        pair=roster[i]
        need(type(pair) in (tuple,list) and len(pair)==2)
        x,y=pair
        need(all(scalar(v) for v in (a,s,e,b,x,y)) and a<=s<e<=b and x<y
             and (previous_host is None or previous_host<=a)
             and (previous_trace is None or previous_trace<=x))
        previous_host,previous_trace=b,y
        bands.extend(((a-x,s-x),(e-y,b-y)))
    g=geometry(bands)
    train,hold=bands[:32],bands[32:]
    tl,th=intersection(train);hl,hh=intersection(hold)
    # First 16 calls vs final 16. No fitting of a point estimate or optimization
    # to holdout. The held-out overlap is the portion of the training interval
    # still compatible with every holdout bracket.
    joint=tl<=th and hl<=hh and max(tl,hl)<=min(th,hh)
    widths=[b-a for a,b in bands]
    # Explanations only. No observation is actually removed or widened.
    # An offset range surviving all held-out data is stronger than one survivor.
    full_holdout=(hl<=tl<=th<=hh) if tl<=th else None
    gap=g['mismatch']
    one_call=None
    if gap:
        one_call=sum(geometry(bands[:i]+bands[i+2:])['feasible'] for i in range(0,64,2))
    return dict(result('FEASIBLE' if g['feasible'] else 'INFEASIBLE'),
                calls=32,all_endpoints=g,train=geometry(train),holdout=geometry(hold),
                begin=geometry(bands[::2]),end=geometry(bands[1::2]),
                all_train_offsets_survive_holdout=full_holdout,
                single_call_removals_restoring_fit=one_call,
                minimum_symmetric_integer_pad=(gap+1)//2,
                train_holdout_intersection=joint,
                train_holdout_mismatch=(max(0,max(tl,hl)-min(th,hh))
                                        if tl<=th and hl<=hh else None),
                endpoint_bracket_min=min(widths),endpoint_bracket_max=max(widths))

def inspect(context,recheck,sha):
    """Post-handoff only. The callback repeats the existing input proof.
    No secondary capability, no capture, no new export or marker qualification.
    """
    stage='CONTEXT'
    try:
        dual,d,index,receipt=context
        d=Path(d)
        stage='INPUT_RECHECK'
        need(recheck()=='RECHECKED')
        stage='QUALIFICATION'
        need(dual.data['recording']=='ONE_SAVED_TRACE'
             and dual.data['projection_metadata']['state']=='MATCHED'
             and dual.data['interval_clock']['state']=='RAW_NUMERIC_EQUALITY'
             and dual.data['interval_clock']['compared_calls']==32)
        stage='SOURCE_BIND'
        dual._bound_source('native_intervals.py','interval_clock_check.py',
                           'marker_explain.py','message_refs.py','native_interval_join.py')
        from native_intervals import SCHEMA as CUSTOM,read_intervals,MAX_XML
        from witness_v2 import xml_bind
        from interval_clock_check import compare_intervals
        from dual_paths import clock_projection
        from native_interval_join import digest
        from hosted_timeout import check_endpoint_identity
        from eligibility import anchors
        stage='NATIVE_BIND'
        proof=dual.native_proof
        need(type(proof) is dict and set(proof)=={'toc_sha256','xml_sha256'}
             and proof['toc_sha256']==index['toc_sha256'])
        matches=[dict(t) for t in index['tables'] if t['schema']==CUSTOM]
        need(len(matches)==1)
        t=matches[0]
        work=d/'native-interval-export';ntoc=work/'toc.xml';nxml=work/'table-0.xml'
        need(work.is_dir() and not work.is_symlink() and t['instance']==t['matching_tables']==1
             and re.fullmatch('[0-9]{1,9}',t['run']))
        def check_native():
            digest(ntoc,proof['toc_sha256'],sha,MAX_XML)
            digest(nxml,proof['xml_sha256'],sha,MAX_XML)
        check_native()
        t.update(xpath=f'/trace-toc/run[@number="{t["run"]}"]/data/table[@schema="{CUSTOM}"]',
                 status='rows',rows=32,file=nxml.name,sha256=proof['xml_sha256'],export={'exit':0})
        xml_bind(work,{'tables':[t]},require_selector_echo=True,hosted_toc=ET.parse(ntoc).getroot())
        stage='NATIVE_READ'
        public,private=read_intervals(work,[t],receipt['capture'],receipt['producer_pid'])
        need(public['state'] in ('DIAGNOSTIC_MATCHED','UNBOUND_PROCESS')
             and public['rows']==public['matched']==32)
        check_native()
        stage='NUMERIC_EQUALITY'
        clock=clock_projection(compare_intervals(d,index,receipt,sha,private),
                               dual.data['typed']['exact_table_ordinals'])
        need(clock==dual.data['interval_clock'] and clock['state']=='RAW_NUMERIC_EQUALITY')
        stage='PRODUCER_BRACKETS'
        rows=receipt['calls']
        check_endpoint_identity(receipt,rows);anchors(rows)
        stage='GEOMETRY'
        report=calculate(rows,private)
        stage='FINAL_RECHECK'
        check_native()
        need(recheck()=='RECHECKED')
        return report
    except Exception:
        return dict(result('UNAVAILABLE'),stage=stage)

def console(report):
    if report['state']=='UNAVAILABLE':
        return 'UNAVAILABLE stage='+report['stage']
    return (report['state']+'; hypothetical equal-unit widths (all/train/holdout): '+
            '/'.join(str(report[k]['width']) for k in ('all_endpoints','train','holdout'))+
            '; mismatches (all/train/holdout): '+
            '/'.join(str(report[k]['mismatch']) for k in ('all_endpoints','train','holdout'))+
            '; all train offsets survive='+str(report['all_train_offsets_survive_holdout'])+
            '; begin/end mismatch='+str(report['begin']['mismatch'])+'/'+str(report['end']['mismatch'])+
            '; minimum symmetric pad (not applied)='+str(report['minimum_symmetric_integer_pad'])+
            '; single-call exclusions restoring fit (not applied)='+str(report['single_call_removals_restoring_fit']))
