"""Describe physical point-row positions between independently bound marker B/E rows.

Counts only; no event-role, clock, device or Core ML attribution is inferred.
No capture, new export, interval-table reader or existing gate is changed.
"""
from pathlib import Path
import re
import json
import xml.etree.ElementTree as ET
from collections import Counter
from witness_v2 import FAMILIES, verify_instances, xml_bind
from marker_explain import explain, declaration
from interval_clock_check import (locate,check_path,digest,raw_time,NotComparable,TOC_CAP,XML_CAP,ROWS_CAP)
from projection_identity import (visit,checked_ids,number,positive,MAX_PID,MAX_IDS,MAX_ELEMENTS,Limit)

BASIS='BOUND_POINT_ROW_CONTAINMENT_AND_RAW_IDENTITY_ONLY'
ROLES={'thread':'thread','process':'process','identifier':'os-signpost-identifier',
       'subsystem':'subsystem','category':'category','name':'signpost-name','event-type':'event-type'}
LABELS={'subsystem':'org.keccak.study','category':'Permutation','signpost-name':'Prediction'}
# Case-sensitive equality against a short, explicit vocabulary. These are
# candidate spellings only, NOT a catalogue of actual Instruments emitters.
HINTS={
    'coreml':frozenset(('CoreML','Core ML','com.apple.CoreML','com.apple.coreml')),
    'mlcompute':frozenset(('MLCompute','ML Compute','com.apple.MLCompute','com.apple.mlcompute')),
    'ane':frozenset(('ANE','Apple Neural Engine','NeuralEngine','com.apple.ANE','com.apple.ane',
                     'com.apple.NeuralEngine','com.apple.neuralengine')),
    'metal':frozenset(('Metal','com.apple.Metal','com.apple.metal')),
    'espresso':frozenset(('Espresso','com.apple.Espresso','com.apple.espresso')),
}
LABEL_KEYS={'subsystem':'subsystem','category':'category','signpost-name':'name'}
LABEL_COUNTS=tuple(f'{key}_raw_{state}_pairs' for key in LABEL_KEYS.values()
                   for state in ('equal','different','unresolved'))
NEW_COUNTS=LABEL_COUNTS+tuple(f'both_{key}_lexical_hint_pairs' for key in HINTS)+(
    'coherent_label_signature_pairs','distinct_coherent_label_signatures',
    'largest_coherent_label_signature_pairs','joint_coherent_label_signature_pairs',
    'raw_duration_ratio_pairs','raw_duration_ratio_lt_quarter_pairs',
    'raw_duration_ratio_quarter_to_half_pairs','raw_duration_ratio_half_to_three_quarters_pairs',
    'raw_duration_ratio_ge_three_quarters_pairs','raw_duration_ratio_unresolved_pairs')
PAIR_KEYS=('pairs_checked','both_direct_pid_pairs','both_thread_pid_pairs','both_pid_pairs',
           'pid_mismatch_pairs','pid_unresolved_pairs','both_strict_inside_raw_pairs',
           'both_within_closed_raw_pairs','time_outside_pairs','time_order_conflict_pairs','time_unresolved_pairs',
           'inner_same_nonzero_id_pairs','inner_different_id_pairs','inner_id_unresolved_pairs',
           'all_four_same_nonzero_id_pairs','all_four_id_mismatch_pairs','all_four_id_unresolved_pairs',
           'all_four_receipt_id_match_pairs','receipt_id_unresolved_pairs',
           'receipt_id_mismatch_pairs','both_study_subsystem_pairs','other_subsystem_pairs','subsystem_unresolved_pairs',
           'both_study_category_pairs','other_category_pairs','category_unresolved_pairs',
           'both_prediction_name_pairs','other_name_pairs','name_unresolved_pairs',
           'begin_end_raw_spelling_pairs','other_event_role_spelling_pairs','event_role_unresolved_pairs',
           'joint_pid_time_id_begin_end_pairs','both_coreml_subsystem_hint_pairs','joint_coreml_subsystem_hint_pairs')+NEW_COUNTS


def need(ok):
    if not ok:raise NotComparable('INVALID')


def label_value(field,role,known):
    # Keep bounded raw label scalars in the same-role, earlier-closed registry
    # long enough to compare the inner two rows. No strings or hashes escape.
    value=visit(field,role,known)
    if role not in (*LABELS,'event-type') or 'ref' in field.attrib:return value
    if (field.tag!=role or len(field) or (field.tail or '').strip() or
            set(field.attrib)-{'id','fmt'} or not isinstance(field.text,str) or
            not field.text.strip() or len(field.text)>128):return None
    if role=='event-type':
        value=('B_SPELLING' if field.text in ('B','begin','Begin') else
               'E_SPELLING' if field.text in ('E','end','End') else 'OTHER')
    else:
        raw=field.text
        # Redacted labels aren't evidence of equality (incl. two identical
        # redaction placeholders). No reading fmt to recover missing labels.
        if '<private>' in raw.casefold() or raw.casefold() in ('<redacted>','<unknown>'):return None
        kind=('COREML_HINT' if role=='subsystem' and raw in ('com.apple.CoreML','com.apple.coreml')
              else 'MATCH' if raw==LABELS[role] else 'OTHER')
        value=(kind,raw)
    if 'id' in field.attrib:
        k=number(field.get('id'))
        if known.get(k)==(role,None):known[k]=(role,value)
    return value


def label_kind(v):return v[0] if v is not None else None

def label_raw(v):return v[1] if v is not None else None


def gaps(locations):
    pairs=list(zip(locations[::2],locations[1::2]));counts=Counter()
    for a,b in pairs:
        n=b-a-1
        counts[('zero','one','two')[n] if n<3 else 'more']+=1
    return pairs,dict(gaps_zero=counts['zero'],gaps_one=counts['one'],gaps_two=counts['two'],gaps_more=counts['more'])


def classify_pairs(pairs,values,pid,sids):
    result=Counter({k:0 for k in PAIR_KEYS});signatures=Counter()
    for i,(b,e) in enumerate(pairs):
        if e-b!=3:continue
        a,x,y,z=(values.get(n,{}) for n in (b,b+1,b+2,e))
        result['pairs_checked']+=1
        direct=[x.get('process'),y.get('process')];thread=[x.get('thread'),y.get('thread')]
        result['both_direct_pid_pairs']+=int(direct==[pid,pid])
        result['both_thread_pid_pairs']+=int(thread==[pid,pid])
        ids=direct+thread
        if ids==[pid]*4:result['both_pid_pairs']+=1
        elif any(v is not None and v!=pid for v in ids):result['pid_mismatch_pairs']+=1
        else:result['pid_unresolved_pairs']+=1
        t=[r.get('time') for r in (a,x,y,z)]
        if None in t:result['time_unresolved_pairs']+=1
        elif t[0]>=t[3] or t[1]>t[2]:result['time_order_conflict_pairs']+=1
        elif t[0]<=t[1]<=t[2]<=t[3]:
            result['both_within_closed_raw_pairs']+=1
            result['both_strict_inside_raw_pairs']+=int(t[0]<t[1]<=t[2]<t[3])
        else:result['time_outside_pairs']+=1
        s=[r.get('os-signpost-identifier') for r in (a,x,y,z)]
        inner=s[1:3]
        if None in inner:result['inner_id_unresolved_pairs']+=1
        elif inner[0]==inner[1]:result['inner_same_nonzero_id_pairs']+=1
        else:result['inner_different_id_pairs']+=1
        if None in s:result['all_four_id_unresolved_pairs']+=1
        elif len(set(s))==1:result['all_four_same_nonzero_id_pairs']+=1
        else:result['all_four_id_mismatch_pairs']+=1
        expected=sids[i]
        if expected is not None and any(v is not None and v!=expected for v in s):result['receipt_id_mismatch_pairs']+=1
        elif expected is None or None in s:result['receipt_id_unresolved_pairs']+=1
        else:result['all_four_receipt_id_match_pairs']+=1
        for key,matched,other,missing in (
                ('subsystem','both_study_subsystem_pairs','other_subsystem_pairs','subsystem_unresolved_pairs'),
                ('category','both_study_category_pairs','other_category_pairs','category_unresolved_pairs'),
                ('signpost-name','both_prediction_name_pairs','other_name_pairs','name_unresolved_pairs')):
            vals=[label_kind(x.get(key)),label_kind(y.get(key))]
            if vals==['MATCH','MATCH']:result[matched]+=1
            elif any(v in ('OTHER','COREML_HINT') for v in vals):result[other]+=1
            else:result[missing]+=1
        roles=[x.get('event-type'),y.get('event-type')]
        if roles==['B_SPELLING','E_SPELLING']:result['begin_end_raw_spelling_pairs']+=1
        elif None in roles:result['event_role_unresolved_pairs']+=1
        else:result['other_event_role_spelling_pairs']+=1
        # Joint observation, not an inferred interval or Core ML event. Demand
        # positive raw separation (strictly inside outer B/E), not just points
        # at a common timestamp or a union of independent marginal counts.
        joint=(ids==[pid]*4 and None not in t and t[0]<t[1]<t[2]<t[3]
               and None not in inner and inner[0]==inner[1] and roles==['B_SPELLING','E_SPELLING'])
        hint=label_kind(x.get('subsystem'))==label_kind(y.get('subsystem'))=='COREML_HINT'
        result['joint_pid_time_id_begin_end_pairs']+=int(joint)
        result['both_coreml_subsystem_hint_pairs']+=int(hint)
        result['joint_coreml_subsystem_hint_pairs']+=int(joint and hint)
        # True equality of all three raw labels, not equality of lexical bins.
        left=tuple(label_raw(x.get(k)) for k in LABEL_KEYS)
        right=tuple(label_raw(y.get(k)) for k in LABEL_KEYS)
        for k,l,r in zip(LABEL_KEYS.values(),left,right):
            state='unresolved' if l is None or r is None else 'equal' if l==r else 'different'
            result[f'{k}_raw_{state}_pairs']+=1
        coherent=None not in left and left==right
        if coherent:
            signatures[left]+=1
            result['coherent_label_signature_pairs']+=1
            result['joint_coherent_label_signature_pairs']+=int(joint)
        for key,vocabulary in HINTS.items():
            # Both rows must independently carry an exact allowlisted token.
            result[f'both_{key}_lexical_hint_pairs']+=int(
                any(v in vocabulary for v in left) and any(v in vocabulary for v in right))
        # Ratios of *raw* typed numbers from this one table, in fixed bins.
        # Strict containment and positive separation require no unit conversion.
        # Demand equal inner labels, distinct inner/outer IDs, outer receipt ID and PID;
        # a substituted identity cannot contribute to this conditional ratio.
        ratio_ok=(joint and coherent and expected is not None and s[0]==s[3]==expected
                  and inner[0]!=expected
                  and all(w.get(k)==pid for w in (a,z) for k in ('process','thread')))
        if ratio_ok:
            n=4*(t[2]-t[1]);d=t[3]-t[0]
            key=('lt_quarter' if n<d else 'quarter_to_half' if n<2*d else
                 'half_to_three_quarters' if n<3*d else 'ge_three_quarters')
            result['raw_duration_ratio_pairs']+=1
            result[f'raw_duration_ratio_{key}_pairs']+=1
        else:result['raw_duration_ratio_unresolved_pairs']+=1
    result['distinct_coherent_label_signatures']=len(signatures)
    result['largest_coherent_label_signature_pairs']=max(signatures.values(),default=0)
    return dict(result)



# Extra, deliberately non-qualifying vocabulary. A lexical segment is not
# a decoded event type, framework owner, emitter identity, or device.
DETAIL_BASIS='QUALIFIED_INNER_PAIR_FIXED_COUNTS_ONLY'
FRAMEWORKS={'coreml':'CoreML','mlcompute':'MLCompute','ane':'ANE',
            'neuralengine':'NeuralEngine','apple_ne':'AppleNeuralEngine',
            'metal':'Metal','espresso':'Espresso','mps':'MetalPerformanceShaders',
            'mpsgraph':'MetalPerformanceShadersGraph','bnns':'BNNS',
            'accelerate':'Accelerate','coreai':'CoreAI','bnnsgraph':'BNNSGraph'}
POSITIONS=('Q1','Q2','Q3','Q4')
THREAD_RELATIONS=('ALL_FOUR_SAME','INNER_SAME_OUTER_SAME_DIFFERENT',
                  'CORRESPONDING_ENDPOINTS','OTHER_RESOLVED','UNRESOLVED')
SIMPLE_RELATIONS=('SAME','DIFFERENT','UNRESOLVED')
IMAGE_STATES=('SYSTEM_PATH_SPELLING','OTHER_PATH','NO_PATH','REFERENCE_NOT_DECODED','OTHER_LAYOUT','UNRESOLVED')
EMIT_STATES=('REFERENCE_NOT_DECODED','RETURN_LOCATION_FORM','OTHER_LAYOUT','UNRESOLVED')
HINT_SEGMENTS={k:name.lower() for k,name in FRAMEWORKS.items()}


def label_segments(raw):
    if not raw or len(raw)>128 or not re.fullmatch(r'[A-Za-z0-9._ -]+',raw):return set()
    return set(re.split(r'[._ -]+',raw.lower()))


def apple_prefix(raw):
    # A dotted domain prefix, not merely an occurrence inside arbitrary text.
    return bool(raw and re.fullmatch(r'com\.apple(?:\.[A-Za-z0-9_-]+)+',raw))


def reference_key(e,tag):
    if (e.tag==tag and set(e.attrib)<={'ref','fmt'} and 'ref' in e.attrib and not len(e)
        and not (e.text or '').strip() and not (e.tail or '').strip()):
        return number(e.get('ref'))
    return None


def thread_tid(field,pid,threads,tids):
    """Same-column typed thread TID; independent of the existing PID reader.

    The caller has visited the element in the common ID registry first.
    This extra local registry cannot supply PID/sid/time values to that reader.
    """
    if field.tag!='thread':return None
    def prior(registry,key):
        record=registry.get(key)
        return record[1] if record is not None and record[0]==pid else None
    if 'ref' in field.attrib:return prior(threads,reference_key(field,'thread')) if pid is not None else None
    v=None
    children=field.findall('tid')
    if (pid is not None and set(field.attrib)<={'id','fmt'} and len(children)==1
            and not (field.text or '').strip() and not (field.tail or '').strip()):
        tid=children[0]
        if 'ref' in tid.attrib:v=prior(tids,reference_key(tid,'tid'))
        elif not len(tid) and set(tid.attrib)<={'id','fmt'} and not (tid.tail or '').strip():
            n=number(tid.text)
            if positive(n,2**64-1):v=n
            if 'id' in tid.attrib:tids[number(tid.get('id'))]=(pid,v)
    if 'id' in field.attrib:threads[number(field.get('id'))]=(pid,v)
    return v


def image_detail(field):
    """Literal frame-list path spellings; no address, symbol or ref decoding."""
    if field.tag=='sentinel':return 'UNRESOLVED',set(),False
    if 'ref' in field.attrib:return 'REFERENCE_NOT_DECODED',set(),True
    root=field
    if field.tag=='tagged-backtrace' and len(field)==1 and field[0].tag=='backtrace':root=field[0]
    if 'ref' in root.attrib:return 'REFERENCE_NOT_DECODED',set(),True
    if root.tag!='backtrace' or not len(root) or not all(f.tag=='frame' for f in root):
        return 'OTHER_LAYOUT',set(),any('ref' in e.attrib for e in root.iter())
    found=system=unresolved=False;hints=set()
    for f in root:
        if 'ref' in f.attrib:unresolved=True;continue
        bins=f.findall('binary')
        if len(bins)!=1 or len(bins[0]):continue
        b=bins[0]
        if 'ref' in b.attrib:unresolved=True;continue
        path=b.get('path')
        if not path or len(path)>512 or not re.fullmatch(r'/[A-Za-z0-9_./+ -]+',path):continue
        if any(x in ('.','..','') for x in path.split('/')[1:]):continue
        found=True
        if path.startswith('/System/Library/') or path.startswith('/usr/lib/'):system=True
        for key,name in FRAMEWORKS.items():
            if re.fullmatch('/System/Library/(?:Private)?Frameworks/'+re.escape(name)+
                            r'\.framework/(?:Versions/[A-Z]/)?'+re.escape(name),path):
                hints.add(key)
    return ('SYSTEM_PATH_SPELLING' if system else 'OTHER_PATH' if found else
            'REFERENCE_NOT_DECODED' if unresolved else 'NO_PATH'),hints,unresolved


def emit_detail(field):
    if field.tag=='sentinel':return 'UNRESOLVED'
    if 'ref' in field.attrib:return 'REFERENCE_NOT_DECODED'
    return 'RETURN_LOCATION_FORM' if field.tag=='return-location' else 'OTHER_LAYOUT'


def detail_shape():
    return dict(qualified_pairs=0,unqualified_pairs=0,
        position_by_prediction=['NO_TWO_INNER_ROWS']*32,
        raw_position_cells={a+'_'+b:0 for a in POSITIONS for b in POSITIONS},
        thread_relation=dict.fromkeys(THREAD_RELATIONS,0),
        inner_thread_relation=dict.fromkeys(SIMPLE_RELATIONS,0),
        outer_thread_relation=dict.fromkeys(SIMPLE_RELATIONS,0),
        apple_subsystem_domain_pairs=0,
        framework_segment_pairs={r:dict.fromkeys(FRAMEWORKS,0) for r in ('subsystem','category','name')},
        backtrace_path_forms=dict.fromkeys(IMAGE_STATES,0),
        backtrace_rows_with_unresolved_refs=0,
        backtrace_framework_path_rows=dict.fromkeys(FRAMEWORKS,0),
        emit_location_forms=dict.fromkeys(EMIT_STATES,0))


def details(pairs,values,pid,sids):
    out=detail_shape()
    for i,(b,e) in enumerate(pairs):
        if e-b!=3:continue
        a,x,y,z=(values.get(n,{}) for n in (b,b+1,b+2,e))
        t=[r.get('time') for r in (a,x,y,z)]
        sid=[r.get('os-signpost-identifier') for r in (a,x,y,z)]
        expected=sids[i]
        xl=[label_raw(x.get(k)) for k in LABEL_KEYS]
        yl=[label_raw(y.get(k)) for k in LABEL_KEYS]
        qualified=(expected is not None and None not in t and t[0]<t[1]<t[2]<t[3]
                   and sid[0]==sid[3]==expected and sid[1] is not None and sid[1]==sid[2]!=expected
                   and all(w.get(k)==pid for w in (a,x,y,z) for k in ('process','thread'))
                   and x.get('event-type')=='B_SPELLING' and y.get('event-type')=='E_SPELLING'
                   and None not in xl and xl==yl)
        if not qualified:
            out['unqualified_pairs']+=1;out['position_by_prediction'][i]='UNQUALIFIED';continue
        out['qualified_pairs']+=1
        period=t[3]-t[0]
        positions=[POSITIONS[4*(v-t[0])//period] for v in t[1:3]]
        cell='_'.join(positions)
        out['raw_position_cells'][cell]+=1;out['position_by_prediction'][i]=cell
        ids=[r.get('tid') for r in (a,x,y,z)]
        def relation(l,r):return 'UNRESOLVED' if l is None or r is None else 'SAME' if l==r else 'DIFFERENT'
        out['inner_thread_relation'][relation(*ids[1:3])]+=1
        out['outer_thread_relation'][relation(ids[0],ids[3])]+=1
        kind=('UNRESOLVED' if None in ids else 'ALL_FOUR_SAME' if len(set(ids))==1 else
              'INNER_SAME_OUTER_SAME_DIFFERENT' if ids[0]==ids[3] and ids[1]==ids[2] else
              'CORRESPONDING_ENDPOINTS' if ids[0]==ids[1] and ids[2]==ids[3] else 'OTHER_RESOLVED')
        out['thread_relation'][kind]+=1
        out['apple_subsystem_domain_pairs']+=int(apple_prefix(xl[0]))
        for role,raw in zip(('subsystem','category','name'),xl):
            for key,segment in HINT_SEGMENTS.items():
                out['framework_segment_pairs'][role][key]+=int(segment in label_segments(raw))
        for row in (x,y):
            state,images,unresolved=row.get('backtrace',('UNRESOLVED',set(),False))
            out['backtrace_rows_with_unresolved_refs']+=int(unresolved)
            out['backtrace_path_forms'][state]+=1
            for key in images:out['backtrace_framework_path_rows'][key]+=1
            out['emit_location_forms'][row.get('emit-location','UNRESOLVED')]+=1
    return out


def checked_details(value,pairs):
    """Closed projection; reject unknown keys and inconsistent partitions."""
    shape=detail_shape()
    need(type(value) is dict and set(value)==set(shape))
    def clean_counts(v,expected,cap):
        need(type(v) is dict and set(v)==set(expected))
        need(all(type(v[k]) is int and 0<=v[k]<=cap for k in expected))
        return {k:v[k] for k in expected}
    qualified=value['qualified_pairs'];unqualified=value['unqualified_pairs']
    need(type(qualified) is int and 0<=qualified<=pairs and type(unqualified) is int
         and qualified+unqualified==pairs)
    clean=dict(qualified_pairs=qualified,unqualified_pairs=unqualified)
    for k in ('raw_position_cells','thread_relation','inner_thread_relation','outer_thread_relation'):
        clean[k]=clean_counts(value[k],shape[k],qualified);need(sum(clean[k].values())==qualified)
    both_same=clean['thread_relation']['ALL_FOUR_SAME']+clean['thread_relation']['INNER_SAME_OUTER_SAME_DIFFERENT']
    corresponding=clean['thread_relation']['CORRESPONDING_ENDPOINTS']
    inner=clean['inner_thread_relation'];outer=clean['outer_thread_relation']
    need(both_same<=min(inner['SAME'],outer['SAME']) and corresponding<=min(inner['DIFFERENT'],outer['DIFFERENT']))
    need(max(inner['UNRESOLVED'],outer['UNRESOLVED'])<=clean['thread_relation']['UNRESOLVED']
         <=inner['UNRESOLVED']+outer['UNRESOLVED'])
    ordered=value['position_by_prediction']
    need(type(ordered) is list and len(ordered)==32 and all(type(v) is str and
         v in (*clean['raw_position_cells'],'NO_TWO_INNER_ROWS','UNQUALIFIED') for v in ordered))
    histogram=Counter(ordered)
    need(histogram['NO_TWO_INNER_ROWS']==32-pairs and histogram['UNQUALIFIED']==unqualified
         and all(histogram[k]==v for k,v in clean['raw_position_cells'].items()))
    clean['position_by_prediction']=ordered[:]
    need(all(clean['raw_position_cells'][a+'_'+b]==0 for i,a in enumerate(POSITIONS)
             for b in POSITIONS[:i]))
    clean.update(clean_counts({'apple_subsystem_domain_pairs':value['apple_subsystem_domain_pairs']},
                              {'apple_subsystem_domain_pairs':0},qualified))
    raw=value['framework_segment_pairs'];need(type(raw) is dict and set(raw)==set(shape['framework_segment_pairs']))
    clean['framework_segment_pairs']={k:clean_counts(raw[k],shape['framework_segment_pairs'][k],qualified) for k in raw}
    for k in ('backtrace_path_forms','emit_location_forms','backtrace_framework_path_rows'):
        clean[k]=clean_counts(value[k],shape[k],2*qualified)
        if k!='backtrace_framework_path_rows':need(sum(clean[k].values())==2*qualified)
    clean.update(clean_counts({'backtrace_rows_with_unresolved_refs':value['backtrace_rows_with_unresolved_refs']},
                              {'backtrace_rows_with_unresolved_refs':0},2*qualified))
    need(clean['backtrace_path_forms']['REFERENCE_NOT_DECODED']<=clean['backtrace_rows_with_unresolved_refs'])
    need(all(v<=clean['backtrace_path_forms']['SYSTEM_PATH_SPELLING'] for v in clean['backtrace_framework_path_rows'].values()))
    return clean


def parse_points(path,item,profile,pairs,pid,sids,sha,*,extended=False):
    digest(path,item['sha256'],sha)
    wanted={r for b,e in pairs if e-b==3 for r in range(b,e+1)}
    if not wanted:
        counts=classify_pairs(pairs,{},pid,sids)
        return (counts,detail_shape()) if extended else counts
    known={};stack=[];roles={};timecol=None;width=None
    threads={};tids={};backtracecol=emitcol=None
    rows=nodes=elements=row_elements=0;values={}
    for event,e in ET.iterparse(path,events=('start','end')):
        if event=='start':
            elements+=1;row_elements+=1
            if len(stack)>=256 or elements>MAX_ELEMENTS or row_elements>4096:raise Limit()
            need('}' not in e.tag and all('}' not in k for k in e.attrib))
            if e.tag=='node':
                need(nodes==0 and [x.tag for x in stack] in ([],['trace-query-result']));nodes+=1
            if e.tag=='schema':need(stack and stack[-1].tag=='node' and width is None and rows==0)
            if e.tag=='row':
                need(stack and stack[-1].tag=='node' and width is not None)
                rows+=1;row_elements=1
                if rows>ROWS_CAP:raise Limit()
            stack.append(e);continue
        parent=stack[-2] if len(stack)>1 else None
        if e.tag=='schema':
            layout=declaration(e,item['schema']);need(layout is not None and layout[0]==profile)
            width=layout[2]
            for i,c in enumerate(e.findall('col')):
                name=c.findtext('mnemonic');r=ROLES.get(name);types=c.findall('engineering-type')
                if len(types)==1 and not len(types[0]):
                    if r is not None and types[0].text==r:roles[i]=r
                    if name=='time' and types[0].text=='event-time':timecol=i
                    if extended and name=='backtrace' and types[0].text=='text-backtrace':backtracecol=i
                    if extended and name=='emit-location' and types[0].text=='return-location':emitcol=i
            visit(e,None,known)
        elif e.tag=='row':
            valid=len(e)==width;current={}
            for i,f in enumerate(e):
                r=roles.get(i) if valid else None
                v=label_value(f,r,known)
                if r is not None:current[r]=v
                if extended and r=='thread':current['tid']=thread_tid(f,v,threads,tids)
                if extended and valid and rows in wanted:
                    if i==backtracecol:current['backtrace']=image_detail(f)
                    if i==emitcol:current['emit-location']=emit_detail(f)
                if valid and i==timecol and rows in wanted:
                    try:current['time']=raw_time(f)
                    except NotComparable:current['time']=None
            if rows in wanted:values[rows]=current if valid else {}
        elif e.tag not in ('node','trace-query-result'):
            need(any(x.tag in ('schema','row') for x in stack[:-1]))
        # Structural IDs may never supply a typed field.
        if e.tag in ('row','node','trace-query-result') and 'id' in e.attrib:
            k=number(e.get('id'))
            need(k is not None and k not in known and 'ref' not in e.attrib)
            if len(known)>=MAX_IDS:raise Limit()
            known[k]=(None,None)
        if not any(x.tag in ('schema','row') for x in stack[:-1]):
            if parent is not None:parent.remove(e)
            e.clear();row_elements=0
        stack.pop()
    need(nodes==1 and width is not None and rows==item['rows'] and set(values)==wanted)
    digest(path,item['sha256'],sha)
    counts=classify_pairs(pairs,values,pid,sids)
    return (counts,details(pairs,values,pid,sids)) if extended else counts


def inspect_inner_points(folder,idx,receipt,sha,*,extended=False):
    out=dict(state='UNAVAILABLE',basis=BASIS,projection_count=0,projections=[],
             placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED')
    try:
        folder=Path(folder);pid=receipt.get('producer_pid');tok=receipt.get('capture')
        need(idx.get('status')=='enumerated' and positive(pid,MAX_PID) and type(tok) is str and re.fullmatch('[a-f0-9]{32}',tok))
        toc=folder/'toc.xml';check_path(toc,TOC_CAP);digest(toc,idx['toc_sha256'],sha)
        root=ET.parse(toc).getroot()
        need(root.tag=='trace-toc' and len(root.findall('run'))==len(list(root.iter('run')))==1 and len(root.find('run').findall('data'))==1)
        tables=idx['tables'];need(type(tables) is list and 0<len(tables)<=512)
        verify_instances(root,tables)
        selected=[t for t in tables if t['schema'].casefold() in FAMILIES['os']]
        need(selected and all(t['status'] in ('rows','empty') for t in selected))
        total=rows=0
        for t in selected:
            need(type(t.get('file')) is str and re.fullmatch(r'table-[0-9]+\.xml',t['file']))
            p=folder/t['file'];check_path(p,XML_CAP);digest(p,t['sha256'],sha)
            need(type(t['rows']) is int and t['rows']>=0)
            total+=p.stat().st_size;rows+=t['rows']
        if total>XML_CAP or rows>ROWS_CAP:raise Limit()
        xml_bind(folder,dict(tables=selected),require_selector_echo=True,hosted_toc=root)
        locations=locate(explain(folder,selected,tok,root,sha),selected)
        out['projection_count']=len(locations)
        for ordinal,profile,indices in locations:
            pairs,gap=gaps(indices)
            record=dict(ordinal=ordinal,state='UNAVAILABLE',calls=32,**gap)
            out['projections'].append(record)
            try:
                match=[t for t in selected if t['toc_ordinal']==ordinal];need(len(match)==1)
                item=match[0]
                parsed=parse_points(folder/item['file'],item,profile,pairs,pid,checked_ids(receipt),sha,extended=extended)
                if extended:
                    record['pair_counts'],record['extra_details']=parsed
                else:record['pair_counts']=parsed
                record['state']='DESCRIPTIVE_ONLY'
            except Limit:record['state']='SCOPE_LIMIT'
            except Exception:pass
        digest(toc,idx['toc_sha256'],sha)
        for t in selected:digest(folder/t['file'],t['sha256'],sha)
        checked=sum(v['state']=='DESCRIPTIVE_ONLY' for v in out['projections'])
        out['state']='DESCRIPTIVE_ONLY' if checked==len(locations) else 'PARTIAL' if checked else 'UNAVAILABLE'
    except Limit:out.update(state='SCOPE_LIMIT',projection_count=0,projections=[])
    except Exception:out.update(state='UNAVAILABLE',projection_count=0,projections=[])
    return out


def inspect_inner_details(folder,idx,receipt,sha,base):
    """Separate optional sidecar; no new observation enters the old receipt."""
    out=dict(schema='hosted-inner-detail/1',basis=DETAIL_BASIS,state='UNAVAILABLE',
             placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED',
             projections=[])
    try:
        # Same already-bound files; the second pass must reproduce the complete
        # baseline receipt. Missing/mismatched detail can never replace it.
        value=inspect_inner_points(folder,idx,receipt,sha,extended=True)
        projections=[]
        for entry in value['projections']:
            if entry['state']!='DESCRIPTIVE_ONLY':continue
            extra=entry.pop('extra_details')
            pairs=entry['pair_counts']
            clean=checked_details(extra,pairs['pairs_checked'])
            need(clean['qualified_pairs']==pairs['raw_duration_ratio_pairs'])
            projections.append(dict(ordinal=entry['ordinal'],**clean))
        need(json.dumps(value,sort_keys=True,allow_nan=False)==json.dumps(base,sort_keys=True,allow_nan=False)
             and 0<len(projections)<=16)
        need(any(v['qualified_pairs'] for v in projections))
        out.update(state='DESCRIPTIVE_ONLY' if value['state']=='DESCRIPTIVE_ONLY' else 'PARTIAL',
                   projections=projections)
    except Exception:pass
    return out
