"""Diagnostic-only numeric equality on two independently bound trace projections.

No values, locators, identifiers or clock offsets are emitted. Native interval
provenance is supplied by the caller; XML time is re-read from bound bytes.
Neither units nor a common epoch are inferred from numeric equality.
"""
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from witness_v2 import FAMILIES, verify_instances, xml_bind
from marker_explain import explain, declaration, MESSAGE_PROFILES
from message_refs import identifier

TOC_CAP=16*1024**2
XML_CAP=64*1024**2
ROWS_CAP=32768
UINT=re.compile(r'0|[1-9][0-9]{0,19}')


class NotComparable(ValueError):pass


def need(v,reason):
    if not v:raise NotComparable(reason)


def uint(v):
    return type(v) is int and 0<=v<2**64


def ordered(intervals):
    return all(a<b for a,b in intervals) and all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))


def native_values(roster):
    need(roster is not None and roster!={},'NATIVE_ROSTER_MISSING')
    need(type(roster) is dict and len(roster)==32 and all(type(k) is int and 0<=k<32 for k in roster),
         'NATIVE_ROSTER_INVALID')
    pairs=[roster[i] for i in range(32)]
    need(all(type(p) in (tuple,list) and len(p)==2 and all(uint(x) for x in p) for p in pairs),
         'NATIVE_ROSTER_INVALID')
    need(ordered(pairs),'NATIVE_ORDER_INVALID')
    return pairs


def check_path(path,cap):
    need(not path.is_symlink() and path.is_file(),'FILE_MISSING')
    need(path.stat().st_size<=cap,'SCOPE_LIMIT')


def digest(path,wanted,sha):
    need(type(wanted) is str and sha(path)==wanted,'STALE_DIGEST')


def locate(result):
    need(result.get('state')=='STRUCTURAL_ONLY',
         'SCOPE_LIMIT' if result.get('state')=='SCOPE_LIMIT' else 'TYPED_UNAVAILABLE')
    exact=[];other=False
    for t in result['tables']:
        r=t.get('reference_decode')
        if type(r) is not dict:
            other|=t['rows']>0
            continue
        if r['state']!='EXACT_64_TYPED_SCALARS_AGREE_ONLY':
            other|=bool(t.get('row_flags',{}).get('TOKEN',0) or r.get('possible_own_indirect_rows',0)
                        or r.get('typed_agreement',{}).get('rows',0))
            other|=r['state'] in ('UNAVAILABLE','SCOPE_LIMIT') and t['rows']>0
            continue
        a=r['typed_agreement']
        need(t.get('profile') in MESSAGE_PROFILES and t.get('display_fmt',{}).get('state')=='EXACT_64_DISPLAY_TEXT_ONLY'
             and a.get('rows')==a.get('unique')==64 and a.get('duplicates')==a.get('missing_candidates')==0
             and a.get('complete_call_pairs')==32 and a.get('sequence')=='EXPECTED'
             and type(a.get('per_call')) is list and len(a['per_call'])==32
             and all(type(pair) is list and len(pair)==2 and all(type(n) is int and n==1 for n in pair)
                     for pair in a['per_call']) and a.get('row_indices_omitted')==0
             and r.get('display_rows')==64 and r.get('direct_agree_rows',0)+r.get('reference_assisted_agree_rows',0)==64
             and r.get('contradictory_rows')==r.get('unresolved_rows')==r.get('possible_own_indirect_rows')==0
             and r.get('noncanonical_id_occurrences')==r.get('shadowed_id_occurrences')==0
             and t.get('row_flags',{}).get('TOKEN')==64,'TYPED_ROSTER_INVALID')
        per=a.get('row_indices_per_call')
        need(type(per) is list and len(per)==32,'TYPED_LOCATORS_INVALID')
        locations=[]
        for pair in per:
            need(type(pair) is list and len(pair)==2,'TYPED_LOCATORS_INVALID')
            for one in pair:
                need(type(one) is list and len(one)==1 and type(one[0]) is int and 1<=one[0]<=t['rows'],
                     'TYPED_LOCATORS_INVALID')
                locations.append(one[0])
        need(all(a<b for a,b in zip(locations,locations[1:])),'TYPED_LOCATORS_INVALID')
        exact.append((t['ordinal'],t['profile'],locations))
    need(len(exact)==1 and not other,'TYPED_CONFLICT_OR_UNAVAILABLE')
    return exact[0]


def raw_time(e):
    need(e.tag=='event-time','TIME_TAG_UNSUPPORTED')
    need('ref' not in e.attrib,'TIME_REFERENCE_UNSUPPORTED')
    need(not len(e) and set(e.attrib)<={'id','fmt'},'TIME_SHAPE_UNSUPPORTED')
    need('id' not in e.attrib or identifier(e.get('id')),'TIME_ID_UNSUPPORTED')
    # Human-readable fmt is never parsed, converted or substituted.
    need(e.text is not None and UINT.fullmatch(e.text) and int(e.text)<2**64,'TIME_TEXT_INVALID')
    return int(e.text)


def extract(path,item,profile,locations,sha):
    digest(path,item['sha256'],sha)
    wanted=set(locations);out={}
    stack=[];rows=0;width=None;time_column=None
    for ev,e in ET.iterparse(path,events=('start','end')):
        if ev=='start':
            stack.append(e);continue
        parent=stack[-2] if len(stack)>1 else None
        if e.tag=='schema':
            layout=declaration(e,item['schema'])
            need(layout is not None and layout[0]==profile,'TIME_LAYOUT_CHANGED')
            width=layout[2]
            cols=e.findall('col')
            positions=[i for i,c in enumerate(cols) if c.findtext('mnemonic')=='time']
            need(len(positions)==1,'TIME_COLUMN_AMBIGUOUS')
            time_column=positions[0]
            types=cols[time_column].findall('engineering-type')
            need(len(types)==1 and not len(types[0]) and types[0].text=='event-time','TIME_TYPE_UNPROVEN')
        if e.tag=='row':
            rows+=1
            if rows in wanted:
                need(width is not None and len(e)==width and time_column is not None,'TIME_ROW_LAYOUT_INVALID')
                out[rows]=raw_time(e[time_column])
        # Preserve just one complete row/schema; discard everything else.
        if not any(x.tag in ('schema','row') for x in stack[:-1]):
            if parent is not None:parent.remove(e)
            e.clear()
        stack.pop()
    need(rows==item['rows'] and len(out)==64,'TIME_ROW_COUNT_CHANGED')
    digest(path,item['sha256'],sha)
    values=[out[x] for x in locations]
    pairs=list(zip(values[::2],values[1::2]))
    need(ordered(pairs),'TIME_ORDER_INVALID')
    return pairs


def compare_intervals(folder,idx,receipt,sha,native_roster):
    """Fixed aggregate only. No underlying timing values or identities escape."""
    result=dict(state='NOT_COMPARABLE',basis='RAW_NUMERIC_SAME_TRACE_PROJECTIONS_ONLY',
                unit_equivalence='NOT_ESTABLISHED',epoch_equivalence='NOT_ESTABLISHED',
                native_provenance='CALLER_BOUND_ROSTER',placement='UNRESOLVED',
                request_device_link='UNVERIFIED',event_loss='UNKNOWN',compared_calls=0)
    try:
        native=native_values(native_roster)
        folder=Path(folder)
        need(idx.get('status')=='enumerated','TOC_UNAVAILABLE')
        token=receipt.get('capture')
        need(type(token) is str and re.fullmatch('[a-f0-9]{32}',token),'RECEIPT_UNBOUND')
        toc=folder/'toc.xml'
        check_path(toc,TOC_CAP);digest(toc,idx.get('toc_sha256'),sha)
        root=ET.parse(toc).getroot()
        need(root.tag=='trace-toc' and len(root.findall('run'))==len(list(root.iter('run')))==1,
             'SINGLE_RUN_UNPROVEN')
        need(len(root.find('run').findall('data'))==1,'SINGLE_RUN_UNPROVEN')
        tables=idx['tables']
        need(type(tables) is list and 0<len(tables)<=512,'SCOPE_LIMIT')
        try:verify_instances(root,tables)
        except (ValueError,TypeError,KeyError):raise NotComparable('TOC_IDENTITY_INVALID')
        selected=[t for t in tables if t['schema'].casefold() in FAMILIES['os']]
        need(selected and all(t['status'] in ('rows','empty') for t in selected),'OS_TABLES_INCOMPLETE')
        total=rows=0
        for t in selected:
            need(type(t.get('file')) is str and re.fullmatch(r'table-[0-9]+\.xml',t['file']),'FILE_UNBOUND')
            p=folder/t['file'];check_path(p,XML_CAP);digest(p,t['sha256'],sha)
            need(uint(t['rows']),'ROW_COUNT_INVALID')
            total+=p.stat().st_size;rows+=t['rows']
        need(total<=XML_CAP and rows<=ROWS_CAP,'SCOPE_LIMIT')
        progress={}
        try:xml_bind(folder,{'tables':selected},require_selector_echo=True,hosted_toc=root,progress=progress)
        except ET.ParseError:raise NotComparable('XML_MALFORMED')
        except (ValueError,TypeError,KeyError):
            for t in selected:digest(folder/t['file'],t['sha256'],sha)
            raise NotComparable('XML_BIND_INVALID')
        ordinal,profile,locations=locate(explain(folder,selected,token,root,sha))
        matches=[t for t in selected if t['toc_ordinal']==ordinal]
        need(len(matches)==1,'TYPED_LOCATORS_INVALID')
        item=matches[0]
        observed=extract(folder/item['file'],item,profile,locations,sha)
        # Recheck the entire selected inventory after reading both projections.
        digest(toc,idx['toc_sha256'],sha)
        for t in selected:digest(folder/t['file'],t['sha256'],sha)
        start=sum(a[0]==b[0] for a,b in zip(observed,native))
        end=sum(a[1]==b[1] for a,b in zip(observed,native))
        both=sum(tuple(a)==tuple(b) for a,b in zip(observed,native))
        result.update(state='RAW_NUMERIC_EQUALITY' if both==32 else 'RAW_NUMERIC_MISMATCH',
                      compared_calls=32,equal_start_values=start,equal_end_values=end,
                      equal_interval_pairs=both,mismatched_interval_pairs=32-both,
                      single_run_checked=True)
    except NotComparable as e:result['reason']=e.args[0]
    except ET.ParseError:result['reason']='XML_MALFORMED'
    except Exception:result['reason']='COMPARISON_UNAVAILABLE'
    return result
