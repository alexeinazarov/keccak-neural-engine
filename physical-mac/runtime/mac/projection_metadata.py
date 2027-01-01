"""Non-qualifying raw metadata guard on each independently bound message view.

Only the declared scalar cells for an already checked marker locator can
establish metadata. Resolve closed, type- and role-identical earlier values
within this XML export only. Unknown event/scope spellings remain unknown.
No actual row text, intern ID, timestamps or path escapes this module.
"""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from marker_explain import MESSAGE_PROFILES, declaration
from witness_v2 import FAMILIES
from projection_identity import (MAX_BYTES,MAX_ROWS,MAX_IDS,MAX_ELEMENTS,MAX_PROJECTIONS,
    EXACT,Invalid,Limit,need,number,positive,count,row_locators,file_digest)

BASIS='RAW_SIGNPOST_METADATA_DIAGNOSTIC_ONLY'
TYPES={'event-type':'event-type','scope':'string','name':'signpost-name',
       'category':'category','subsystem':'subsystem'}
FIXED={'name':'Prediction','category':'Permutation','subsystem':'org.keccak.study'}
EVENTS={'Begin':'BEGIN','End':'END','Event':'EVENT','Interval Begin':'INTERVAL_BEGIN',
        'Interval End':'INTERVAL_END','Start':'START','Stop':'STOP'}
SCOPES={'Process':'PROCESS','Thread':'THREAD','System':'SYSTEM','Global':'GLOBAL'}
EVENT_SPELLINGS=tuple(EVENTS.values())+('OTHER','UNRESOLVED')
SCOPE_SPELLINGS=tuple(SCOPES.values())+('OTHER','UNRESOLVED')
COUNTS=('observed_rows','event_type_matches','scope_matches','name_matches','category_matches',
        'subsystem_matches','complete_metadata_rows','metadata_mismatch_rows',
        'metadata_unresolved_rows','metadata_display_conflict_rows')
VALUE_MAX=4096


def table_out(ordinal,state='UNAVAILABLE'):
    return dict(ordinal=ordinal,state=state,expected_rows=64,**{k:0 for k in COUNTS},
        event_type_spellings=dict.fromkeys(EVENT_SPELLINGS,0),scope_spellings=dict.fromkeys(SCOPE_SPELLINGS,0))


def raw_label(role,value):
    if not value or len(value)>VALUE_MAX:return 'UNRESOLVED'
    if role=='event-type':return EVENTS.get(value,'OTHER')
    if role=='scope':return SCOPES.get(value,'OTHER')
    return 'EXPECTED' if value==FIXED[role] else 'OTHER'


def original_literal(role,label):
    if role in FIXED:return FIXED[role] if label=='EXPECTED' else None
    d=EVENTS if role=='event-type' else SCOPES
    return next((r for r,l in d.items() if l==label),None)


def visit(e,role,known):
    """All intern IDs registered; only approved scalar roles carry a label."""
    rawid=e.get('id');ref=e.get('ref')
    if rawid is not None:
        key=number(rawid)
        need(key is not None and key not in known and ref is None)
        if len(known)>=MAX_IDS:raise Limit()
        known[key]=None
    good=role in TYPES and e.tag==TYPES[role] and not len(e) and not (e.tail or '').strip()
    if ref is not None:
        need(not len(e))
        prior=known.get(number(ref))
        if (good and prior is not None and prior[0]==role and
                not (e.text or '').strip() and set(e.attrib)<={'ref','fmt'}):
            label,conflict=prior[1:]
            fmt=e.get('fmt')
            if fmt:
                raw=original_literal(role,label)
                if raw is None:return 'UNRESOLVED',conflict
                conflict|=fmt!=raw
            return label,conflict
        return 'UNRESOLVED',False
    for child in e:visit(child,None,known)
    label,conflict='UNRESOLVED',False
    if good and set(e.attrib)<={'id','fmt'}:
        label=raw_label(role,e.text)
        if label!='UNRESOLVED' and e.get('fmt'):
            # fmt cannot create a raw value or repair a mismatch.
            conflict=e.get('fmt')!=e.text
    if rawid is not None:
        known[key]=(role,label,conflict) if good else (None,'UNRESOLVED',False)
    return label,conflict


def classify(role,label,expected):
    if role=='event-type':
        if label==expected:return 'MATCH'
        return 'MISMATCH' if label in ('BEGIN','END','EVENT') else 'UNRESOLVED'
    if role=='scope':
        if label=='PROCESS':return 'MATCH'
        return 'MISMATCH' if label in ('THREAD','SYSTEM','GLOBAL') else 'UNRESOLVED'
    return 'MATCH' if label=='EXPECTED' else 'MISMATCH' if label=='OTHER' else 'UNRESOLVED'


def parse_table(path,item,table,sha):
    result=table_out(table['ordinal'])
    wanted={r:('BEGIN','END')[i%2] for i,r in enumerate(row_locators(table))}
    need(item['schema']=='os-signpost')
    file_digest(path,item.get('sha256'),sha)
    if path.stat().st_size>MAX_BYTES:raise Limit()
    known={};stack=[];width=None;roles={};rows=nodes=elements=row_elements=0
    schema_seen=False
    for event,e in ET.iterparse(path,events=('start','end')):
        if event=='start':
            if len(stack)>=256:raise Limit()
            need('}' not in e.tag and all('}' not in k for k in e.attrib))
            elements+=1;row_elements+=1
            if elements>MAX_ELEMENTS:raise Limit()
            tags=[x.tag for x in stack]
            if e.tag=='node':
                need(tags in ([],['trace-query-result']) and nodes==0)
                nodes+=1
            elif e.tag=='schema':
                need(tags and tags[-1]=='node' and not schema_seen and rows==0)
            elif e.tag=='row':
                need(tags and tags[-1]=='node' and schema_seen)
                rows+=1;row_elements=1
                if rows>MAX_ROWS:raise Limit()
            if row_elements>4096:raise Limit()
            stack.append(e);continue
        parent=stack[-2] if len(stack)>1 else None
        if e.tag=='schema':
            layout=declaration(e,item['schema'])
            need(layout is not None and layout[0]==table['profile'])
            width=layout[2];schema_seen=True
            for i,column in enumerate(e.findall('col')):
                role=column.findtext('mnemonic')
                types=column.findall('engineering-type')
                if role in TYPES and len(types)==1 and not len(types[0]) and types[0].text==TYPES[role]:
                    roles[i]=role
            visit(e,None,known)
        elif e.tag=='row':
            valid=len(e)==width
            values={}
            for i,field in enumerate(e):
                role=roles.get(i) if valid else None
                v=visit(field,role,known)
                if role is not None:values[role]=v
            if rows in wanted:
                need(valid)
                conditions=[];conflict=False
                for role in TYPES:
                    label,display_conflict=values.get(role,('UNRESOLVED',False))
                    if role=='event-type':result['event_type_spellings'][label]+=1
                    if role=='scope':result['scope_spellings'][label]+=1
                    status=classify(role,label,wanted[rows])
                    if display_conflict:
                        status='MISMATCH';conflict=True
                    conditions.append(status)
                    result[role.replace('-','_')+'_matches']+=int(status=='MATCH')
                result['observed_rows']+=1
                result['metadata_display_conflict_rows']+=int(conflict)
                if 'MISMATCH' in conditions:result['metadata_mismatch_rows']+=1
                elif 'UNRESOLVED' in conditions:result['metadata_unresolved_rows']+=1
                else:result['complete_metadata_rows']+=1
        elif e.tag not in ('node','trace-query-result'):
            need(any(x.tag in ('schema','row') for x in stack[:-1]))
        if e.tag in ('row','node','trace-query-result') and 'id' in e.attrib:
            key=number(e.get('id'))
            need(key is not None and key not in known and 'ref' not in e.attrib)
            if len(known)>=MAX_IDS:raise Limit()
            known[key]=(None,'UNRESOLVED',False)
        if not any(x.tag in ('schema','row') for x in stack[:-1]):
            if parent is not None:parent.remove(e)
            e.clear();row_elements=0
        stack.pop()
    need(nodes==1 and schema_seen and rows==item['rows'] and result['observed_rows']==64)
    file_digest(path,item['sha256'],sha)
    return dict(result,state='MISMATCH' if result['metadata_mismatch_rows'] else
                'MATCHED' if result['complete_metadata_rows']==64 else 'UNRESOLVED')


def inspect_metadata(folder,idx,receipt,sha,explanation):
    out=dict(state='UNAVAILABLE',basis=BASIS,projection_count=0,projections=[])
    try:
        folder=Path(folder)
        need(type(receipt.get('capture')) is str and re.fullmatch('[a-f0-9]{32}',receipt['capture'])
             and idx['status']=='enumerated')
        if explanation.get('state')=='SCOPE_LIMIT':return dict(out,state='SCOPE_LIMIT')
        need(explanation.get('state')=='STRUCTURAL_ONLY')
        tables=idx['tables']
        need(type(tables) is list and len(tables)<=512)
        selected=[t for t in tables if t['schema'].casefold() in FAMILIES['os']]
        summaries=explanation['tables']
        need(type(summaries) is list and len(summaries)==len(selected))
        need([(q['ordinal'],q['rows']) for q in summaries]==[(t['toc_ordinal'],t['rows']) for t in selected])
        ordinals=set();files=set();chosen=[];total=0
        for item,table in zip(selected,summaries):
            n=item['toc_ordinal'];name=item['file'];rows=item['rows']
            need(positive(n,512) and n not in ordinals and type(name) is str and
                 re.fullmatch(r'table-[0-9]+\.xml',name) and name not in files and count(rows,MAX_ROWS))
            ordinals.add(n);files.add(name)
            if table.get('reference_decode',{}).get('state')!=EXACT:continue
            path=folder/name;need(item['status']=='rows')
            if path.is_file() and not path.is_symlink():total+=path.stat().st_size
            chosen.append((path,item,table))
        if total>MAX_BYTES or len(chosen)>MAX_PROJECTIONS:raise Limit()
        if not chosen:return out
        results=[]
        for path,item,table in chosen:
            try:results.append(parse_table(path,item,table,sha))
            except Limit:results.append(table_out(item['toc_ordinal'],'SCOPE_LIMIT'))
            except Exception:results.append(table_out(item['toc_ordinal']))
        out.update(projection_count=len(results),projections=results)
        states={r['state'] for r in results}
        for state in ('MISMATCH','SCOPE_LIMIT','UNAVAILABLE','UNRESOLVED','MATCHED'):
            if state in states:
                out['state']=state;break
        return out
    except Limit:return dict(out,state='SCOPE_LIMIT')
    except Exception:return out
