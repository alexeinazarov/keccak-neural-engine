"""Optional identity diagnostic over exact, caller-bound message projections.

The only accepted identity is a typed raw numeric value in the declared
thread/process/signpost columns. An interned definition is usable after its
closing tag within this export only; the display formatter is not consulted.
Counts do not establish device placement, exclusivity, process lifetime, or
an independent event roster. Never emit identifiers or arbitrary field data.
"""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from marker_explain import MESSAGE_PROFILES, declaration
from witness_v2 import FAMILIES

MAX_BYTES=64*1024**2
MAX_ROWS=32768
MAX_IDS=65536
MAX_ELEMENTS=2_000_000
MAX_PROJECTIONS=16
MAX_PID=2**31-1
MAX_UINT=2**64-1
UINT=re.compile(r'0|[1-9][0-9]{0,19}')
EXACT='EXACT_64_TYPED_SCALARS_AGREE_ONLY'
BASIS='RAW_PROCESS_IDENTITY_DIAGNOSTIC_ONLY'
COUNTS=('observed_rows','direct_pid_matches','thread_pid_matches','both_pid_matches',
        'pid_mismatch_rows','pid_unresolved_rows','signpost_id_matches',
        'signpost_id_mismatch_rows','signpost_id_unresolved_rows','complete_identity_rows')


class Invalid(ValueError):pass
class Limit(ValueError):pass


def need(ok):
    if not ok:raise Invalid()


def number(s,maximum=MAX_UINT):
    return int(s) if (type(s) is str and UINT.fullmatch(s) and int(s)<=maximum) else None


def positive(value,maximum):
    return type(value) is int and 0<value<=maximum


def count(value,maximum):
    return type(value) is int and 0<=value<=maximum


def checked_ids(receipt):
    """Missing/invalid call identity is unresolved, not process mismatch."""
    rows=receipt.get('calls')
    if type(rows) is not list or len(rows)!=32:return (None,)*32
    out=[]
    for i,row in enumerate(rows):
        if (type(row) is not dict or type(row.get('iteration')) is not int or
                row['iteration']!=i):return (None,)*32
        value=number(row.get('signpost_id'))
        if not positive(value,MAX_UINT):return (None,)*32
        out.append(value)
    return tuple(out) if len(set(out))==32 else (None,)*32


def table_out(ordinal,state='UNAVAILABLE'):
    return dict(ordinal=ordinal,state=state,expected_rows=64,**{k:0 for k in COUNTS})


def row_locators(table):
    r=table['reference_decode'];a=r['typed_agreement'];rows=table['rows']
    need(table['profile'] in MESSAGE_PROFILES and table['display_fmt']['state'] in ('EXACT_64_DISPLAY_TEXT_ONLY','EXACT_64_PADDED_DISPLAY_ONLY')
         and count(rows,MAX_ROWS) and rows>=64
         and a['rows']==a['unique']==64 and a['sequence']=='EXPECTED'
         and a['complete_call_pairs']==32 and a['row_indices_omitted']==0
         and a['duplicates']==a['missing_candidates']==0
         and table['row_flags']['TOKEN']==64 and r['display_rows']==64
         and all(count(r[k],64) for k in ('direct_agree_rows','reference_assisted_agree_rows'))
         and r['direct_agree_rows']+r['reference_assisted_agree_rows']==64
         and all(count(r[k],0) for k in
                 ('contradictory_rows','unresolved_rows','possible_own_indirect_rows',
                  'noncanonical_id_occurrences','shadowed_id_occurrences')))
    per=a['per_call'];locs=a['row_indices_per_call']
    need(type(per) is list and type(locs) is list and len(per)==len(locs)==32)
    result=[]
    for pair,loc in zip(per,locs):
        need(type(pair) is list and len(pair)==2 and all(count(q,1) and q==1 for q in pair)
             and type(loc) is list and len(loc)==2)
        for q in loc:
            need(type(q) is list and len(q)==1 and positive(q[0],rows))
            result.append(q[0])
    need(all(a<b for a,b in zip(result,result[1:])))
    return {row:i//2 for i,row in enumerate(result)}


def role_child(parent,e):
    if parent=='thread' and e.tag=='process':return 'process'
    if parent=='process' and e.tag=='pid':return 'pid'
    return None


def visit(e,role,known):
    """Register every ID; only approved field roles can supply a typed value.

    Parent values are computed after children have completed. Store no XML
    objects or display fields. A direct process and a thread's nested process
    have the same semantic role; unrelated PID-looking strings do not.
    """
    rawid=e.get('id');ref=e.get('ref')
    if rawid is not None:
        key=number(rawid)
        need(key is not None and key not in known and ref is None)
        if len(known)>=MAX_IDS:raise Limit()
        # A reserved, not-yet-closed definition can never satisfy a reference.
        known[key]=None
    if ref is not None:
        target=number(ref)
        prior=known.get(target)
        if (not len(e) and not (e.text or '').strip() and not (e.tail or '').strip()
                and set(e.attrib)<={'ref','fmt'} and role and e.tag==role and prior is not None
                and prior[0]==role):
            return prior[1]
        # Never expand a reference or admit an ID nested inside a reference.
        need(not len(e))
        return None
    good=role is not None and e.tag==role and set(e.attrib)<={'id','fmt'}
    kids=[]
    for child in e:
        child_role=role_child(role,child) if good else None
        value=visit(child,child_role,known)
        if child_role is not None:kids.append(value)
    value=None
    if good and not (e.tail or '').strip():
        if role in ('pid','os-signpost-identifier') and not len(e):
            n=number(e.text,MAX_PID if role=='pid' else MAX_UINT)
            if positive(n,MAX_PID if role=='pid' else MAX_UINT):value=n
        if role in ('thread','process') and not (e.text or '').strip() and len(kids)==1:
            value=kids[0]
    if rawid is not None:known[key]=(role,value) if good else (None,None)
    return value


def file_digest(path,expected,sha):
    need(not path.is_symlink() and path.is_file() and type(expected) is str and sha(path)==expected)


def parse_table(path,item,table,pid,sids,sha):
    """Read the exact bound table; retain only a bounded typed ID registry."""
    ordinal=table['ordinal']; result=table_out(ordinal)
    wanted=row_locators(table)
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
                mnemonic=column.findtext('mnemonic')
                role={'thread':'thread','process':'process','identifier':'os-signpost-identifier'}.get(mnemonic)
                types=column.findall('engineering-type')
                if role is not None and len(types)==1 and not len(types[0]) and types[0].text==role:
                    roles[i]=role
            # IDs outside rows are still reserved. Never decode their values.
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
                mark=values.get('os-signpost-identifier')
                direct=values.get('process');thread=values.get('thread')
                sp=sids[wanted[rows]]
                result['observed_rows']+=1
                result['direct_pid_matches']+=int(direct==pid)
                result['thread_pid_matches']+=int(thread==pid)
                both=(direct==thread==pid)
                result['both_pid_matches']+=int(both)
                mismatch=any(v is not None and v!=pid for v in (direct,thread))
                result['pid_mismatch_rows']+=int(mismatch)
                result['pid_unresolved_rows']+=int(not mismatch and not both)
                equal=sp is not None and mark==sp
                result['signpost_id_matches']+=int(equal)
                result['signpost_id_mismatch_rows']+=int(sp is not None and mark is not None and not equal)
                result['signpost_id_unresolved_rows']+=int(sp is None or mark is None)
                result['complete_identity_rows']+=int(both and equal)
        elif e.tag not in ('node','trace-query-result'):
            need(any(x.tag in ('schema','row') for x in stack[:-1]))
        # Any IDs on structural elements are unapproved, but must be globally
        # unique. Their descendants are already handled by the schema/row visits.
        if e.tag in ('row','node','trace-query-result') and 'id' in e.attrib:
            key=number(e.get('id'))
            need(key is not None and key not in known and 'ref' not in e.attrib)
            if len(known)>=MAX_IDS:raise Limit()
            known[key]=(None,None)
        if not any(x.tag in ('schema','row') for x in stack[:-1]):
            if parent is not None:parent.remove(e)
            e.clear()
            row_elements=0
        stack.pop()
    need(nodes==1 and schema_seen and rows==item['rows'] and result['observed_rows']==64)
    file_digest(path,item['sha256'],sha)
    if result['pid_mismatch_rows'] or result['signpost_id_mismatch_rows']:state='MISMATCH'
    elif result['complete_identity_rows']==64:state='MATCHED'
    else:state='UNRESOLVED'
    return dict(result,state=state)


def inspect_identity(folder,idx,receipt,sha,explanation):
    """Auxiliary raw-value checks on each independently complete projection.

    Caller must supply the just-bound XML catalogue and its *same* marker
    explanation. Do not privilege a surviving view or merge endpoint counts.
    Only fixed statuses/counts/ordinals escape, even when exceptions occur.
    """
    out=dict(state='UNAVAILABLE',basis=BASIS,projection_count=0,projections=[])
    try:
        folder=Path(folder)
        pid=receipt.get('producer_pid')
        need(positive(pid,MAX_PID) and idx['status']=='enumerated')
        if explanation.get('state')=='SCOPE_LIMIT':return dict(out,state='SCOPE_LIMIT')
        need(explanation.get('state')=='STRUCTURAL_ONLY')
        sids=checked_ids(receipt)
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
            path=folder/name
            need(item['status']=='rows')
            if path.is_file() and not path.is_symlink():total+=path.stat().st_size
            chosen.append((path,item,table))
        if total>MAX_BYTES or len(chosen)>MAX_PROJECTIONS:raise Limit()
        if not chosen:return out
        results=[]
        for path,item,table in chosen:
            try:results.append(parse_table(path,item,table,pid,sids,sha))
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
