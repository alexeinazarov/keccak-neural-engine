"""Optional, non-qualifying native-call to built-in interval correspondence.

No point-marker view, extra capture, inferred device, clock conversion, or
native PID promotion. Re-open only the same retained, source-bound exports.
"""
from pathlib import Path
import hashlib
import json
import re
import xml.etree.ElementTree as ET

from projection_identity import (need,positive,count,checked_ids,file_digest,
                                 MAX_PID,MAX_UINT,Limit)
from builtin_interval_check import (SCHEMA,CUSTOM,MAX_ROWS,MAX_BYTES,MAX_TOTAL,
                                    MAX_PROJECTIONS,META,observations,table_out,
                                    ENDPOINT_PROCESSES,endpoint_process_check,record_endpoint_details)
from native_intervals import read_intervals,MAX_XML
from witness_v2 import verify_instances,xml_bind
from commission_state import read

SCOPE='SAME_SAVED_HOSTED_NATIVE_TO_BUILTIN_ONLY'
KNOWN_META=('name','category','subsystem')
JOIN_ROW_COUNTS=('time_rows','identifier_rows','direct_pid_rows','start_thread_pid_rows','end_thread_pid_rows',
                 'direct_pid_match_rows','start_thread_pid_match_rows','end_thread_pid_match_rows',
                 'both_endpoint_thread_pid_match_rows','known_metadata_match_rows')
JOIN_CALL_COUNTS=('unique_time_calls','ambiguous_time_calls','id_time_calls','direct_pid_id_time_calls',
                  'start_thread_pid_id_time_calls','end_thread_pid_id_time_calls',
                  'both_endpoint_thread_pid_id_time_calls','direct_and_both_endpoint_thread_pid_id_time_calls',
                  'endpoint_pid_conflicting_time_calls','conflicting_time_calls','unresolved_identity_time_calls',
                  'known_metadata_id_time_calls','joint_known_metadata_id_time_calls')
TABLE_STATES=('BOUND_ROWS','EMPTY','NOT_EXPORTED','LAYOUT_UNRECOGNIZED','UNAVAILABLE','SCOPE_LIMIT')


def output(state='UNAVAILABLE'):
    return dict(state=state,scope=SCOPE,
                native=dict(state='UNAVAILABLE',ordinal=0,calls=0,pid_bound=0),builtin=[])


def table_output(ordinal,state='UNAVAILABLE'):
    return dict(ordinal=ordinal,state=state,rows=0,endpoint_process_calls={},
                **dict.fromkeys((*JOIN_ROW_COUNTS,*JOIN_CALL_COUNTS),0))


def digest(path,stamp,sha,cap):
    need(path.is_file() and not path.is_symlink() and type(stamp) is str and
         re.fullmatch('[a-f0-9]{64}',stamp) is not None)
    if path.stat().st_size>cap:raise Limit()
    file_digest(path,stamp,sha)


def json_bytes(value):
    return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()


def count_join(rows,out,pid,sids,roster):
    """Report each uniquely timed candidate's independently present fields."""
    for r in rows:
        sid=r.get('os-signpost-identifier')
        direct,start,end=(r.get(k) for k in ('process','start-thread','end-thread'))
        out['time_rows']+=int(r['time'] is not None)
        out['identifier_rows']+=int(sid is not None)
        for label,value in (('direct',direct),('start_thread',start),('end_thread',end)):
            out[f'{label}_pid_rows']+=int(value is not None)
            out[f'{label}_pid_match_rows']+=int(value==pid)
        out['both_endpoint_thread_pid_match_rows']+=int(start==end==pid)
        out['known_metadata_match_rows']+=int(all(r.get(k) is True for k in KNOWN_META))
    # A missing raw time could conceal an alternative candidate; never ignore it.
    if out['time_rows']!=len(rows):return
    grouped={}
    for r in rows:grouped.setdefault(r['time'],[]).append(r)
    for i,interval in enumerate(roster):
        candidates=grouped.get(interval,[])
        if len(candidates)>1:
            out['ambiguous_time_calls']+=1
            continue
        if not candidates:continue
        r=candidates[0];out['unique_time_calls']+=1
        process_conflict,process_unknown=endpoint_process_check(r,out,pid)
        sid=r.get('os-signpost-identifier')
        direct,start,end=(r.get(k) for k in ('process','start-thread','end-thread'))
        endpoint_conflict=any(v is not None and v!=pid for v in (start,end))
        out['endpoint_pid_conflicting_time_calls']+=int(endpoint_conflict)
        if (process_conflict or endpoint_conflict or any(v is not None and v!=pid for v in (direct,r.get('thread')))
                or (sid is not None and sid!=sids[i])
                or any(r.get(k) is False for k in (*META,'capture-b','capture-e'))
                or any(r.get(k) is not None and r[k]!=i for k in ('call-b','call-e'))):
            out['conflicting_time_calls']+=1
            continue
        if process_unknown or any(v is None for v in (sid,direct,start,end)):
            out['unresolved_identity_time_calls']+=1
        if process_unknown:continue
        if sid!=sids[i]:continue
        out['id_time_calls']+=1
        out['direct_pid_id_time_calls']+=int(direct==pid)
        out['start_thread_pid_id_time_calls']+=int(start==pid)
        out['end_thread_pid_id_time_calls']+=int(end==pid)
        out['both_endpoint_thread_pid_id_time_calls']+=int(start==end==pid)
        joint=direct==start==end==pid
        metadata=all(r.get(k) is True for k in KNOWN_META)
        out['direct_and_both_endpoint_thread_pid_id_time_calls']+=int(joint)
        out['known_metadata_id_time_calls']+=int(metadata)
        out['joint_known_metadata_id_time_calls']+=int(joint and metadata)


def inspect_native_interval_join(folder,idx,receipt,sha,native_proof=None,*,receipt_stamp=None,endpoint_details=None):
    """Reread verified native call roster and bound built-in interval views.

    The caller must pass the original successful native-roster proof, not
    the independent audit proof for rejected exports. No projection/point
    decoder or evaluator is called. No result can qualify marker transport.
    """
    out=output()
    collected=[]
    try:
        folder=Path(folder)
        trace=folder/'activity.trace';calls=folder/'traced.json';ip=folder/'index.json'
        need(folder.is_dir() and not folder.is_symlink() and trace.is_dir() and not trace.is_symlink())
        need(type(idx) is dict and idx.get('status')=='enumerated' and
             type(idx.get('tables')) is list and 1<=len(idx['tables'])<=512)
        pid=receipt.get('producer_pid');capture=receipt.get('capture')
        need(positive(pid,MAX_PID) and type(capture) is str and re.fullmatch('[a-f0-9]{32}',capture))
        sids=checked_ids(receipt)
        need(len(sids)==32 and all(positive(s,MAX_UINT) for s in sids) and len(set(sids))==32)
        # Bind the original checked receipt, not a reconstruction from summaries.
        digest(calls,receipt_stamp,sha,MAX_BYTES)
        need(json_bytes(read(calls))==json_bytes(receipt))
        index_raw=json_bytes(idx)
        if len(index_raw)>MAX_BYTES:raise Limit()
        index_stamp=hashlib.sha256(index_raw).hexdigest()
        digest(ip,index_stamp,sha,MAX_BYTES)
        toc=folder/'toc.xml';stamp=idx['toc_sha256'];digest(toc,stamp,sha,MAX_BYTES)
        root=ET.parse(toc).getroot()
        need(root.tag=='trace-toc' and len(list(root.iter('run')))==1)
        verify_instances(root,idx['tables'])
        native=[t for t in idx['tables'] if t['schema']==CUSTOM]
        need(len(native)==1 and positive(native[0]['toc_ordinal'],512))
        t=dict(native[0]);out['native']['ordinal']=t['toc_ordinal']
        need(type(native_proof) is dict and set(native_proof)=={'toc_sha256','xml_sha256'}
             and native_proof['toc_sha256']==stamp)
        work=folder/'native-interval-export';ntoc=work/'toc.xml';nxml=work/'table-0.xml'
        need(work.is_dir() and not work.is_symlink())
        digest(ntoc,stamp,sha,MAX_XML);digest(nxml,native_proof['xml_sha256'],sha,MAX_XML)
        nroot=ET.parse(ntoc).getroot()
        need(t['instance']==t['matching_tables']==1 and re.fullmatch('[0-9]{1,9}',t['run']))
        t.update(xpath=f'/trace-toc/run[@number="{t["run"]}"]/data/table[@schema="{CUSTOM}"]',
                 status='rows',rows=32,file=nxml.name,sha256=native_proof['xml_sha256'],export={'exit':0})
        xml_bind(work,{'tables':[t]},require_selector_echo=True,hosted_toc=nroot)
        report,private=read_intervals(work,[t],capture,pid)
        state=report.get('state');bound=report.get('pid_bound')
        need(state in ('UNBOUND_PROCESS','DIAGNOSTIC_MATCHED') and report.get('rows')==report.get('matched')==32
             and count(bound,32) and (bound==32)==(state=='DIAGNOSTIC_MATCHED')
             and type(private) is dict and set(private)==set(range(32)) and all(type(k) is int for k in private))
        roster=[]
        for i in range(32):
            pair=private[i]
            need(type(pair) in (tuple,list) and len(pair)==2 and all(count(v,MAX_UINT) for v in pair)
                 and pair[0]<pair[1] and (not roster or roster[-1][1]<=pair[0]))
            roster.append(tuple(pair))
        # Verify the original typed raw fields too, including declarations and
        # any additional positive PID contradiction, without inventing scope.
        decoded=observations(nxml,t,capture,sha,table_out(t['toc_ordinal']))
        need(type(decoded) is list and len(decoded)==32)
        for i,r in enumerate(decoded):
            need(r['time']==roster[i] and r.get('capture-b') is True and r.get('capture-e') is True
                 and r.get('call-b')==r.get('call-e')==i
                 and not any(r.get(k) is not None and r[k]!=pid for k in
                             ('process','thread','start-thread','end-thread')))
            # Only a veto on the independently verified native roster. A
            # supplementary definition cannot supply a missing direct PID.
            if any(k in r for k in ENDPOINT_PROCESSES):
                need(all(r[k]==pid for k in ENDPOINT_PROCESSES if k in r)
                     and (bound==0 or r.get('process')==pid))
        out['native'].update(state=state,calls=32,pid_bound=bound)
        candidates=[t for t in idx['tables'] if t['schema']==SCHEMA]
        if len(candidates)>MAX_PROJECTIONS:raise Limit()
        total=0;selected=[]
        for item in candidates:
            ordinal=item['toc_ordinal'];need(positive(ordinal,512))
            q=table_output(ordinal,'NOT_EXPORTED');out['builtin'].append(q)
            if item.get('status') not in ('rows','empty'):continue
            q['state']='UNAVAILABLE'
            try:
                need(re.fullmatch(r'table-[0-9]+\.xml',item['file']) and count(item['rows'],MAX_ROWS))
                p=folder/item['file'];digest(p,item['sha256'],sha,MAX_BYTES)
                total+=p.stat().st_size;selected.append((item,q,p))
            except Limit:q['state']='SCOPE_LIMIT'
            except Exception:pass
        if total>MAX_TOTAL:raise Limit()
        # Missing sibling exports prevent a complete bound family; never merge
        # overlapping views or choose the prettiest one.
        if len(selected)==len(candidates) and selected:
            xml_bind(folder,{'tables':candidates},require_selector_echo=True,hosted_toc=root)
            for item,q,p in selected:
                try:
                    detail=table_out(q['ordinal'])
                    rows=observations(p,item,capture,sha,detail,
                                      diagnostic_pid=pid if endpoint_details is not None else None)
                    need(detail['state'] in TABLE_STATES)
                    q.update(state=detail['state'],rows=detail['rows'],
                             endpoint_process_calls=detail['endpoint_process_calls'])
                    if rows is not None:count_join(rows,q,pid,sids,roster)
                    record_endpoint_details(collected if endpoint_details is not None else None,
                                            rows,q,pid,roster,basis='NATIVE_INTERVAL')
                except Limit:q.update(table_output(q['ordinal'],'SCOPE_LIMIT'))
                except Exception:q.update(table_output(q['ordinal']))
        # Final digest checks erase any previously accumulated positive count on
        # a changed source. No hashes, IDs, capture, or raw times leave this module.
        for item,q,p in selected:digest(p,item['sha256'],sha,MAX_BYTES)
        digest(nxml,native_proof['xml_sha256'],sha,MAX_XML);digest(ntoc,stamp,sha,MAX_XML)
        digest(toc,stamp,sha,MAX_BYTES);digest(calls,receipt_stamp,sha,MAX_BYTES);digest(ip,index_stamp,sha,MAX_BYTES)
        out['state']='DESCRIPTIVE_ONLY'
        if endpoint_details is not None:
            try:endpoint_details.extend(collected)
            except Exception:pass
        return out
    except Limit:return output('SCOPE_LIMIT')
    except Exception:return output()
