"""One controlled XPath contrast, never a new recording or an alternate verdict."""
from pathlib import Path
import re, shutil, tempfile
import xml.etree.ElementTree as ET
from hosted_table_survey import digest, inspect, require, single
from witness_v2 import verify_instances

def compare(context,recheck,invoke,*,space=shutil.disk_usage):
    stage='INPUT_RECHECK'
    out=dict(schema='hosted-selector-pair/1',scope='SAME_SAVED_TRACE_ONLY',
             placement='UNRESOLVED',event_loss='UNKNOWN',attempts=0)
    try:
        require(recheck()=='RECHECKED')
        dual,folder,idx,receipt=context
        folder=Path(folder)
        trace=folder/'activity.trace'
        require(dual.data['recording']=='ONE_SAVED_TRACE' and trace.is_dir()
                and not trace.is_symlink() and not folder.is_symlink())
        stage='DIRECTORY'
        raw=single(folder/'toc.xml',16*1024**2)
        require(digest(raw)==idx['toc_sha256'])
        toc=ET.fromstring(raw)
        tables=idx['tables']
        require(len(toc.findall('./run/data'))==1 and 1<=len(tables)<=512)
        verify_instances(toc,tables)
        stage='SELECT'
        core,=[t for t in tables if t['schema'] in ('coreml-os-signpost','core-ml-os-signpost')]
        require(core['status']=='empty' and core['rows']==0 and core['matching_tables']==1)
        positives=dual.data['typed']['exact_table_ordinals']
        require(type(positives) is list and positives and all(type(i) is int for i in positives))
        point=min((t for t in tables if t['schema']=='os-signpost' and t['status']=='rows'
                   and t['rows']>=64 and t['toc_ordinal'] in positives),key=lambda t:t['toc_ordinal'])
        with tempfile.TemporaryDirectory(prefix='selector-probe-',dir=folder) as temp:
            for role,t in (('control',point),('coreml',core)):
                stage=role.upper()+'_ORIGINAL'
                require(re.fullmatch('table-[0-9]+[.]xml',t['file']) and type(t['export']['exit']) is int and t['export']['exit']==0)
                path=folder/t['file']
                old=single(path)
                require(digest(old)==t['sha256'])
                base=inspect(old,t,toc,None,None)
                require(base['rows']==t['rows'] and base['width']>0 and not base['uneven'])
                stage=role.upper()+'_DISK'
                require(space(folder).free>=1024**3)
                # Build a positional query from the independently checked ordinal.
                # Never evaluate or forward the response's XPath or other XML data.
                ordinal=t['toc_ordinal']
                require(type(ordinal) is int and 1<=ordinal<=len(tables))
                query=f'//trace-toc[1]/run[1]/data[1]/table[{ordinal}]'
                dest=Path(temp)/(role+'.xml')
                stage=role.upper()+'_EXPORT'
                out['attempts']+=1
                r=invoke(['/usr/bin/xcrun','xctrace','export','--input',str(trace),'--xpath',query,
                          '--output',str(dest)],Path(temp)/(role+'.log'),30)
                if r.get('cleanup_issues'):return dict(out,state='UNAVAILABLE',stage=stage,cause='CLEANUP')
                if type(r.get('exit')) is not int or r['exit']!=0:
                    cause='TIMEOUT' if r.get('reason')=='timeout' else 'TOOL_FAILURE'
                    return dict(out,state='UNAVAILABLE',stage=stage,cause=cause)
                stage=role.upper()+'_BIND'
                newer=single(dest)
                alt=inspect(newer,t,toc,None,None)
                require(not alt['uneven'] and alt['width']==base['width'])
                left,right=[ET.fromstring(b)[0] for b in (old,newer)]
                require(ET.tostring(left[0])==ET.tostring(right[0]))
                require(single(path)==old and single(dest)==newer)
                # Ignore only the validated selector attribute when comparing
                # parsed payloads. Still expose byte equality separately.
                for node in (left,right): del node.attrib['xpath']
                same=ET.tostring(left)==ET.tostring(right)
                out[role]=dict(same_parsed_node=same,ordinary_rows=base['rows'],positional_rows=alt['rows'],
                               columns=base['width'],same_file_bytes=old==newer)
                if role=='control':
                    # Require all parsed rows and metadata, not just a count.
                    stage='CONTROL_PAYLOAD'
                    require(same)
        stage='FINAL_RECHECK'
        require(single(folder/'toc.xml',16*1024**2)==raw and recheck()=='RECHECKED')
        return dict(out,state='POSITIONAL_HAS_ROWS' if out['coreml']['positional_rows'] else 'BOTH_EMPTY')
    except Exception:
        return dict(out,state='UNAVAILABLE',stage=stage,cause='CHECK_FAILED')

def run(j,out,write_once,log):
    from record import invoke
    result=compare(j.inner_context,j.bracket_recheck,invoke)
    write_once(out/'selector-pair-details.json',result)
    message='Same-trace selector contrast: '+result['state']+'; exports='+str(result['attempts'])
    for k in ('stage','cause'):
        if k in result:message+=f'; {k}='+result[k]
    for k in ('control','coreml'):
        if k in result:
            row=result[k]
            message+=f"; {k} name/position={row['ordinary_rows']}/{row['positional_rows']} rows, same bytes={row['same_file_bytes']}, same node={row['same_parsed_node']}"
    log(message+'; diagnostic only.')
