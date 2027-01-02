"""Nonqualifying Apple interval inventory. Neither a decoder of model identity
nor a new strict evidence source. See docs/ane-interval-detection.md.
"""
from pathlib import Path
import hashlib
import re
import xml.etree.ElementTree as ET
from witness_v2 import INTERNAL_ANE, verify_instances

# Observed layouts only. Do not equate any suffix, ordinal or fmt with ownership.
COLS=(('start','start-time'),('duration','duration'),('channel-name','ane-event-name'),
      ('event-depth','metal-nesting-level'),('event-label','formatted-label'),
      ('state','gpu-state'),('color','render-buffer-depth'))
NUM=re.compile(r'0|[1-9][0-9]{0,19}')
IDENT=re.compile(r'[1-9][0-9]{0,19}')
CAP=8*1024*1024

def require(test):
    if not test:raise ValueError('unsupported interval input')

def uint(s):
    require(type(s) is str and NUM.fullmatch(s) and int(s)<2**64)
    return int(s)

def decode(node):
    """Only call after provenance checks. Never return raw labels, ids or times."""
    schema=node[0]
    require(tuple((c.findtext('mnemonic'),c.findtext('engineering-type')) for c in schema)==COLS
            and all(c.tag=='col' and [e.tag for e in c]==['mnemonic','name','engineering-type']
                    for c in schema))
    ids={}
    def resolve(el,role):
        require(el.tag==role[-1] and not (el.tail or '').strip())
        if 'ref' in el.attrib:
            ident=el.get('ref')
            require(IDENT.fullmatch(ident) and set(el.attrib)<={'ref','fmt'} and not len(el)
                    and not (el.text or '').strip() and ident in ids and ids[ident][0]==role)
            return ids[ident][1]
        require(set(el.attrib)<={'id','fmt'})
        ident=el.get('id')
        if ident is not None:
            require(IDENT.fullmatch(ident) and int(ident)<2**64 and ident not in ids)
            ids[ident]=(None,None)
        if el.tag=='formatted-label':
            require(not (el.text or '').strip() and 1<=len(el)<=16
                    and all(c.tag in ('string','narrative-text') for c in el))
            value=tuple((c.tag,resolve(c,role+(c.tag,))) for c in el)
        else:
            require(not len(el) and isinstance(el.text,str) and len(el.text)<=1024)
            value=el.text
        if ident is not None:ids[ident]=(role,value)
        return value
    predictions=0
    for row in node[1:]:
        require(row.tag=='row' and len(row)==len(COLS))
        a,d,channel,depth,label,state,color=[resolve(c,(j,t)) for j,(c,(_,t)) in enumerate(zip(row,COLS))]
        a,d=uint(a),uint(d)
        uint(depth);uint(color)
        require(d>0 and a+d<2**64 and channel=='Apple Neural Engine' and state=='Active')
        if label==(('string','Neural Engine'),('narrative-text',' Prediction')):predictions+=1
    return predictions

def bound(path,stamp):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size<=CAP)
    raw=path.read_bytes()
    require(len(raw)<=CAP and hashlib.sha256(raw).hexdigest()==stamp and b'<!' not in raw
            and b'\x00' not in raw)
    return raw

def classify(folder,index):
    # Return diagnostic counts only. UNKNOWN/UNAVAILABLE must never imply zero.
    out=dict(schema='ane-interval-candidate/1',placement='UNRESOLVED',
             owner='UNKNOWN',event_loss='UNKNOWN',qualification='NOT_ELIGIBLE')
    stage='DIRECTORY'
    try:
        folder=Path(folder)
        require(folder.is_dir() and not folder.is_symlink())
        tables=index['tables']
        toc=folder/'toc.xml'
        before=bound(toc,index['toc_sha256'])
        root=ET.fromstring(before)
        require(root.tag=='trace-toc' and len(root.findall('run'))==1 and len(list(root.iter('run')))==1
                and len(root.findall('./run/data'))==1 and len(root.findall('./run/data/table'))==len(tables))
        verify_instances(root,tables)
        require(before==bound(toc,index['toc_sha256']))
        hits=[t for t in tables if t['schema'].casefold()==INTERNAL_ANE]
        if not hits:return dict(out,state='NOT_LISTED')
        if len(hits)!=1:return dict(out,state='MULTIPLE_CANDIDATES',instances=len(hits))
        t=hits[0]
        if t['schema']!=INTERNAL_ANE:return dict(out,state='UNRECOGNIZED_LAYOUT')
        if t.get('status') not in ('rows','empty'):return dict(out,state='NOT_EXPORTED')
        stage='EXPORT'
        require(t['matching_tables']==1 and type(t['export']['exit']) is int and t['export']['exit']==0
                and type(t['rows']) is int and 0<=t['rows']<=32768 and bool(t['rows'])==(t['status']=='rows')
                and re.fullmatch('table-[0-9]+[.]xml',t['file']))
        path=folder/t['file']
        raw=bound(path,t['sha256'])
        doc=ET.fromstring(raw)
        stage='IDENTITY'
        require(doc.tag=='trace-query-result' and len(doc)==1 and doc[0].tag=='node')
        node=doc[0]
        ordinal=t['toc_ordinal']
        require(type(ordinal) is int and 1<=ordinal<=len(tables))
        require(node.get('xpath') in (t['xpath'],f'//trace-toc[1]/run[1]/data[1]/table[{ordinal}]')
                and len(node)==t['rows']+1 and node[0].tag=='schema' and node[0].get('name')==INTERNAL_ANE)
        stage='LAYOUT'
        n=decode(node)
        stage='RECHECK'
        require(raw==bound(path,t['sha256']) and before==bound(toc,index['toc_sha256']))
        return dict(out,state='INTERVALS_PRESENT_OWNER_UNKNOWN' if t['rows'] else 'RECOGNIZED_EMPTY',
                    rows=t['rows'],generic_prediction_rows=n)
    except Exception:
        return dict(out,state='UNRECOGNIZED_LAYOUT' if stage=='LAYOUT' else 'UNAVAILABLE',stage=stage)
