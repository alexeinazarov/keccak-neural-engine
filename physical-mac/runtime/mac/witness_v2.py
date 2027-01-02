"""Structural preflight, version 2.1. No automatic PASS or fallback determination.
The input is independently decoded evidence, never manufactured from plan names.
The XML export validates provenance/locators only, not the decoder's semantics.
Rows use relative trace nanoseconds. Host clock values remain receipt nanoseconds.
"""
from pathlib import Path
from collections import defaultdict
import re, json, hashlib, xml.etree.ElementTree as ET
VERSION='strict-witness/2.1'
FAMILIES={
 'ane':{'ane-hw-intervals','neural-engine-hw-intervals'},
 'coreml':{'coreml-os-signpost','core-ml-os-signpost'},
 'os':{'os-signpost','ossignpostintervals','os-signpost-intervals'},
 'os_args':{'os-signpost-arg'},
 'gpu':{'metal-gpu-intervals'},
 'gpu_submit':{'metal-application-command-buffer-submissions'},
 'cpu':{'time-profile'},
 'process':{'process-info','thread-info'},
 'loss':{'data-loss','lost-events','dropped-events','trace-loss'}}
def need(v,reason):
    if not v:raise ValueError(reason)
def intval(i):
    need(type(i) is int,'integer expected');return i
def fingerprint(f):
    with f.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()
# Observed in independent Instruments exports, not a strict source alias.
# Preserve a separate nonqualifying inventory even for an empty or unfamiliar layout.
INTERNAL_ANE = 'ane-hw-intervals-internal'

def family_table(tables):
    out={}
    for f,known in FAMILIES.items():
        a=[i for i in tables if i['schema'].casefold() in known]
        bad=[i for i in a if i['status'] not in ('rows','empty') or i.get('matching_tables',1)!=1 and not i.get('instance')]
        state=('absent' if not a else 'partial_or_ambiguous' if bad else
               'present_rows' if any(i['rows']>0 for i in a) else 'present_empty')
        out[f]=dict(state=state,items=len(a),observed_rows=sum(i.get('rows',0) for i in a),attribution='unknown')
    candidates=[i for i in tables if i['schema'].casefold()==INTERNAL_ANE]
    if candidates:
        ane=out['ane']
        # Never inflate canonical counts or infer nonempty hardware evidence
        # from a schema spelling. This state cannot satisfy present_rows.
        if ane['state']=='absent':ane['state']='candidate_only'
        ane['candidate_items']=len(candidates)
        ane['candidate_export_rows']=(sum(i['rows'] for i in candidates)
            if all(i.get('status') in ('rows','empty') and type(i.get('rows')) is int
                   and 0<=i['rows'] and bool(i['rows'])==(i['status']=='rows')
                   for i in candidates) else None)
        ane['candidate_attribution']='unknown'
    return out
def identities(root):
    # One-based physical position inside each run. Key is run, schema, same-schema rank.
    ids={};counts=defaultdict(int);runs=set()
    for r in root.iter('run'):
        rid=r.get('number','')
        need(rid.isdigit() and rid not in runs,'duplicate or invalid run');runs.add(rid)
        for pos,t in enumerate(r.findall('./data/table'),1):
            schema=t.get('schema','')
            counts[(rid,schema)]+=1
            # Never include TOC attrs themselves in the report. Order is part of identity.
            attrs=json.dumps(dict(t.attrib),sort_keys=True,separators=(',',':')).encode()
            ids[rid,schema,counts[rid,schema]]=dict(toc_ordinal=pos,attributes_sha256=hashlib.sha256(attrs).hexdigest())
    return ids
def _requested_instances(ids,items):
    seen=set()
    for i in items:
        r,s,n=i['run'],i['schema'],intval(i['instance'])
        ident=(r,s,n);need(ident in ids and ident not in seen,'TOC instance');seen.add(ident)
        need(all(i.get(k)==v for k,v in ids[ident].items()),'TOC identity changed')
        need(i['matching_tables']==sum(1 for rr,ss,_ in ids if rr==r and ss==s),'instance multiplicity')
        if i['status']=='outside_filter':continue
        need(i['status']!='unrecognized_schema','unsupported selector')
        xpath=f'/trace-toc/run[@number="{r}"]/data/table[@schema="{s}"]'
        if i['matching_tables']>1:xpath+=f'[{n}]'
        need(i.get('xpath')==xpath,'ambiguous XPath')
    return seen

def verify_instances(toc,items):
    ids=identities(toc)
    need(len(_requested_instances(ids,items))==len(ids)>0,'incomplete TOC')

def _control_instances(folder,index):
    # Re-derive each requested selector from the retained, byte-bound TOC.
    # A bound file is not a census: inspect_transport separately checks completeness.
    import io
    path=folder/'toc.xml'
    need(not path.is_symlink() and path.is_file() and path.stat().st_size<=16*1024**2,'unsafe TOC')
    raw=path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==index.get('toc_sha256'),'toc digest')
    stack=[];run=data=False
    parser=ET.iterparse(io.BytesIO(raw),events=('start','end','start-ns'))
    for ev,el in parser:
        if ev=='end':
            stack.pop();continue
        need(ev=='start' and len(stack)<256 and '}' not in el.tag and
             not any('}' in a for a in el.attrib),'TOC depth or namespace')
        need((not stack)==(el.tag=='trace-toc'),'noncanonical TOC')
        if el.tag=='run':
            need(not run and stack==['trace-toc'] and re.fullmatch('[0-9]{1,9}',el.get('number','')),
                 'multiple trace runs or invalid run')
            run=True
        if el.tag=='data':
            need(not data and stack==['trace-toc','run'],'noncanonical data')
            data=True
        if el.tag=='table':
            need(stack==['trace-toc','run','data'] and re.fullmatch('[a-zA-Z0-9._-]+',el.get('schema','')),
                 'noncanonical table')
        stack.append(el.tag)
    ids=identities(parser.root)
    need(0<len(ids)<=512 and index['tables'],'TOC scope')
    for i in index['tables']:
        intval(i['toc_ordinal']);intval(i['matching_tables'])
        if i['status']!='outside_filter':
            need(i['status'] in ('rows','empty'),'partial export')
            intval(i['rows']);intval(i['export']['exit'])
    _requested_instances(ids,index['tables'])

def xml_bind(folder,index,*,require_selector_echo=False,progress=None,hosted_toc=None,
             physical_control=False):
    if physical_control:
        need(physical_control is True and require_selector_echo is True and hosted_toc is None,
             'invalid control binding mode')
        _control_instances(folder,index)
    structured=physical_control or hosted_toc is not None
    events=('start','end','start-ns') if physical_control else ('start','end')
    # Limit to files in the recorder folder. Recheck even the empty tables.
    files={};seen=set();groups=defaultdict(list)
    if progress is None:progress={}
    for i in index['tables']:
        n=i.get('toc_ordinal')
        progress.update(code='INSTANCE',ordinal=n if type(n) is int and 1<=n<=512 else 0)
        k=(i['run'],i['schema']);n=i.get('instance',1)
        need((k,n) not in seen,'duplicate TOC instance');seen.add((k,n))
        groups[k].append((n,i['matching_tables']))
        if i['status']=='outside_filter':continue
        progress['code']='RESULT'
        need(i['status'] in ('rows','empty') and i['export']['exit']==0,'partial export')
        progress['code']='FILE'
        name=i['file'];need(re.fullmatch(r'table-[0-9]+\.xml',name) and name not in files,'file alias')
        path=folder/name
        progress['code']='HASH'
        need(not path.is_symlink() and path.is_file() and fingerprint(path)==i['sha256'],'xml hash')
        if physical_control:
            size=path.stat().st_size
            need(size<=256*1024**2 and ('bytes' not in i or intval(i['bytes'])==size),'xml size')
        progress['code']='XML_PARSE'
        count=0;nodes=0;inside=False;inrow=False;stack=[];declaration=None;echo=None
        for ev,el in ET.iterparse(path,events=events):
            if ev=='start-ns':raise ValueError('XML namespace')
            tag=el.tag.split('}')[-1]
            if ev=='start':
                if structured:
                    need(len(stack)<256 and tag==el.tag and not any('}' in a for a in el.attrib),
                         'XML depth or namespace')
                    if physical_control and stack==['trace-query-result']:
                        need(tag=='node','noncanonical result')
                    if tag=='node':
                        need(stack in ([],['trace-query-result']),'noncanonical node')
                    if tag=='schema':
                        progress['code']='SCHEMA_DIFFERENCE'
                        need(stack and stack[-1]=='node' and declaration is None and
                             el.get('name')==i['schema'],'unbound schema declaration')
                        declaration=el.get('name')
                    stack.append(tag)
                if tag=='node':
                    nodes+=1;inside=True;progress['code']='ECHO'
                    if require_selector_echo:
                        need('xpath' in el.attrib,'missing XML selector echo')
                    if 'xpath' in el.attrib:
                        if physical_control:
                            # Never evaluate XPath or accept any other hosted dialect.
                            # Absolute ordinal counts *all* table siblings, including excluded ones.
                            expected=f'//trace-toc[1]/run[1]/data[1]/table[{i["toc_ordinal"]}]'
                            if el.get('xpath')==expected:
                                need(stack==['trace-query-result','node'],'noncanonical positional node')
                                echo='POSITIONAL'
                            else:
                                need(el.get('xpath')==i['xpath'],'foreign or noncanonical XML selector')
                        elif hosted_toc is None:
                            need(el.get('xpath')==i.get('xpath'),'foreign or noncanonical XML selector')
                        else:
                            # Only hosted diagnostics opt into the broader spelling set.
                            from hosted_echo import classify, ACCEPT
                            echo=classify(el.get('xpath'),i,hosted_toc)
                            need(echo in ACCEPT,'unbound XML selector')
                            if echo=='POSITIONAL':
                                need(stack==['trace-query-result','node'],'noncanonical positional node')
                    progress['code']='XML_PARSE'
                if physical_control and echo=='POSITIONAL' and len(stack)==3:
                    need(tag in ('schema','row'),'unexpected positional child')
                if tag=='row':
                    progress['code']='ROW_SCOPE'
                    if physical_control:need(len(stack)>=2 and stack[-2]=='node','noncanonical row')
                    if echo=='POSITIONAL':
                        need(stack==['trace-query-result','node','row'] and declaration==i['schema'],
                             'positional row before declaration or not direct')
                    need(inside and not inrow,'unscoped or nested XML row');count+=1;inrow=True
                    progress['code']='XML_PARSE'
            else:
                if structured:stack.pop()
                if tag=='row':inrow=False
                if tag=='node':inside=False
                el.clear()
        progress['code']='ROW_COUNT'
        need(count==i['rows'] and (count>0)==(i['status']=='rows'),'row count')
        progress['code']='NODE_COUNT'
        need(nodes==1,'unknown instance selection')
        if echo=='POSITIONAL':
            progress['code']='SCHEMA_DIFFERENCE'
            need(declaration==i['schema'],'unbound schema declaration')
        files[name]=(i['schema'],count)
    progress.update(code='MULTIPLICITY',ordinal=0)
    for a in groups.values():
        need(sorted(a)==[(j+1,len(a)) for j in range(len(a))],'incomplete instances')
    return files
def calibration(calls,marks,token,mode):
    need(len(calls)==len(marks)>=4,'signpost count')
    need(re.fullmatch('[a-f0-9]{32}',token),'capture token')
    ids=set();windows=[];last=-1;hostend=-1
    for i,(c,m) in enumerate(zip(calls,marks)):
        label='Prediction' if mode=='predict' else 'KnownControl'
        need(m['name']==label and intval(m['iteration'])==intval(c['iteration'])==i and m['mode']==mode,'signpost identity')
        need(c['enabled'] is True and c['token']==m['token']==token,'disabled or wrong capture')
        need(intval(m['id'])>0 and m['id'] not in ids and intval(m['end_id'])==m['id'],'signpost id')
        ids.add(m['id'])
        b,e=map(intval,(m['begin'],m['end']))
        a,s,t,z=map(intval,(c['outer_begin'],c['start_ns'],c['end_ns'],c['outer_end']))
        need(last<=b<e and hostend<=a<=s<t<=z,'clock order')
        last=e;hostend=z
        windows.extend([(a-b,s-b),(t-e,z-e)])
    # Train on even numbered calls. Propagate this entire interval to executions.
    # Require compatibility of all held-out brackets with a single common offset.
    train=[x for j,x in enumerate(windows) if j%4<2]
    lo=max(x for x,y in train);hi=min(y for x,y in train)
    need(max(x for x,y in windows)<=min(y for x,y in windows),'held-out or clock inconsistency')
    return lo,hi
def row_family(files,x,role):
    """Check locator bounds and rule out impossible source roles; not a decoder."""
    f,sep,t=x.partition('#')
    need(f in files and sep and re.fullmatch('[1-9][0-9]*',t) and int(t)<=intval(files[f][1]),'bad row')
    schema=files[f][0].casefold()
    need(schema!=INTERNAL_ANE,'unqualified ANE candidate is not an evidence source')
    if role=='sign':need(schema in FAMILIES['os'],'wrong app schema')
    if role=='loss':need(schema in FAMILIES['loss'],'wrong loss schema')
    if role in ('map','exec','join'):
        need(schema not in FAMILIES['os']|FAMILIES['os_args']|FAMILIES['cpu']|FAMILIES['loss']
             |FAMILIES['process']|FAMILIES['gpu_submit'],'unsupported evidence role')
    if role=='map':need(schema not in FAMILIES['ane']|FAMILIES['gpu'],'hardware interval is not a map')
    return schema

def validate(calls,mode,doc,files,nops,device,target=False):
    """Check normalized traces using the whole even-call calibration uncertainty.
    Return human-review flags. No public raw semantic decoder is assumed."""
    need(doc['schema']==VERSION and doc['mode']==mode and mode in ('predict','cpu','gpu'),'wrong schema or mode')
    need(doc['process'] and doc['loss']=='checked_zero' and doc['complete_inventory'] is True,'loss or incomplete inventory')
    need(doc['compiled'] and doc['ops'] and type(nops) is int and nops>0,'unbound graph')
    roles={};signs={};used=set();origin={};maps={};executed=set()
    def loc(x,role):
        row_family(files,x,role)
        need(roles.setdefault(x,role)==role,'cross-role reuse')
        return x
    for l in doc['loss_locators']:loc(l,'loss')
    need(doc['loss_locators'],'no loss evidence')
    marks=doc['marks'];lo,hi=calibration(calls,marks,doc['capture'],mode)
    for i,m in enumerate(marks):
        need(m['process']==doc['process'] and m['subsystem']=='org.keccak.study' and m['category']=='Permutation','wrong producer')
        for side in ['begin_row','end_row']:
            l=loc(m[side],'sign')
            need(l not in used,'duplicate endpoint');used.add(l)
        signs[i]=m['begin_row']
    for m in doc['mapping']:
        loc(m['row'],'map')
        need(m['program']==doc['compiled'] and m['ops']==doc['ops'] and m['basis']=='observed_partition','static or foreign mapping')
        seg=m['segment'];need(seg and seg not in maps,'duplicate segment')
        members=m['members']
        need(members and all(0<=intval(x)<nops for x in members) and len(set(members))==len(members),'op set')
        maps[seg]=m
    need(len({m['row'] for m in maps.values()})==len(maps),'mapping row reused')
    seen=[set() for _ in calls];findings=[];records=[];requests={};iterations={}
    for e in doc['executions']:
        i=intval(e['iteration']);need(0<=i<len(calls),'bad call')
        need(e['process']==doc['process'] and e['capture']==doc['capture'] and e['program']==doc['compiled'],'foreign execution')
        need(type(e['request']) is str and e['request'].strip() and requests.setdefault(e['request'],i)==i and iterations.setdefault(i,e['request'])==e['request'],'ambiguous request')
        need(intval(e['sign_id'])==marks[i]['id'] and e['kind']=='completed_computation','not call-linked computation')
        row=loc(e['row'],'exec')
        need(row not in origin,'execution reused');origin[row]=i
        causal=loc(e['join_row'],'join')
        need(causal not in origin,'request link reused');origin[causal]=i
        m=maps[e['segment']];executed.add(e['segment'])
        a=intval(e['start']);b=intval(e['end']);c=calls[i]
        need(marks[i]['begin']<=a<b<=marks[i]['end'],'outside app interval')
        need(c['start_ns']<=a+lo and b+hi<=c['end_ns'],'not robust to clock uncertainty')
        d=e['device']
        need(d in ('CPU','GPU','ANE') and d==m['device'],'unknown or conflicting device')
        family=files[row.split('#')[0]][0].casefold()
        for key,expected in (('ane','ANE'),('gpu','GPU')):
            if family in FAMILIES[key]:need(d==expected,'contradictory execution schema')
        if d!=device:
            need(target and device=='ANE' and d in ('CPU','GPU'),'bad control')
            findings.append((i,d,row))
        members=sorted(m['members'])
        need(seen[i].isdisjoint(members),'duplicate op ownership');seen[i].update(members)
        # One segment can cover multiple disjoint ranges. Keep exact membership.
        start=prev=members[0]
        for x in members[1:]+[None]:
            if x!=prev+1:
                records.append((i,d,start,prev,signs[i],row,m['row'],a+lo,b+hi));start=x
            prev=x
    need(executed==set(maps) and all(z==set(range(nops)) for z in seen),'incomplete map')
    return (lo,hi),findings,records
def check(folder,idx,calls,review,nops,device,target,raw):
    from eligibility import eligible
    eligible(folder.parent,idx,json.loads((folder/'traced.json').read_text()),folder)
    f=folder/'decoded-v2.json'
    need(not f.is_symlink() and fingerprint(f)==review['decoded_sha256'],'unbound decode')
    doc=json.loads(f.read_text());binding=json.loads((folder.parent/'binding.json').read_text())
    need(idx['protocol']==VERSION and review['protocol']==VERSION and doc['binding']==idx['binding'],'binding')
    need(doc['capture']==json.loads((folder/'traced.json').read_text())['capture'],'capture')
    program_id=binding['compiled_sha256'] if idx['mode']=='predict' else idx['binary']
    operation_id=binding['ops_sha256'] if idx['mode']=='predict' else 'known-'+idx['mode']+'-1'
    need(doc['compiled']==program_id and doc['ops']==operation_id,'graph identity')
    need(idx['toc_instances']==len(idx['tables']),'TOC length')
    need(len({x['run'] for x in idx['tables']})==1,'multiple trace runs')
    need(not idx.get('unexported') or review.get('omissions_checked_irrelevant') is True,'unexamined exclusions')
    need(doc['index']==review['index'] and doc['raw_trace']==review['raw_trace'],'trace identity')
    need(all(review.get(k) is True for k in ('payloads_verified','causal_links_verified','no_unresolved_partitions','no_event_loss','complete_computational_coverage')),'independent inspection incomplete')
    need(fingerprint(folder/'toc.xml')==idx['toc_sha256'],'toc digest')
    # Reconcile run/schema multiplicities directly against the retained TOC.
    from collections import Counter
    toc=ET.parse(folder/'toc.xml').getroot()
    expected=Counter((r.get('number',''),t.get('schema','')) for r in toc.iter('run') for t in r.findall('./data/table'))
    need(expected and expected==Counter((t['run'],t['schema']) for t in idx['tables']),'TOC differs')
    verify_instances(toc,idx['tables'])
    files=xml_bind(folder,idx)
    offset,findings,records=validate(calls,idx['mode'],doc,files,nops,device,target)
    fields='iteration device first_op last_op signpost execution mapping start_ns end_ns'.split()
    need([tuple(r[k] for k in fields) for r in raw]==[tuple(map(str,z)) for z in records],'CSV not the decoded map')
    # Gate cannot interpret unseen XML. Never let a self-authored input alone declare FAIL.
    need(not findings,'candidate target fallback requires independent semantic adjudication '+repr(findings[:3]))
    return offset
