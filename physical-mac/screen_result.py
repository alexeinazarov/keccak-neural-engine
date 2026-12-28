"""Adapted from Astra independent 26 Dec 2026 intake screen.
Fail-closed, read-only consistency check against independently authenticated kit.
Complete ordinary cells only; diagnostics/rare provenance are private review material.
No file writes, publication permission, hardware attestation or placement verdict."""
import math,sys,stat,hashlib,io,zipfile,datetime,collections,re,json,uuid,statistics,random
from pathlib import Path
from receipt import read_archive,hardware_provenance
from import_result import inspect,compare_kit,VECTOR_SHA256
from protocol import cohort,DEVICES,GPU
from verify_bundle import verify
import csv
UNKNOWN='NOT DEMONSTRATED'
def need(b):
    if not b:raise ValueError('review required')
def keys(obj,s):need(type(obj) is dict and set(obj)==set(s.split()))
def sha(v):return hashlib.sha256(v).hexdigest()
def digest(v):return sha(json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
def ishash(s):return bool(type(s)==str and re.fullmatch('[a-f0-9]{64}',s))
def pos(n):return type(n) is int and n>0
def success(x):return type(x) is int and x==0
def unique(items):
    d=dict(items);need(len(items)==len(d));return d
def finite(s):
    v=float(s);need(math.isfinite(v));return v
def decode(b):
    return json.loads(b.decode('utf-8'),object_pairs_hook=unique,parse_constant=finite,parse_float=finite)
def payload(a):
    with open(a,'rb') as f:z=f.read(32*1024**2+1)
    need(len(z)<=32*1024**2 and z.startswith(b'PK\x03\x04'))
    data,objects,_=read_archive(io.BytesIO(z))
    return data,objects

def anchors(kit):
    verify(kit)
    b=decode((kit/'BUILD.json').read_bytes())
    result={'build_sha256':sha((kit/'BUILD.json').read_bytes()),'lock_sha256':sha((kit/'study/requirements-mac.lock').read_bytes()),'models':{}}
    for lab in b['packages']:
        d=kit/'artifacts'/lab;prog=decode((d/'build.json').read_bytes())['stats'];m={'vectors_sha256':VECTOR_SHA256[lab],'program_sha256':digest(prog),'ops_sha256':sha((d/'ops.json').read_bytes())}
        if lab!='Control':
            mode='scalar_reference' if decode((d/'tests.json').read_bytes()).get('reference_only') else 'eager'
            with (d/'case-hashes.csv').open() as f:pairs=[[z['tensor_in'],z['tensor_out']] for z in csv.DictReader(f) if z['path']==mode]
            need(pairs);m.update(event_count=len(pairs),events_sha256=digest(pairs))
        result['models'][lab]=m
    return result

def tech(v):
    # Free-text and arbitrary private data never pass a fully automated screen.
    if v is None or type(v) in (int,float):return True
    if not isinstance(v,str) or len(v)>200 or not re.fullmatch(r'[A-Za-z0-9 ._(),+:/\n-]*',v):return False
    if re.search(r'(?:\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b|\b[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\b|/Users/|/home/)',v):return False
    return True

def safe_token(v):return isinstance(v,str) and len(v)<=160 and bool(re.fullmatch(r'[A-Za-z0-9_.-]+',v))
def hardware(h,anchors,build):
    need(h['lock']==anchors['lock_sha256'] and h['probe']==build['binary_sha256'] and h['machine']=='arm64')
    need(h['ct']=='9.0' and h['numpy']=='2.3.5' and h['torch']=='2.7.0' and re.fullmatch(r'3\.12\.\d+',h['python']))
    need(ishash(h['compiler']) and h['os'] and h['build'] and h['xcode'] and h['sdk'] and h['swift'])
    for k in h:
        if k.startswith('hw.'):
            need(re.fullmatch(r'hw\.(?:model|cpufamily|cputype|cpusubtype|byteorder|memsize|ncpu|cachelinesize|pagesize|nperflevels|optional\.(?:neon|arm\.FEAT_SHA(?:3|256))|(?:perflevel(?:[0-9]|1[0-5])\.)?(?:logicalcpu|physicalcpu|l1dcachesize|l1icachesize|l2cachesize|l3cachesize|cpusperl2|cpusperl3))',k))
        else:need(k in 'machine lock probe compiler ct numpy torch all available all_device_details available_device_details os build sdk xcode swift hardware_inventory python machdep.cpu.brand_string kern.hv_vmm_present'.split())
    for k,val in h.items():
        # sysctl prints hw.cpufamily as a signed 32-bit integer, so real chips can report it as negative.
        if k.startswith('hw.') and k!='hw.model':need(val is None or isinstance(val,str) and (val=='' or re.fullmatch(r'-?[0-9]+' if k=='hw.cpufamily' else r'[0-9]+',val)))
    need(h['hw.model'] is not None and re.fullmatch(r'[A-Za-z]+[0-9]+,[0-9]+',h['hw.model']))
    need(re.fullmatch(r'Apple [A-Za-z0-9][A-Za-z0-9 ()+-]{0,40}',h['machdep.cpu.brand_string']))
    need(h.get('kern.hv_vmm_present') in ('0','1','',None))
    for k in ('os','sdk'):need(re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,2}',h[k]))
    need(re.fullmatch(r'[0-9]{2}[A-Z][0-9]+[a-z]?',h['build']))
    need(re.fullmatch(r'Xcode [0-9.]+\nBuild version [0-9]+[A-Za-z][A-Za-z0-9]+',h['xcode']))
    inv=h['hardware_inventory'];keys(inv,'status hardware gpu');need(inv['status'] in ('allowlisted','unavailable','parse_failed'))
    for f,fields in [('hardware','chip_type machine_model number_processors physical_memory processor_name processor_speed cores'),('gpu','sppci_model sppci_cores sppci_vendor sppci_bus spdisplays_metal spdisplays_vram spdisplays_vram_shared')]:
        need(isinstance(inv[f],list) and len(inv[f])<=16)
        for row in inv[f]:
            need(type(row) is dict and set(row)<=set(fields.split()) and all(tech(v) for v in row.values()))
    for t in ['all','available']:
        need([r['class'] for r in h[t+'_device_details']]==h[t])
        for r in h[t+'_device_details']:
            need(r['class'] in ('MLCPUComputeDevice','MLGPUComputeDevice','MLNeuralEngineComputeDevice'))
            keys(r,'class total_core_count' if 'NeuralEngine' in r['class'] else 'class')
            if 'total_core_count' in r:need(r['total_core_count'] is None or type(r['total_core_count']) is int and 0<r['total_core_count']<=4096)
def validate(archive,kit):
    kit=Path(kit);anchor=anchors(kit)
    raw,objects=payload(archive)
    inspect(objects,raw);compare_kit(objects,raw,kit)
    def take(name):return decode(raw.pop(name))
    need(sha(raw['BUILD.json'])==anchor['build_sha256'])
    b,r,s=map(take,['BUILD.json','run.json','summary.json'])
    base='schema run_id device_tag hardware_provenance profile seed trace_scope start source_commit cells placement raw_trace_sharing end'
    profile=r['profile'];cap=r.get('capability',{});devices=cap.get('devices',[])
    extras=' capability' if profile in ('strict','adaptive') else ''
    keys(r,base+extras)
    if extras:
        keys(cap,'status devices');need(cap['status']=='queried' and len(devices)==len(set(devices)) and set(devices)<=DEVICES)
    keys(s,'placement cells')
    need(r['raw_trace_sharing']=='Local private files excluded from default archive; independent attribution required.')
    need(r['schema']==1 and r['placement']==s['placement']==UNKNOWN and r['source_commit']==b['source_commit'])
    need(re.fullmatch('mac-[a-f0-9]{12}',r['device_tag']) and re.fullmatch('[a-f0-9]{32}',r['run_id']) and uuid.UUID(hex=r['run_id']).version==4)
    need(datetime.datetime.fromisoformat(r['start'])<datetime.datetime.fromisoformat(r['end']))
    prov=r['hardware_provenance']
    keys(prov,'chip_fabrication_country chip_fabrication_month chip_packaging_country chip_process_designation mac_assembly_country mac_assembly_month model_introduction_year source')
    need(all(x is None for x in prov.values())) # manually review rare provenance strata
    need(r['profile']=='smoke' or r['trace_scope']=='none' or r['profile'] in ('strict','adaptive'))
    need(type(r['seed']) is int)
    exp=cohort(r['profile'],r['seed'],devices);need(len(exp)==len(r['cells'])==len(s['cells']))
    for i,((lab,pol),row,srow) in enumerate(zip(exp,r['cells'],s['cells'])):
        prefix=f'{i:02d}-{lab}-{pol}/';isctl=lab=='Control'
        def read(k):return take(prefix+k+'.json')
        req='compile_and_exact_exit prediction_exit report_exit'+(' cpu_exit' if isctl else '')
        skipgpu=isctl and profile in ('strict','adaptive') and GPU not in devices
        extras=(' gpu_exit gpu_status' if skipgpu else ' gpu_exit' if isctl else '')+(' diagnostics' if 'diagnostics' in row else '')
        keys(row,'label policy directory order '+req+extras)
        if skipgpu:need(row['gpu_exit'] is None and row['gpu_status']=='NOT_EXPOSED')
        elif isctl:need(success(row['gpu_exit']))
        if 'diagnostics' in row:need(profile in ('strict','adaptive') and type(row['diagnostics']) is dict and set(row['diagnostics'])<={'CoreML','Metal','CPU','GPU','Combined','CPUCombined','GPUCombined'} and all(type(x) is int and 0<=x<=255 for x in row['diagnostics'].values()))
        need((row['order'],row['label'],row['policy'],row['directory']+'/')==(i,lab,pol,prefix))
        need(all(success(row[k]) for k in req.split()))
        need(srow==dict(label=lab,policy=pol,passed=True) and srow['passed'] is True)
        binding=sha(raw[prefix+'binding.json']);m=anchor['models'][lab]
        v,h,x,rep,vec=map(read,['binding','host','exact','report','vectors/expected'])
        keys(v,'compile_ns compile_target compiled_files compiled_sha256 compiler_command compiler_exit host label ops_sha256 package_sha256 policy program')
        keys(rep,'binding compiled_sha256 host label package_sha256 placement plain plain_scope policy')
        need(rep['plain_scope']=='Untraced Swift predict calls. Independent of any traced verdict. Permutations only unless control.')
        need(v['compiler_command']=='xcrun coremlcompiler compile model.mlpackage OUTPUT' and v['compile_target']=='macOS15')
        need(digest(vec)==m['vectors_sha256'] and digest(v['program'])==m['program_sha256'] and v['ops_sha256']==m['ops_sha256'])
        need(v['label']==lab and v['policy']==pol and v['package_sha256']==b['packages'][lab] and success(v['compiler_exit']) and pos(v['compile_ns']))
        need(v['host']==h and all(rep[k]==v[k] for k in ['label','policy','package_sha256','host','compiled_sha256']))
        hardware(h,anchor,b)
        if profile in ('strict','adaptive'):need(set(h['available'])==set(devices))
        need(all(tech(v) for k,v in h.items() if isinstance(v,str) and k!='swift'))
        need(bool(re.fullmatch(r'Apple Swift version [0-9.]+ \(swiftlang-[0-9.]+ clang-[0-9.]+\)\nTarget: arm64-apple-macosx[0-9.]+',h['swift'])))
        fs=v['compiled_files'];need(fs and all(ishash(a) and re.fullmatch(r'[A-Za-z0-9_./-]+',n) and '..' not in n and not n.startswith('/') for n,a in fs.items()))
        need(v['compiled_sha256']==sha(''.join(f'{a}  {n}\n' for n,a in sorted(fs.items())).encode()))
        need(x['binding']==rep['binding']==binding and rep['placement']==UNKNOWN and pos(x['load_ns']))
        if isctl:
            keys(x,'binding load_ns scope');need(x['scope']=='validated in Swift against independent int32 vectors')
        else:
            keys(x,'binding load_ns events domains raw mutations reversal_nontrivial')
            n=int(lab[1:]);need(x['raw']==128 and x['mutations']==n and x['reversal_nontrivial'] is (n>1))
            need(x['domains']=={k:dict(messages=87,filler_messages=(-87)%n) for k in ['1','6']})
            need(len(x['events'])==m['event_count'] and digest([[e['x'],e['y']] for e in x['events']])==m['events_sha256'])
            for e in x['events']:
                keys(e,'x y bridge_wall_ns bridge_output_dtype')
                need(pos(e['bridge_wall_ns']) and e['bridge_output_dtype'] in ('float16','float32','float64'))
        plan,hints=read('plan'),read('name-hints')
        need(plan and [a['ordinal'] for a in plan]==list(range(len(plan))) and len(hints)==v['program']['ops'])
        for a in plan:
            need(set(a)<={'nested_blocks','op','ordinal','outputs','preferred','relative_cost','supported','query_error'} and safe_token(a['op']) and all(safe_token(x) for x in a['outputs']))
            need(type(a['ordinal']) is int and type(a['nested_blocks']) is int and a['nested_blocks']>=0 and (a.get('relative_cost') is None or type(a['relative_cost']) in (int,float) and a['relative_cost']>=0))
            need(a.get('preferred') in DEVICES|{None} and set(a.get('supported',[]))<=DEVICES and ('query_error' not in a or safe_token(a['query_error'])))
        for a in hints:
            need(set(a)<={'name_unique_type_equal','unique_ios_base_type_equal','name_unique_qualified_type_equal','name_unique_type_normalized_equal','nonconstant','op','output','plan_ordinals','preferred','qualified_type_equal'} and safe_token(a['op']) and safe_token(a['output']))
            need(all(x in DEVICES|{None} for x in a.get('preferred',[])))
            need(type(a['nonconstant']) is int and all(type(x) is int and 0<=x<len(plan) for x in a['plan_ordinals']) and all(type(a[k]) is bool for k in a if k.endswith('equal')))
        for mode in (['predict','cpu']+([] if skipgpu else ['gpu']) if isctl else ['predict']):
            a=read('untraced' if mode=='predict' else mode+'-plain')
            keys(a,'binding calls mode traced');rr=a['calls']
            need(a['binding']==binding and a['traced'] is False and a['mode']==mode and len(rr)==(72 if mode=='predict' else 8))
            last=0
            for j,c in enumerate(rr):
                need(c['iteration']==j and c['exact'] is True and pos(c['start_ns']) and pos(c['end_ns']) and last<=c['start_ns']<c['end_ns']);last=c['end_ns']
                if mode=='predict':
                    keys(c,'iteration vector actual input start_ns end_ns exact predict_ns load_ns')
                    need(c['vector']==j%8 and c['input']==vec[j%8]['input'] and c['actual']==vec[j%8]['expected'])
                    need(pos(c['load_ns']) and c['load_ns']==rr[0]['load_ns'] and c['predict_ns']==last-c['start_ns'])
                else:keys(c,'iteration route start_ns end_ns exact');need(c['route']==mode)
            if mode=='predict':
                need(rep['plain']==dict(first_ns=rr[0]['predict_ns'],load_ns=rr[0]['load_ns'],verified=72,warmup_including_first=8,median_prediction_ns=statistics.median(c['predict_ns'] for c in rr[8:])))
    need(not raw)
    return len(exp)
if __name__=='__main__':
    try:print('Consistent complete cells:',validate(sys.argv[1],sys.argv[2]),'| Placement NOT DEMONSTRATED | Private manual review required')
    except Exception:print('QUARANTINE | No publication or placement decision');sys.exit(2)
