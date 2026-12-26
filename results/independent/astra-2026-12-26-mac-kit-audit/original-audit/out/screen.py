"""Read-only, fail-closed consistency screen for the fixed v0.1.0 ZIP, Python 3.12 stdlib.
Only complete smoke and no-diagnostic pilot/full. No file writes, no placement verdict or authorization to publish.
Keep incoming ZIPs private. Use a resource-limited offline process. Never execute files from submissions."""
import math,sys,stat,hashlib,io,zipfile,datetime,collections,re,json,uuid,statistics,random
from pathlib import Path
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
    raw={}
    with zipfile.ZipFile(io.BytesIO(z)) as pack:
        items=pack.infolist()
        need(len(items)<=500 and sum(i.file_size for i in items)<=128*1024**2)
        for i in items:
            k=i.filename
            need(k==i.orig_filename and re.fullmatch('[a-zA-Z0-9_/-]+(?:[.]json)?',k) and k not in raw)
            need(i.file_size<=40000000 and i.compress_type in (0,8) and not i.flag_bits&1)
            need(stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and not i.is_dir())
            raw[k]=pack.read(i)
    pairs=[tuple(line.split('  ',1)) for line in raw.pop('SHA256SUMS').decode('ascii').splitlines()]
    need(sorted(pairs)==sorted((sha(v),k) for k,v in raw.items()))
    return raw
def schedule(profile,seed):
    if profile=='smoke':return [('Control','CPU_ONLY'),('W8','CPU_ONLY')]
    need(profile in ('pilot','full'))
    base=['R8','C8','W8','V8','R32','C32','V32']
    pairs=lambda ks:[(k,p) for k in ks for p in ['CPU_ONLY','CPU_AND_NE']]
    rest=pairs(base);random.Random(seed).shuffle(rest)
    cells=[('Control','CPU_AND_NE'),('Control','CPU_ONLY')]+rest
    if profile=='full':
        rest=[(l,p) for l in base+['W32','W1'] for p in ('CPU_AND_GPU','ALL')]
        random.Random(seed+1).shuffle(rest)
        cells+=pairs(['W32','W1'])+rest
    return cells
def hardware(h,anchors,build):
    need(h['lock']==anchors['lock_sha256'] and h['probe']==build['binary_sha256'] and h['machine']=='arm64')
    need(h['ct']=='9.0' and h['numpy']=='2.3.5' and h['torch']=='2.7.0' and re.fullmatch(r'3\.12\.\d+',h['python']))
    need(ishash(h['compiler']) and h['os'] and h['build'] and h['xcode'] and h['sdk'] and h['swift'])
    for k in h:
        if k.startswith('hw.'):
            need(re.fullmatch(r'hw\.(?:model|cpufamily|cputype|cpusubtype|byteorder|memsize|ncpu|cachelinesize|pagesize|nperflevels|optional\.(?:neon|arm\.FEAT_SHA(?:3|256))|(?:perflevel(?:[0-9]|1[0-5])\.)?(?:logicalcpu|physicalcpu|l1dcachesize|l1icachesize|l2cachesize|l3cachesize|cpusperl2|cpusperl3))',k))
        else:need(k in 'machine lock probe compiler ct numpy torch all available all_device_details available_device_details os build sdk xcode swift hardware_inventory python machdep.cpu.brand_string kern.hv_vmm_present'.split())
    inv=h['hardware_inventory'];keys(inv,'status hardware gpu')
    for f,fields in [('hardware','chip_type machine_model number_processors physical_memory processor_name processor_speed cores'),('gpu','sppci_model sppci_cores sppci_vendor sppci_bus spdisplays_metal spdisplays_vram spdisplays_vram_shared')]:
        for row in inv[f]:
            need(set(row)<=set(fields.split()) and all(type(v) in (float,str,int) for v in row.values()))
    for t in ['all','available']:
        need([r['class'] for r in h[t+'_device_details']]==h[t])
        for r in h[t+'_device_details']:
            need(r['class'] in ('MLCPUComputeDevice','MLGPUComputeDevice','MLNeuralEngineComputeDevice'))
            keys(r,'class total_core_count' if 'NeuralEngine' in r['class'] else 'class')
def validate(archive):
    anchor=decode(Path(__file__).with_name('anchors.json').read_bytes())
    raw=payload(archive)
    def take(name):return decode(raw.pop(name))
    need(sha(raw['BUILD.json'])==anchor['build_sha256'])
    b,r,s=map(take,['BUILD.json','run.json','summary.json'])
    keys(r,'schema run_id device_tag hardware_provenance profile seed trace_scope start source_commit cells placement raw_trace_sharing end')
    keys(s,'placement cells')
    need(r['schema']==1 and r['placement']==s['placement']==UNKNOWN and r['source_commit']==b['source_commit'])
    need(re.fullmatch('mac-[a-f0-9]{12}',r['device_tag']) and re.fullmatch('[a-f0-9]{32}',r['run_id']) and uuid.UUID(hex=r['run_id']).version==4)
    need(datetime.datetime.fromisoformat(r['start'])<datetime.datetime.fromisoformat(r['end']))
    prov=r['hardware_provenance']
    keys(prov,'chip_fabrication_country chip_fabrication_month chip_packaging_country chip_process_designation mac_assembly_country mac_assembly_month model_introduction_year source')
    need(all(x is None for x in prov.values())) # manually review rare provenance strata
    need(r['profile']=='smoke' or r['trace_scope']=='none')
    need(type(r['seed']) is int)
    exp=schedule(r['profile'],r['seed']);need(len(exp)==len(r['cells'])==len(s['cells']))
    for i,((lab,pol),row,srow) in enumerate(zip(exp,r['cells'],s['cells'])):
        prefix=f'{i:02d}-{lab}-{pol}/';isctl=lab=='Control'
        def read(k):return take(prefix+k+'.json')
        req='compile_and_exact_exit prediction_exit report_exit'+(' cpu_exit gpu_exit' if isctl else '')
        keys(row,'label policy directory order '+req)
        need((row['order'],row['label'],row['policy'],row['directory']+'/')==(i,lab,pol,prefix))
        need(all(success(row[k]) for k in req.split()))
        need(srow==dict(label=lab,policy=pol,passed=True) and srow['passed'] is True)
        binding=sha(raw[prefix+'binding.json']);m=anchor['models'][lab]
        v,h,x,rep,vec=map(read,['binding','host','exact','report','vectors/expected'])
        keys(v,'compile_ns compile_target compiled_files compiled_sha256 compiler_command compiler_exit host label ops_sha256 package_sha256 policy program')
        keys(rep,'binding compiled_sha256 host label package_sha256 placement plain plain_scope policy')
        need(digest(vec)==m['vectors_sha256'] and digest(v['program'])==m['program_sha256'] and v['ops_sha256']==m['ops_sha256'])
        need(v['label']==lab and v['policy']==pol and v['package_sha256']==b['packages'][lab] and success(v['compiler_exit']) and pos(v['compile_ns']))
        need(v['host']==h and all(rep[k]==v[k] for k in ['label','policy','package_sha256','host','compiled_sha256']))
        hardware(h,anchor,b)
        fs=v['compiled_files'];need(fs and all(ishash(a) and re.fullmatch(r'[A-Za-z0-9_./-]+',n) and '..' not in n and not n.startswith('/') for n,a in fs.items()))
        need(v['compiled_sha256']==sha(''.join(f'{a}  {n}\n' for n,a in sorted(fs.items())).encode()))
        need(x['binding']==rep['binding']==binding and rep['placement']==UNKNOWN and pos(x['load_ns']))
        if isctl:
            keys(x,'binding load_ns scope')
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
        for mode in (['predict','cpu','gpu'] if isctl else ['predict']):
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
    try:print('Consistent complete cells:',validate(sys.argv[1]),'| Placement NOT DEMONSTRATED | Private manual review required')
    except Exception:print('QUARANTINE | No publication or placement decision');sys.exit(2)
