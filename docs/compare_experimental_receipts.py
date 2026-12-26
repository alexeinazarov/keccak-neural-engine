#!/usr/bin/env python3
"""Read-only independent evidence comparison, using only Python's standard library.
Example: python docs/compare_experimental_receipts.py results/independent/astra-2026-12-26-61100c6-core results/runs/51936250389-1
"""
import argparse, csv, hashlib, json, statistics
from pathlib import Path, PurePosixPath

def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def check_manifest(root,file):
    records=json.loads(file.read_text());seen=set()
    for r in records:
        name=r['path'];p=PurePosixPath(name)
        if p.is_absolute() or '..' in p.parts or name in seen:raise ValueError('Unsafe/duplicate manifest path')
        seen.add(name);f=root/name
        if f.is_symlink() or f.stat().st_size!=r['bytes'] or sha(f)!=r['sha256']:raise ValueError(f'Checksum or size mismatch: {name}')
    return len(records)

def read_csv(p):
    with p.open(newline='') as h:return list(csv.DictReader(h))

def normalize_manifest(p):
    j=json.loads(p.read_text());entries=j['itemInfoEntries'];return (j['fileFormatVersion'],sorted(entries.values(),key=lambda z:z['path']),entries[j['rootModelIdentifier']])

def inspect(root,astra=False):
    if astra:
        count=check_manifest(root,root/'publication-manifest.json');raw=root/'analysis';graphs=root/'artifacts'
        packages={p.name:p for p in graphs.iterdir() if p.is_dir()}
    else:
        count=check_manifest(root,root/'results/artifact_sha256.json');raw=root/'results/ane-core';graphs=root/'graphs'
        packages={p.name.removeprefix('experimental-'):p for p in graphs.glob('experimental-*') if p.is_dir()}
    rows=[v for i in range(4) for v in read_csv(raw/f'core-{i}.csv')]
    if len(rows)!=576 or any(r['verified']!='True' for r in rows):raise ValueError('Missing or unverified matched trial')
    keys=('session','seed','batch','variant','trial','order','regime','input_sha256','output_sha256','verified')
    allkeys=[tuple(r[k] for k in keys) for r in rows]
    if len(set(allkeys))!=len(allkeys):raise ValueError('Duplicate trial identity')
    metrics={}
    for b,v in sorted({(int(r['batch']),r['variant']) for r in rows}):
        timed=[r for r in rows if int(r['batch'])==b and r['variant']==v and r['regime']=='warm']
        sessions=[statistics.median(int(r['wall_ns']) for r in timed if int(r['session'])==i) for i in range(4)]
        if len(timed)!=32:raise ValueError('Bad timed count')
        med=statistics.median(sessions);metrics[f'{v}{b}']={'median_ns':med,'session_range_over_median':(max(sessions)-min(sessions))/med,'median_process_cpu_over_wall':statistics.median(int(r['process_cpu_ns'])/int(r['wall_ns']) for r in timed)}
    return count,allkeys,metrics,packages

def compare(astra,run):
    ac,ak,am,ap=inspect(astra,True);rc,rk,rm,rp=inspect(run)
    if ak!=rk:raise ValueError('Input/output identities or trial ordering differ')
    model=[]
    if set(ap)!=set(rp):raise ValueError('Model label set differs')
    for name in sorted(ap):
        a,b=ap[name],rp[name]; ar=json.loads((a/'build.json').read_text());br=json.loads((b/'build.json').read_text());
        ct=(a/'case-hashes.csv').exists()
        if ct and read_csv(a/'case-hashes.csv')!=read_csv(b/'case-hashes.csv'):raise ValueError('Candidate correctness hashes differ: '+name)
        changed=[k for k in sorted(set(ar['package'])|set(br['package'])) if ar['package'].get(k)!=br['package'].get(k)]
        model.append({'label':name,'case_hashes_identical':ct or None,'package_file_differences':changed,'normalized_manifest_equal':normalize_manifest(a/'model.mlpackage/Manifest.json')==normalize_manifest(b/'model.mlpackage/Manifest.json'),'operation_list_identical':sha(a/'ops.json')==sha(b/'ops.json'),'static_cost_identical':ar['stats']==br['stats']})
    return {'astra_manifest_count':ac,'run_manifest_count':rc,'matched_trials':len(ak),'all_trial_non_timing_fields_identical':True,'packages':model,'by_configuration':{k:{'astra':am[k],'run':rm[k],'latency_ratio_run_over_astra':rm[k]['median_ns']/am[k]['median_ns']} for k in am},'scope':'Cross-host observations, not causal platform comparison. Exact output and metadata checks do not prove ANE execution.'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('astra',type=Path);p.add_argument('run',type=Path);a=p.parse_args();print(json.dumps(compare(a.astra,a.run),indent=2,sort_keys=True,allow_nan=False))
