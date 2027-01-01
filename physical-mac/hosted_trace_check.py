"""Opt-in transport check on a disposable GitHub-hosted arm64 guest, never a target.
The only artifact is an aggregate JSON receipt. Do not copy raw trace content to CI.
"""
from pathlib import Path
import json
import os
import platform
import re
import subprocess as sp
import sys
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import one_run as runner
from commission_state import need, sha, read, write_once, files
from witness_v2 import verify_instances,xml_bind,FAMILIES,family_table
from stream_v2 import normalized, verify_raw, RX
from eligibility import anchors
from native_tooling import exact_template


def choose(templates, tools, usage):
    need(exact_template(templates,'Core ML'),'Core ML template not listed')
    args=['--template','Core ML']
    for name in ('os_signpost','os_signposts','OS Signpost','os_signpost Interval'):
        if exact_template(tools,name) and re.search(r'(?<!\S)--instrument(?:\s|$)',usage):
            args+=['--instrument',name]
            break
    return args


def check_stream(d,idx,receipt):
    tok=receipt['capture']
    need(re.fullmatch('[a-f0-9]{32}',tok) and type(receipt.get('producer_pid')) is int
         and receipt['producer_pid']>0,'unbound process')
    obs=idx['observer']
    need(not obs.get('failure') and all(obs.get(k) is True for k in
         ('ready','matched','alive_after','tail_ping')),'observer transport')
    verify_raw(d,idx,tok,'predict')
    with (d/'observer-private/observer-private.ndjson').open('rb') as f:
        for line in f:
            rec=normalized(line)
            if rec is not None and rec['token']==tok:
                need(json.loads(line).get('processID')==receipt['producer_pid'],'observer producer')
    return 64


def count_tokens(d,xml,token):
    # Version 1 accepts literal payloads only. Not a mapping of execution to operations.
    hits=[]
    for name,(schema,_) in xml.items():
        if schema not in FAMILIES['os']|FAMILIES['os_args']: continue
        for _,el in ET.iterparse(d/name,events=('end',)):
            for val in [el.text or '',*el.attrib.values()]:
                for t,i,mode,phase in RX.findall(val):
                    if t==token and mode=='predict':hits.append((int(i),phase))
            el.clear()
    expected={(i,k) for i in range(32) for k in 'BE'}
    return dict(marker_distinct=len(set(hits)&expected),marker_duplicates=len(hits)-len(set(hits)),
                unexpected_markers=len(set(hits)-expected))


def run(t,report):
    need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'host')
    runner.require_vm()
    need(t==Path(os.environ['RUNNER_TEMP']).resolve() and not t.is_relative_to(ROOT.parent),'workspace')
    kit=t/'keccak-mac-kit'
    src=t/'smoke-result/01-W8-CPU_ONLY'
    # Never take model, probe, template or command paths from a result file.
    from verify_bundle import verify
    verify(kit)
    env=read(kit/'BUILD.json')
    need(env['source_commit']==os.environ['GITHUB_SHA'] and
         sha(src/'probe')==sha(kit/'bin/probe')==env['binary_sha256'],'probe')
    need(sha(kit/'mac/Probe.swift')==sha(ROOT/'runtime/mac/Probe.swift'),'Swift source')
    # Import the verified build's dependencies, not those from a downloaded trace.
    sys.path[:0]=[str(kit),str(kit/'study'),str(kit/'ci'),str(kit/'mac')]
    from report import binding,check_calls
    from record import census,invoke
    from stream_v2 import run as observe
    meta,key=binding(src)
    need(meta['label']=='W8' and meta['policy']=='CPU_ONLY' and
         meta['package_sha256']==env['packages']['W8'],'control policy')
    check_calls(src,src/'untraced.json',key,72,False,'predict')
    report['phase']='TEMPLATE'
    def listing(*argv):
        return sp.check_output(['/usr/bin/xcrun','xctrace',*argv],text=True,
                               stderr=sp.STDOUT,timeout=20)
    options=choose(listing('list','templates'),listing('list','instruments'),listing('help','record'))
    report['added_marker_instrument']='--instrument' in options
    d=t/'trace-calibration-private'
    d.mkdir(mode=0o700)
    obsdir=d/'observer-private';obsdir.mkdir(mode=0o700)
    calls=d/'traced.json';trace=d/'activity.trace';probe=src/'probe'
    report['phase']='OBSERVER_START'
    def once():
        report['phase']='RECORD'
        report['record_attempts']=1
        return invoke(['/usr/bin/xcrun','xctrace','record',*options,'--output',str(trace),
                       '--time-limit','45s','--launch','--',str(probe),'predict',str(src),
                       str(calls),'trace','32'],d/'record.log',80)
    record,observer=observe(probe,'predict',once,obsdir,calls)
    report.update(pre_ping=observer.get('ready') is True,post_ping=observer.get('tail_ping') is True,
                  trace_present=trace.is_dir(),receipt_present=calls.is_file())
    need(record['exit']==0 and trace.is_dir() and calls.is_file(),'recording failed')
    report['phase']='VERIFY_OUTPUTS'
    need(binding(src)[1]==key and sha(probe)==env['binary_sha256'],'binding changed')
    rows=check_calls(src,calls,key,32,True,'predict')
    anchors(rows)
    report['exact_cpu_calls']=32
    receipt=read(calls)
    report['phase']='EXPORT'
    idx=census(d,trace,seconds=140)
    idx.update(observer=observer,observer_files=files(obsdir,obsdir))
    write_once(d/'index.json',idx)
    need(idx['status']=='enumerated' and sha(d/'toc.xml')==idx['toc_sha256'],'no TOC')
    verify_instances(ET.parse(d/'toc.xml').getroot(),idx['tables'])
    report['phase']='TABLES'
    xml=xml_bind(d,idx)
    families=family_table(idx['tables'])
    report['row_counts']={k:families[k]['observed_rows'] for k in ('coreml','os','process','loss')}
    report.update(count_tokens(d,xml,receipt['capture']))
    report['phase']='ENDPOINTS'
    report['stream_endpoints']=check_stream(d,idx,receipt)
    report['process_matches_observer']=True
    need(report['marker_distinct']==64 and not report['marker_duplicates']
         and not report['unexpected_markers'],'incomplete XML marker transport')
    report['phase']='COREML_ROWS'
    need(report['row_counts']['coreml']>0,'no Core ML table')
    report.update(phase='TRANSPORT_ONLY',transport='OBSERVED')


def main():
    os.umask(0o077)
    t=Path(os.environ['RUNNER_TEMP']).resolve()
    need(len(sys.argv)==2 and Path(sys.argv[1])==t and not t.is_relative_to(ROOT.parent),'unexpected root')
    d=t/'compatibility-receipt'
    need(d.is_dir() and not d.is_symlink(),'private output')
    obj=dict(schema='hosted-recorder/1',phase='PRECHECK',record_attempts=0,
             transport='UNRESOLVED',request_device_link='UNVERIFIED',placement='UNRESOLVED',
             event_loss='UNKNOWN',scope='hosted CPU-only calibration')
    try:
        run(t,obj)
        rc=0
    except Exception:
        rc=2
    write_once(d/'recorder-summary.json',obj)
    print(json.dumps(obj,sort_keys=True))
    return rc


if __name__=='__main__':sys.exit(main())
