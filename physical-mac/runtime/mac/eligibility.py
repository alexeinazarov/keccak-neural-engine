"""Sequential controls before a combined placement claim. Calibration is independent of targets."""
from pathlib import Path
import json
from witness_v2 import VERSION,need,intval,fingerprint
from mil_audit import compare
def read(p):return json.loads(Path(p).read_text())
def anchors(calls):
    last=0;cpu=0;bounds=[]
    for c in calls:
        need(c['enabled'] is True and c['enabled_end'] is True,'disabled endpoint')
        for n in ('before','after'):
            a=c[n];l,h,t,q=[intval(a[x]) for x in ('lo','hi','wall','cpu')]
            need(last<=l<=h and cpu<=q and t>0,'nonmonotone anchor')
            need(h<=c['outer_begin'] if n=='before' else l>=c['outer_end'],'anchor order')
            bounds.append((t-h,t-l));last=h;cpu=q
    # Wall checks only. The 1 ms step guard is an engineering rejection threshold,
    # not a bound on UTC accuracy, NTP discipline or trace time.
    need(max(l for l,h in bounds)-min(h for l,h in bounds)<=1_000_000,'wall discontinuity')
    return bounds
def eligible(run,idx,c,folder):
    need(idx['protocol']==c['protocol']==VERSION and idx['valid_record'],'invalid recording')
    need(idx['mode']==c['mode'] and c['traced'] is True and c['binding']==idx['binding'],'wrong run')
    from stream_v2 import pairs,verify_raw
    obs=idx['observer']
    need(not obs.get('failure') and pairs(obs['phases'],c['capture'],idx['mode'],32)==64,'observer data')
    need(obs['ready'] and obs['matched'] and obs['alive_after'] and obs['tail_ping'] and obs['count']==64,'observer incomplete')
    need(len(c['calls'])==32 and all(x['token']==c['capture'] and x['iteration']==i and x['exact'] is True for i,x in enumerate(c['calls'])),'wrong call sequence')
    verify_raw(folder,idx,c['capture'],idx['mode'])
    anchors(c['calls'])
    from witness_v2 import family_table
    need(idx['families']==family_table(idx['tables']),'stale family census')
    skipped=[t['schema'] for t in idx['tables'] if t['status'] not in ('rows','empty')]
    need(idx.get('unexported',[])==skipped,'undeclared table omissions')
    need(idx['families']['os']['state']=='present_rows','no app endpoint schema')
    expected={'cpu':'cpu','gpu':'gpu','predict':'ane'}[idx['mode']]
    need(idx['families'][expected]['state']=='present_rows','no instrument rows')
    need(all(t['status'] in ('rows','empty','outside_filter') for t in idx['tables']),'table export gaps')
    if idx['mode']=='predict':need(compare(run)==read(run/'mil-comparison.json'),'MIL record stale')
def permit(run,key,mode,template):
    from report import binding,manual,check_calls
    from commission_state import CONTROL,TARGET,session,prefix,controls_sealed,SCHEMA,require_target_release
    if run.name==TARGET:require_target_release()
    need(template,'combined template digest')
    root=run.parent.resolve();h0=session(root);done,blocked,_=prefix(root)
    # Recorder runs as a child of the CLI while the latter owns the session lock.
    # This rejects a stale start in an idle session. It does not authenticate a parent.
    from commission_state import exclusive
    try:
        with exclusive(root):pass
    except ValueError as e:
        if str(e)!='another stage is running':raise
    else:raise ValueError('commissioning writer absent')
    need(h0['template_sha256']==template,'different template')
    build=read(root/'BUILD.json')
    need(build==read(Path(__file__).resolve().parents[1]/'BUILD.json'),'wrong review kit')
    v,k=binding(run)
    check_calls(run,run/'untraced.json',k,72,False,'predict')
    need(v['policy']=='CPU_AND_NE' and v['host']['probe']==build['binary_sha256'] and v['package_sha256']==build['packages'][v['label']],'build or policy mismatch')
    h=v['host']
    need(h['machine']=='arm64' and 'Virtual' not in str(h) and h['kern.hv_vmm_present']=='0'
          and 'MLNeuralEngineComputeDevice' in h['available'],'physical device unresolved')
    if v['label']=='ANEControl':
        need(run.name==CONTROL and blocked=={'cpu':'capture-cpu','gpu':'capture-gpu','predict':'capture-ane'}[mode],'control stage not authorized by journal')
        need(key=={'cpu':'CPUCombined','gpu':'GPUCombined','predict':'Combined'}[mode],'control name')
        if mode=='predict':need(compare(run)==read(run/'mil-comparison.json'),'control MIL')
        return
    need(run.name==TARGET and blocked=='capture-v32' and key=='Combined' and mode=='predict' and v['label']=='V32','wrong target or stage')
    controls_sealed(root)
    need(compare(run)==read(run/'mil-comparison.json'),'target MIL')
    d=root/CONTROL;a,j=binding(d)
    need(a['label']=='ANEControl' and a['policy']=='CPU_AND_NE' and a['host']==v['host'],'foreign calibration')
    need(a['host']['probe']==build['binary_sha256'] and a['package_sha256']==build['packages']['ANEControl'],'control build changed')
    for sub,route,device,count in [('CPUCombined','cpu','CPU',1),('GPUCombined','gpu','GPU',1),('Combined','predict','ANE',a['program']['ops'])]:
        need(manual(d,sub,j,route,device,count)==template,'calibration failed')
