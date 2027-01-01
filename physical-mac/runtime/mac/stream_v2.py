"""Diagnostic cohort only. No global logging changes. A second consumer of os_signpost."""
from pathlib import Path
import re,threading,subprocess as sp,sys,time,json,secrets,signal
from collections import Counter
RX=re.compile(r'v2 cap=([a-f0-9]{32}) call=([0-9]+) mode=(predict|gpu|cpu|ping) phase=([BE])\b')
PRED='subsystem == "org.keccak.study" AND category == "Permutation"'
def normalized(line):
    try:v=json.loads(line)
    except (ValueError,RecursionError):return None
    if not isinstance(v,dict) or v.get('subsystem')!='org.keccak.study' or v.get('category')!='Permutation':return None
    if not isinstance(v.get('eventMessage'),str):return None
    m=RX.fullmatch(v['eventMessage'])
    if not m:return None
    tok,n,mode,phase=m.groups()
    if len(n)>10:return None
    return dict(token=tok,i=int(n),mode=mode,phase=phase)
def pairs(rows,tok,mode,n):
    r=[(v['i'],v['mode'],v['phase']) for v in rows if v['token']==tok]
    want=[(i,mode,ph) for i in range(n) for ph in 'BE']
    if r!=want:raise ValueError('missing, duplicate, reordered or mismatched observer endpoints')
    return len(r)
def verify_raw(folder,index,capture,mode,*,progress=None,hosted=False):
    """Re-read original private observer bytes, not just self-reported phase counts."""
    return _replay_raw(folder,index,capture,mode,progress=progress,hosted=hosted)


def diagnose_completion_raw(folder,index,capture,mode,*,progress):
    """Recheck a separate hosted completion-frame hypothesis, never strict success."""
    _replay_raw(folder,index,capture,mode,progress=progress,hosted=True,completion=True)


def _replay_raw(folder,index,capture,mode,*,progress=None,hosted=False,completion=False):
    from witness_v2 import need,fingerprint
    if progress is None:progress={}
    progress['raw_gate']='INVENTORY'
    d=Path(folder)/'observer-private';need(d.is_dir() and not d.is_symlink(),'observer directory unavailable')
    expected_files=index.get('observer_files',{})
    need(set(expected_files)=={'observer-private.ndjson','observer-private.err','observer-tokens.json'},'observer inventory')
    def check_inventory():
        need(d.is_dir() and not d.is_symlink() and {p.name for p in d.iterdir()}==set(expected_files),'observer inventory')
        for name,h in expected_files.items():
            p=d/name;need(p.is_file() and not p.is_symlink(),'observer file')
            if hosted:
                # The exact hosted cohort is bounded before hashing as well as
                # parsing. The physical replay retains its existing contract.
                cap=128*1024**2 if name=='observer-private.ndjson' else 1024**2
                need(p.stat().st_size<=cap,'hosted observer file too large')
            need(fingerprint(p)==h,'observer digest')
    check_inventory()
    raw=d/'observer-private.ndjson';need(raw.stat().st_size<=128*1024**2,'observer XML/NDJSON too large for bounded replay')
    # Explicit, uncommissioned transport profile. Unknown variants require local review.
    obs=index['observer'];rows=[];pids=set()
    progress['raw_gate']='EXIT'
    need(obs.get('observer_exit') in (0,-signal.SIGINT,130),'observer exit')
    if hosted:need(type(obs.get('observer_exit')) is int,'hosted observer exit type')
    progress['raw_gate']='RECORDS'
    with raw.open('rb') as f:
        framed=hosted and f.peek(1).startswith(b'Filtering the log data using ')
        if completion:need(framed,'diagnostic requires fixed hosted frame')
        if hosted:
            from observer_census import hosted_records,completion_records,hosted_body_records
            progress['raw_gate']='FILTER'
            need(mode=='predict' and obs.get('argv')==[
                '/usr/bin/log','stream','--signpost','--style','ndjson','--predicate',PRED],
                'observer filter')
            progress['raw_gate']='STDERR'
            need((d/'observer-private.err').stat().st_size==0,'unresolved observer diagnostics')
        source=(completion_records(f,progress=progress) if completion else
                hosted_records(f,progress=progress) if framed else
                hosted_body_records(f,progress=progress) if hosted else f)
        if hosted:progress['raw_gate']='RECORDS'
        for line in source:
            obj=json.loads(line)
            need(isinstance(obj,dict),'observer record type')
            row=normalized(line)
            if hosted:need(row is not None,'foreign record in hosted body')
            if row is None:continue
            expected={'predict':'Prediction','cpu':'KnownControl','gpu':'KnownControl','ping':'Ready'}[row['mode']]
            need(obj.get('eventType')=='signpostEvent' and obj.get('signpostName')==expected,'unexpected observer event')
            if row['token']==capture:
                pid=obj.get('processID')
                need(type(pid) is int and pid>0,'missing workload process')
                pids.add(pid)
            rows.append(row)
    progress['raw_gate']='PID_SET'
    need(len(pids)==1,'conflicting workload processes')
    progress['raw_gate']='DERIVATION'
    need(rows==json.loads((d/'observer-tokens.json').read_text()),'observer token derivation differs')
    progress['raw_gate']='PHASES'
    need(pairs(rows,capture,mode,32)==64 and [r for r in rows if r['token']==capture]==index['observer']['phases'],'observer phases differ')
    loc=[i for i,r in enumerate(rows) if r['token']==capture]
    def ping_in(chunk,tok):
        if tok and tok!=capture and re.fullmatch('[a-f0-9]{32}',tok):
            actual=[(r['i'],r['mode'],r['phase']) for r in rows if r['token']==tok]
            local=[(r['i'],r['mode'],r['phase']) for r in chunk if r['token']==tok]
            if actual==local==[(0,'ping','B'),(0,'ping','E')]:return True
        return False
    progress['raw_gate']='SENTINELS'
    need(ping_in(rows[:loc[0]],obs.get('pre_token')) and ping_in(rows[loc[-1]+1:],obs.get('post_token')),'observer sentinel not observed before and after workload')
    if hosted:
        progress['raw_gate']='INVENTORY'
        check_inventory()
    return True
def run(target,mode,command,d,calls,*,ping_attempts=7):
    if sys.platform!='darwin':raise RuntimeError('Darwin observer only')
    cmd=['/usr/bin/log','stream','--signpost','--style','ndjson','--predicate',PRED]
    rows=[];lock=threading.Lock();state={'schema':'observer/2.2-local','argv':cmd,'ready':False,'matched':False}
    f=d/'observer-private.ndjson';err=d/'observer-private.err'
    # Only public run tokens are used. Raw NDJSON may still include device metadata.
    with err.open('xb') as el, f.open('xb') as out:
        p=sp.Popen(cmd,stdout=sp.PIPE,stderr=el)
        def drain():
            for line in p.stdout:
                out.write(line);out.flush()
                row=normalized(line)
                if row:
                    with lock:rows.append(row)
        t=threading.Thread(target=drain,daemon=True);t.start()
        def snap():
            with lock:return list(rows)
        def ping(field):
            attempts=[]
            state.setdefault('sentinel_attempts',{})[field]=attempts
            for _ in range(ping_attempts):
                if p.poll() is not None:break
                tok=secrets.token_hex(16)
                r=sp.run([str(target),'--signpost-ping',tok],stdout=sp.DEVNULL,stderr=el,timeout=4)
                if r.returncode==78:
                    # Streaming may still be starting. Retain the original bounded
                    # readiness window, but never accept a disabled attempt.
                    attempts.append('disabled')
                    time.sleep(.80)
                    continue
                if r.returncode:
                    attempts.append('producer_error')
                    raise ValueError('sentinel process failed')
                attempts.append('no_matching_pair')
                for _ in range(8):
                    time.sleep(.10)
                    try:pairs(snap(),tok,'ping',1)
                    except ValueError:continue
                    attempts[-1]='observed'
                    state[field]=tok
                    return True
            if attempts and all(v=='disabled' for v in attempts):
                state['failure']='sentinel_disabled_'+field
            return False
        rec={'exit':None,'reason':'observer_not_ready'}
        try:
            if ping_attempts==1:time.sleep(1)
            state['ready']=ping('pre_token')
            if state['ready']:
                rec=command()
                state['alive_after']=p.poll() is None
                state['tail_ping']=ping('post_token')
                if not state['tail_ping']:state.setdefault('failure','tail_sentinel')
            else:state.setdefault('failure','readiness_or_ndjson_schema')
        except (ValueError,sp.TimeoutExpired,OSError) as exc:
            state['failure']=type(exc).__name__
        finally:
            if p.poll() is None:p.send_signal(signal.SIGINT)
            try:p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill();p.wait();state['failure']='observer_drain_timeout'
            t.join(timeout=3)
            if t.is_alive():state['failure']='observer_incomplete'
            state['observer_exit']=p.returncode
    if not state.get('failure') and state.get('alive_after') and rec['exit']==0 and calls.is_file():
        try:
            c=json.loads(calls.read_text())
            if c['mode']!=mode or len(c['calls'])!=32:raise ValueError('calls')
            state['count']=pairs(snap(),c['capture'],mode,32)
            state['phases']=[x for x in snap() if x['token']==c['capture']]
            if state['observer_exit'] not in (0,-signal.SIGINT,130):raise ValueError('observer exit')
            state['matched']=True
        except (OSError,KeyError,TypeError,ValueError,RecursionError):state['failure']='workload_endpoints'
    (d/'observer-tokens.json').write_text(json.dumps(snap(),sort_keys=True))
    return rec,state
