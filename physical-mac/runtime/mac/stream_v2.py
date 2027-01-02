"""Diagnostic cohort only. No global logging changes. A second consumer of os_signpost."""
from pathlib import Path
import re,threading,subprocess as sp,sys,time,json,secrets,signal,os,selectors
from observer_census import unique,finite
RX=re.compile(r'v2 cap=([a-f0-9]{32}) call=([0-9]+) mode=(predict|gpu|cpu|ping) phase=([BE])\b')
PRED='subsystem == "org.keccak.study" AND category == "Permutation"'

def _strict_json(data):
    try:
        if isinstance(data,bytes):data=data.decode('utf-8')
        return json.loads(data,object_pairs_hook=unique,parse_constant=finite,parse_float=finite)
    except (ValueError,RecursionError):
        raise ValueError('invalid observer JSON') from None

def _event(v):
    if not isinstance(v,dict) or v.get('subsystem')!='org.keccak.study' or v.get('category')!='Permutation':return None
    if not isinstance(v.get('eventMessage'),str):return None
    m=RX.fullmatch(v['eventMessage'])
    if not m:return None
    tok,n,mode,phase=m.groups()
    if len(n)>10 or (len(n)>1 and n.startswith('0')):
        raise ValueError('noncanonical observer index')
    return dict(token=tok,i=int(n),mode=mode,phase=phase)

def normalized(line):
    # Live observation is best effort. Only raw replay may validate the bytes.
    try:return _event(_strict_json(line))
    except ValueError:return None

def _typed_rows(rows):
    # Python container equality alone would accept False == 0 == 0.0.
    return type(rows) is list and all(
        type(r) is dict and len(r)==4 and type(r.get('i')) is int
        and all(type(r.get(k)) is str for k in ('token','mode','phase'))
        for r in rows)

def pairs(rows,tok,mode,n):
    if not _typed_rows(rows):raise ValueError('invalid observer endpoints')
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
    obs=index['observer'];rows=[];pids=set();ping_pids={}
    progress['raw_gate']='EXIT'
    need(type(obs.get('observer_exit')) is int and obs['observer_exit'] in (0,-signal.SIGINT,130),'observer exit')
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
            obj=_strict_json(line)
            need(isinstance(obj,dict),'observer record type')
            # Hosted rejects every unrecognized line. Physical replay allows
            # unrelated messages but must not silently skip an aliased call.
            row=normalized(line) if hosted else _event(obj)
            if hosted:need(row is not None,'foreign record in hosted body')
            if row is None:continue
            expected={'predict':'Prediction','cpu':'KnownControl','gpu':'KnownControl','ping':'Ready'}[row['mode']]
            need(obj.get('eventType')=='signpostEvent' and obj.get('signpostName')==expected,'unexpected observer event')
            if row['token']==capture:
                pid=obj.get('processID')
                need(type(pid) is int and pid>0,'missing workload process')
                pids.add(pid)
            elif hosted and row['mode']=='ping':
                ping_pids.setdefault(row['token'],[]).append(obj.get('processID'))
            rows.append(row)
    progress['raw_gate']='PID_SET'
    need(len(pids)==1,'conflicting workload processes')
    progress['raw_gate']='DERIVATION'
    tokens=_strict_json((d/'observer-tokens.json').read_bytes())
    need(_typed_rows(tokens) and rows==tokens,'observer token derivation differs')
    progress['raw_gate']='PHASES'
    phases=obs.get('phases')
    need(_typed_rows(phases) and pairs(rows,capture,mode,32)==64 and
         [r for r in rows if r['token']==capture]==phases,'observer phases differ')
    loc=[i for i,r in enumerate(rows) if r['token']==capture]
    def ping_in(chunk,tok):
        if type(tok) is str and tok!=capture and re.fullmatch('[a-f0-9]{32}',tok):
            # Each helper owns its own B/E pair, not the workload PID.
            if hosted:
                ids=ping_pids.get(tok,[])
                if len(ids)!=2 or not all(type(p) is int and p>0 for p in ids) or ids[0]!=ids[1]:
                    return False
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
def reap_direct(proc,*,graceful):
    """Bounded cleanup of the one owned Popen child, never a process group.

    A failed cleanup stays separately observable; it cannot erase the
    primary recorder/observer error. Detached descendants are not measured.
    """
    issues=[]
    def issue(code):
        if code not in issues:issues.append(code)
    if graceful:
        try:
            if proc.poll() is None:proc.send_signal(signal.SIGINT)
        except Exception:issue('SIGNAL_ERROR')
        try:proc.wait(timeout=3)
        except sp.TimeoutExpired:issue('WAIT_TIMEOUT')
        except Exception:issue('WAIT_ERROR')
    # Force only the direct process we own, without an unbounded wait or
    # a signal to a process group that may contain other workloads.
    if not graceful or type(proc.returncode) is not int:
        try:proc.kill()
        except Exception:issue('KILL_ERROR')
        try:proc.wait(timeout=3)
        except sp.TimeoutExpired:issue('REAP_TIMEOUT')
        except Exception:issue('REAP_ERROR')
    if type(proc.returncode) is not int:issue('EXIT_UNVERIFIED')
    return issues


def run(target,mode,command,d,calls,*,ping_attempts=7):
    if sys.platform!='darwin':raise RuntimeError('Darwin observer only')
    cmd=['/usr/bin/log','stream','--signpost','--style','ndjson','--predicate',PRED]
    rows=[];lock=threading.Lock();state={'schema':'observer/2.2-local','argv':cmd,'ready':False,'matched':False}
    f=d/'observer-private.ndjson';err=d/'observer-private.err'
    stop=threading.Event();drain_failed=threading.Event();eof=threading.Event()
    drain_failure=[];cleanup=[]
    def issue(code):
        if code not in cleanup:cleanup.append(code)
    # Reserve raw file first; the drain thread owns its own handle. A stuck
    # worker must not leave the main thread closing its active file object.
    with f.open('xb'):pass
    el=err.open('xb')
    try:
        p=t=None
        def append(line):
            row=normalized(line)
            if row:
                with lock:rows.append(row)
        def drain():
            try:
                # A cancel-aware pipe read remains bounded even if an escaped
                # descendant keeps stdout open. Never signal that descendant.
                pending=bytearray()
                with f.open('ab') as out,selectors.DefaultSelector() as selector:
                    fd=p.stdout.fileno();selector.register(fd,selectors.EVENT_READ)
                    while not stop.is_set():
                        if not selector.select(.1):continue
                        if stop.is_set():break
                        chunk=os.read(fd,65536)
                        if not chunk:
                            if pending:append(bytes(pending))
                            eof.set()
                            break
                        if out.write(chunk)!=len(chunk):raise OSError('short observer write')
                        out.flush()
                        pending.extend(chunk)
                        at=0
                        while (end:=pending.find(b'\n',at))>=0:
                            append(bytes(pending[at:end+1]));at=end+1
                        if at:del pending[:at]
                        if len(pending)>128*1024**2:raise ValueError('observer line too large')
            except BaseException as exc:
                drain_failure.append('READ_OR_WRITE' if isinstance(exc,Exception) else 'INTERRUPTED')
                drain_failed.set()
            finally:
                try:p.stdout.close()
                except Exception:
                    if not drain_failure:drain_failure.append('READ_OR_WRITE')
                    drain_failed.set()
        def snap():
            with lock:return list(rows)
        def ping(field):
            attempts=[]
            state.setdefault('sentinel_attempts',{})[field]=attempts
            for _ in range(ping_attempts):
                if drain_failed.is_set() or p.poll() is not None:break
                tok=secrets.token_hex(16)
                ping_child=sp.Popen([str(target),'--signpost-ping',tok],stdout=sp.DEVNULL,stderr=el)
                try:code=ping_child.wait(timeout=4)
                except BaseException:
                    for code in reap_direct(ping_child,graceful=False):issue(code)
                    raise
                if type(code) is not int:raise ValueError('invalid sentinel exit')
                if code==78:
                    attempts.append('disabled')
                    time.sleep(.80)
                    continue
                if code:
                    attempts.append('producer_error')
                    raise ValueError('sentinel process failed')
                attempts.append('no_matching_pair')
                for _ in range(8):
                    time.sleep(.10)
                    if drain_failed.is_set():return False
                    try:pairs(snap(),tok,'ping',1)
                    except ValueError:continue
                    attempts[-1]='observed'
                    state[field]=tok
                    return True
            if attempts and all(v=='disabled' for v in attempts):
                state.setdefault('failure','sentinel_disabled_'+field)
            return False
        rec={'exit':None,'reason':'observer_not_ready'}
        setup=False
        try:
            try:
                p=sp.Popen(cmd,stdout=sp.PIPE,stderr=el)
                t=threading.Thread(target=drain,daemon=True);t.start()
                setup=True
            except Exception:
                issue('SETUP_ERROR')
                state.setdefault('failure','observer_setup')
                stop.set()
            if setup:
                if ping_attempts==1:time.sleep(1)
                state['ready']=ping('pre_token')
                if state['ready']:
                    begin=time.monotonic()
                    try:rec=command()
                    except (ValueError,sp.TimeoutExpired,OSError) as exc:
                        # Readiness succeeded; distinguish the recorder callback
                        # failure from an observer which never started it.
                        rec=dict(exit=None,reason='timeout' if isinstance(exc,sp.TimeoutExpired)
                                 else type(exc).__name__,elapsed=time.monotonic()-begin)
                        state.setdefault('failure','record_callback_failure')
                    if (type(rec) is not dict or 'exit' not in rec or
                            rec['exit'] is not None and type(rec['exit']) is not int):
                        rec=dict(exit=None,reason='invalid_result',elapsed=time.monotonic()-begin)
                        state.setdefault('failure','invalid_record_result')
                    state['alive_after']=p.poll() is None
                    if rec.get('cleanup_issues'):
                        state['tail_ping']=False
                        state.setdefault('failure','record_cleanup_unresolved')
                    else:
                        state['tail_ping']=ping('post_token')
                        if not state['tail_ping']:state.setdefault('failure','tail_sentinel')
                else:state.setdefault('failure','readiness_or_ndjson_schema')
        except (ValueError,sp.TimeoutExpired,OSError) as exc:
            state.setdefault('failure',type(exc).__name__)
        finally:
            # Even setup/thread-start failure and cancellation must own a
            # cleanup attempt. Do not mask an active failure via ordinary
            # signal/wait/join errors.
            if p is not None:
                for code in reap_direct(p,graceful=True):issue(code)
                state['observer_exit']=p.returncode
            else:state['observer_exit']=None
            if t is not None and t.ident is not None:
                try:t.join(timeout=3)
                except Exception:issue('JOIN_ERROR')
                if t.is_alive():
                    issue('JOIN_TIMEOUT');stop.set()
                    try:t.join(timeout=1)
                    except Exception:issue('JOIN_ERROR')
            elif p is not None:
                # No running worker owns stdout.
                stop.set()
                try:p.stdout.close()
                except Exception:issue('DRAIN_ERROR')
            if drain_failure:
                state['drain_failure']=drain_failure[0];issue('DRAIN_ERROR')
            if setup and not eof.is_set():issue('DRAIN_INCOMPLETE')
            if cleanup:
                state['cleanup_issues']=cleanup
                state.setdefault('failure','observer_drain_timeout' if 'WAIT_TIMEOUT' in cleanup else
                                 'observer_incomplete' if 'JOIN_TIMEOUT' in cleanup or 'DRAIN_INCOMPLETE' in cleanup
                                 else 'observer_cleanup')
    finally:
        try:el.close()
        except Exception:
            issue('LOG_CLOSE_ERROR')
            state['cleanup_issues']=cleanup
            state.setdefault('failure','observer_log_close')
    if (not state.get('failure') and state.get('alive_after') and type(rec.get('exit')) is int
            and rec['exit']==0 and calls.is_file()):
        try:
            c=json.loads(calls.read_text())
            if c['mode']!=mode or len(c['calls'])!=32:raise ValueError('calls')
            state['count']=pairs(snap(),c['capture'],mode,32)
            state['phases']=[x for x in snap() if x['token']==c['capture']]
            if type(state['observer_exit']) is not int or state['observer_exit'] not in (0,-signal.SIGINT,130):raise ValueError('observer exit')
            state['matched']=True
        except (OSError,KeyError,TypeError,ValueError,RecursionError):state.setdefault('failure','workload_endpoints')
    try:(d/'observer-tokens.json').write_text(json.dumps(snap(),sort_keys=True))
    except OSError:
        # Keep the actual recorder result even when final receipt I/O fails.
        state.setdefault('failure','observer_token_write')
        state['matched']=False
    return rec,state
