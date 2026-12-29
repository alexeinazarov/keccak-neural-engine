"""Private commissioning state machine: ordered, hash-bound, never auto-replay a mutation.
A completed structural stage is not proof of hardware placement or authenticated human review.
"""
from pathlib import Path
import hashlib, json, os, stat, fcntl, contextlib

SCHEMA='keccak-commissioning/1'
STAGES=('prepare-control','capture-cpu','review-cpu','capture-gpu','review-gpu',
        'capture-ane','review-ane','seal-controls','prepare-v32','capture-v32','review-v32')
CONTROL='00-ANEControl-CPU_AND_NE'
TARGET='01-V32-CPU_AND_NE'
REVIEW_FILES={'review.json','decoded-v2.json','intervals.csv'}
TARGET_HOLD='V32 target withheld: real-device semantic qualification and independent release review required'

def require_target_release():
    # This candidate deliberately has no release override: a new reviewed revision is needed.
    # A structural journal cannot authorize target execution. Not an OS security boundary.
    raise ValueError(TARGET_HOLD)

def need(ok,why):
    if not ok:raise ValueError(why)

def sha(path):
    p=Path(path);need(p.is_file() and not p.is_symlink(),'not a regular evidence file')
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def read(path):
    def pairs(xs):
        d=dict(xs);need(len(d)==len(xs),'duplicate JSON key');return d
    p=Path(path);need(p.is_file() and not p.is_symlink(),'missing or linked receipt')
    return json.loads(p.read_bytes(),object_pairs_hook=pairs)

def write_once(path,data):
    p=Path(path);raw=(json.dumps(data,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    # Exclusive name reservation precedes write. A partial write after interruption is a blocker,
    # never silently accepted or overwritten. Preserve interrupted state for investigation.
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def files(root,subtree,*,skip_reviews=False,skip_capture_dirs=False):
    root=Path(root);subtree=Path(subtree);need(subtree.is_dir() and not subtree.is_symlink() and subtree.resolve().is_relative_to(root.resolve()),'unsafe inventory directory')
    rows={}
    for p in sorted(subtree.rglob('*')):
        rel=p.relative_to(subtree)
        if skip_capture_dirs and rel.parts[0] in ('CPUCombined','GPUCombined','Combined'):continue
        need(not p.is_symlink(),'linked evidence')
        mode=p.stat().st_mode
        need(stat.S_ISDIR(mode) or stat.S_ISREG(mode),'nonregular evidence')
        if p.is_file():
            if skip_reviews and len(rel.parts)==1 and rel.name in REVIEW_FILES:continue
            rows[p.relative_to(root).as_posix()]=sha(p)
    need(rows,'empty inventory')
    return rows

def verify_inventory(root,expected):
    need(isinstance(expected,dict) and expected,'missing stage inventory')
    for k,digest in expected.items():
        name=Path(k);p=root/name
        need(not name.is_absolute() and '..' not in name.parts and p.resolve()==p and p.is_relative_to(root),'unsafe stage path')
        need(len(digest)==64 and sha(p)==digest,'stage evidence changed: '+k)

def session(root):
    root=Path(root);h=read(root/'run.json')
    need(h['schema']==SCHEMA and h['placement']=='NOT DEMONSTRATED','wrong session')
    need(h['build_sha256']==sha(root/'BUILD.json'),'session build changed')
    need(h['template_sha256']==sha(root/'combined.tracetemplate'),'session template changed')
    need(h.get('source_commit') and h['source_commit']==read(root/'BUILD.json').get('source_commit'),'session source mismatch')
    verify_inventory(root,h.get('tool_inventory'))
    need(h['plan']==[{'label':'ANEControl','directory':CONTROL,'policy':'CPU_AND_NE'},{'label':'V32','directory':TARGET,'policy':'CPU_AND_NE'}],'session plan changed')
    return h

def paths(root,stage):
    i=STAGES.index(stage)
    return root/'journal'/f'{i:02d}-{stage}.started.json',root/'journal'/f'{i:02d}-{stage}.done.json'

def prefix(root,verify=True):
    h=session(root);completed=[];previous=sha(root/'run.json');blocked=None
    journal=root/'journal';need(journal.is_dir() and not journal.is_symlink(),'bad journal')
    expected_names=set()
    for stage in STAGES:
        start,done=paths(root,stage)
        expected_names.update((start.name,done.name))
        started=start.exists() or start.is_symlink();finished=done.exists() or done.is_symlink()
        if blocked is not None or len(completed)!=STAGES.index(stage):
            need(not started and not finished,'out-of-order journal state');continue
        if not started and not finished:continue
        need(started,'completion without start')
        a=read(start);need(a=={'schema':SCHEMA,'stage':stage,'prior':previous,'session':h['run_id']},'invalid start chain')
        if not finished:blocked=stage;continue
        b=read(done);need(set(b)=={'schema','stage','start','inventory','session'} and b['schema']==SCHEMA and b['stage']==stage and b['start']==sha(start) and b['session']==h['run_id'],'invalid completion')
        if verify:verify_inventory(root,b['inventory'])
        completed.append(stage);previous=sha(done)
    need({p.name for p in journal.iterdir()}<=expected_names,'unexpected journal member')
    return completed,blocked,previous

@contextlib.contextmanager
def exclusive(root):
    lock=root/'.session.lock';fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('another stage is running')
        yield
    finally:os.close(fd)

def stage(root,name,action):
    """action returns an exact immutable inventory. A failed/interrupted stage stays started."""
    with exclusive(root):
        h=session(root);done,blocked,prior=prefix(root)
        need(blocked is None,'interrupted stage; preserve this run and use a new session')
        need(len(done)<len(STAGES) and STAGES[len(done)]==name,'stage not eligible')
        start,end=paths(root,name)
        write_once(start,{'schema':SCHEMA,'stage':name,'prior':prior,'session':h['run_id']})
        start_hash=sha(start)
        inventory=action();verify_inventory(root,inventory)
        need(prefix(root)==(done,name,prior) and sha(start)==start_hash,'prefix changed while stage ran')
        write_once(end,{'schema':SCHEMA,'stage':name,'start':start_hash,'inventory':inventory,'session':h['run_id']})
        return name

def controls_sealed(root):
    """Full chain and all captured/reviewed bytes must survive; no trust in a mere flag."""
    completed,blocked,_=prefix(root)
    need('seal-controls' in completed and blocked in (None,'prepare-v32','capture-v32','review-v32'),'controls not sealed')
    # No extra substitution in the reviewed control tree.
    _,end=paths(root,'seal-controls');saved=read(end)['inventory']
    need(files(root,root/CONTROL)==saved,'control tree no longer exactly matches seal')
    return sha(end)
