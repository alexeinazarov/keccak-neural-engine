from auditlib import *
import importlib.util
def run(args,cwd,py=None,expected=0):
    env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1';env['PYTHONOPTIMIZE']=''
    if py:env['PYTHONPATH']=os.pathsep.join(map(str,py))
    else:env.pop('PYTHONPATH',None)
    r=sp.run(args,cwd=cwd,env=env,capture_output=True,text=True,timeout=140)
    clean=r.stdout+r.stderr
    for where,token in [(str(Path.cwd()),'<audit>'),(str(Path.cwd().parent),'<work>'),(sys.executable,'python')]:clean=clean.replace(where,token)
    clean=re.sub(r'private-work/tmp[\w-]+','private-work/TEMP',clean)
    print('$',' '.join(['python' if i==sys.executable else i for i in args]),'exit',r.returncode,flush=True)
    print(clean.strip())
    assert r.returncode==expected
def one(patch):
    local=(work/'patched' if patch else src).resolve();name='candidate' if patch else 'original'
    print(name,flush=True)
    with tempfile.TemporaryDirectory(dir=work) as where:
        d=local_kit(where).resolve()
        pm=local/'physical-mac'
        isolated=(Path(where)/'tests').resolve()
        shutil.copytree(pm,isolated/'physical-mac',ignore=shutil.ignore_patterns('__pycache__'))
        if patch:
            for a in ('run.sh','verify_bundle.py','import_result.py','receipt.py','launch.py'):shutil.copyfile(pm/a,d/a)
            for x in (pm/'runtime/mac').glob('*.py'):shutil.copyfile(x,d/'mac'/x.name)
        py=[d,d/'study',d/'ci',d/'mac']
        run([sys.executable,'-m','unittest','discover','-s','physical-mac/tests','-v'],isolated)
        run([sys.executable,'mac/gate_tests.py'],d,py)
        if not patch:run([sys.executable,'study/test_keccak.py'],d,py)
        for sh in ('run.sh','build_local.sh'):
            run(['bash','-n',sh],isolated/'physical-mac')
        run(['bash','build_local.sh','nowhere'],isolated/'physical-mac',expected=2)
        for p in (isolated/'physical-mac').rglob('*.py'):compile(p.read_text(),p.name,'exec')
        print('AST/compile check for .py files complete')
        if not patch:run([sys.executable,'verify_bundle.py','.'],d)
        if patch:
            # Exercise new bundle mode checks only with inert placeholders.
            z=Path(where)/'toy';(z/'bin').mkdir(parents=True)
            for name in ('bin/probe','run.sh'):
                (z/name).write_bytes(b'test');(z/name).chmod(0o700)
            (z/'SHA256SUMS').write_text(''.join(f"{sha(b'test')}  {n}\n" for n in ('bin/probe','run.sh')))
            sys.path.insert(0,str(pm));import verify_bundle
            assert verify_bundle.verify(z)==2
            (z/'bin/probe').chmod(0o600)
            try:verify_bundle.verify(z)
            except ValueError:pass
            else:raise AssertionError
            print('Inert owner-mode tests passed')
if __name__=='__main__':
    check();one(False);one(True);check()

