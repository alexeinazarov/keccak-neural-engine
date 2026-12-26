import ast,sys,stat
from auditlib import *
# Only reviewed, inert fixture-construction functions. Do not execute unrelated script main or imports.
parsed=ast.parse((out/'challenge.py').read_text()); keep={'enc','altered','wrapper','result'}
functions=ast.Module(body=[x for x in parsed.body if isinstance(x,ast.FunctionDef) and x.name in keep],type_ignores=[])
exec(compile(functions,'reviewed_fixture_builders','exec'),globals())
smoke_cache=smoke();check()
mode=sys.argv[1];source=(src if mode=='original' else work/'patched').resolve()
sys.path.insert(0,str(source/'physical-mac'))
import receipt,import_result,screen
cases='empty missing-id missing-control bad-control missing-vector bad-duration false-exact wrong-output replaced-pair bad-shape missing-events wrong-events bad-dtype bad-summary bad-placement fake-plan no-reversal bad-binding bad-package rebound-package rebound-cli rebound-program bad-compiled-list foreign-source boolean-exit username home mail extra-field address opaque future process-text not-finite orphan zero-cells-error invalid-label no-report duplicate-key escape absolute raw-xml link fifo device duplicate-entry duplicate-manifest corrupt manifest-missing'.split()
def inspect(z):
 d,o,_=receipt.read_archive(z);return import_result.inspect(o,d)
with tempfile.TemporaryDirectory(dir=work) as t:
 t=Path(t);kitpath=local_kit(t);(kitpath/'bin/probe').chmod(0o700);(kitpath/'run.sh').chmod(0o700)
 actual=t/'genuine.zip';archive(smoke_cache,actual)
 assert screen.validate(actual)==2
 assert result(lambda:inspect(actual))=='accepted'
 res=[]
 for k in cases:
  z=t/(k+'.zip');wrapper(k,z)
  item={'test':k,'structural':result(lambda:inspect(z)),'screen':result(lambda:screen.validate(z))}
  if mode=='patched':
   def trust():
    d,o,_=receipt.read_archive(z);import_result.inspect(o,d);import_result.compare_kit(o,d,kitpath)
   item['trusted_kit']=result(trust)
  res.append(item)
 assert all(r['screen']!='accepted' for r in res)
 print(mode,'structural accepted',sum(x['structural']=='accepted' for x in res),'of',len(res),'screen accepted',sum(x['screen']=='accepted' for x in res))
 if mode=='patched':print('trusted-kit accepted:',[x['test'] for x in res if x['trusted_kit']=='accepted'])
 table('dot-'+mode+'-fixtures.csv',res)
