import ast,sys,stat
from auditlib import *
source=(Path('../../github_recovery/main-results')).resolve();sys.path.insert(0,str(source/'physical-mac'))
import screen_result,receipt,import_result
parsed=ast.parse((out/'challenge.py').read_text()); keep={'enc','altered','wrapper','result'}
exec(compile(ast.Module(body=[x for x in parsed.body if isinstance(x,ast.FunctionDef) and x.name in keep],type_ignores=[]),'fixture_builders','exec'),globals())
smoke_cache=smoke();check()
cases='empty missing-id missing-control bad-control missing-vector bad-duration false-exact wrong-output replaced-pair bad-shape missing-events wrong-events bad-dtype bad-summary bad-placement fake-plan no-reversal bad-binding bad-package rebound-package rebound-cli rebound-program bad-compiled-list foreign-source boolean-exit username home mail extra-field address opaque future process-text not-finite orphan zero-cells-error invalid-label no-report duplicate-key escape absolute raw-xml link fifo device duplicate-entry duplicate-manifest corrupt manifest-missing'.split()
with tempfile.TemporaryDirectory(dir=work) as t:
 t=Path(t);kitpath=local_kit(t);(kitpath/'bin/probe').chmod(0o700);(kitpath/'run.sh').chmod(0o700)
 actual=t/'genuine.zip';archive(smoke_cache,actual)
 assert screen_result.validate(actual,kitpath)==2
 rows=[]
 for k in cases:
  z=t/(k+'.zip');wrapper(k,z)
  rows.append(dict(test=k,result=result(lambda:screen_result.validate(z,kitpath))))
 print('generic trusted-kit screen accepted:',[r for r in rows if r['result']=='accepted']);assert all(r['result']!='accepted' for r in rows);table('dot-generic-screen.csv',rows)
