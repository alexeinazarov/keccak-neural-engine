"""Simulated runner-control tests: not a Mac, Core ML or ANE test."""
from pathlib import Path
import tempfile,sys,json,unittest,subprocess
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT))
import hosted_compat
class Test(unittest.TestCase):
 def simulate(self,kind,panel):
  with tempfile.TemporaryDirectory() as td:
   out=Path(td)/'result'
   def invoke(args,*,stdout,stderr,timeout,check):
    args=list(map(str,args));rc=0
    if 'swiftc' in args and '-o' in args:Path(args[args.index('-o')+1]).write_bytes(b'fake-swift-driver')
    elif args[:3]==['xcrun','coremlcompiler','compile']:
     if kind=='compile' and 'New-I-H-B32' in args[-2]:rc=1
     else:
      m=Path(args[-1])/'model.mlmodelc';m.mkdir();(m/'model.mil').write_text('FAKE: no Core ML execution')
    elif any(x.endswith('plan_probe.py') for x in args):
     if kind=='plan':rc=2
     else:Path(args[-2]).write_text('{"placement":"not evaluated","fake":true}')
    elif args[0].endswith('/cpu-compat'):
     if args[-1].endswith('bad.y'):
      rc=0 if kind=='negative' else 42;stdout.write(b'oracle mismatch\n')
     else:stdout.write(b'CPU_ONLY exact=yes, placement=not-evaluated\n')
    elif args[0].endswith('/corebench'):
     stdout.write(b'iteration,relative_start_ns,encode_ns,provider_ns,predict_ns,read_decode_ns,verify_ns\n')
     for j in range(32):stdout.write(f'{j},{j*10},1,1,1,1,1\n'.encode())
    else:stdout.write(b'FAKE TOOL OUTPUT\n')
    return subprocess.CompletedProcess(args,rc)
   with patch.object(hosted_compat.platform,'system',return_value='Darwin'),patch.object(hosted_compat.platform,'machine',return_value='arm64'),patch.object(hosted_compat.os,'getuid',return_value=501),patch.object(hosted_compat.subprocess,'run',side_effect=invoke),patch.object(sys,'argv',['hosted_compat.py','--panel',panel,'--out',str(out)]):
    if kind in ('compile','negative'):
     with self.assertRaises(ValueError):hosted_compat.main()
    else:hosted_compat.main()
   r=json.loads((out/'receipt.json').read_text())
   expected=7 if panel=='core' else 10
   if kind=='compile':self.assertEqual(len(r['results']),expected-1);self.assertEqual(len(r['failures']),1)
   elif kind=='negative':self.assertEqual(len(r['results']),0);self.assertEqual(len(r['failures']),expected)
   else:self.assertEqual(len(r['results']),expected);self.assertFalse(r['failures'])
   self.assertTrue(all(x['placement']=='not evaluated' for x in r['results']))
   if kind=='plan':self.assertTrue(all(x['plan_exit']==2 for x in r['diagnostics']))
 def test_core(self):self.simulate('normal','core')
 def test_expanded(self):self.simulate('normal','expanded')
 def test_compile_failure(self):self.simulate('compile','expanded')
 def test_bad_negative(self):self.simulate('negative','core')
 def test_plan_unavailable(self):self.simulate('plan','expanded')
if __name__=='__main__':unittest.main()
