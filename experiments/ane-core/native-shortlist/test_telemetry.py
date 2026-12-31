"""Simulated runner-control tests: not a Mac, Core ML or ANE test."""
from pathlib import Path
import tempfile,sys,json,unittest,subprocess
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT))
import hosted_compat
from test_bindings import Bindings

def timing():
 meta=('first_encode_ns=1 first_provider_ns=1 first_predict_ns=3 first_read_decode_ns=1 '
       'first_verify_ns=1 policy=cpu layout=W B=32 calls=32 load_ns=8 wall_ns=320 '
       'process_ns=450 exact=yes placement=unknown')
 return (meta+'\n'+hosted_compat.HEADER+'\n'+''.join(f'{j},{j*10},1,1,1,1,1\n' for j in range(32))).encode()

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
     if args[-1].endswith(('bad.y','bad-tail.y')):
      if args[-1].endswith('bad-tail.y'):
       self.assertEqual(Path(args[-2]).read_bytes(),(ROOT/'panel.x').read_bytes()[-51200:])
       expected=bytearray((ROOT/'panel.y').read_bytes()[-51200:]);expected[-1]^=1
       self.assertEqual(Path(args[-1]).read_bytes(),expected)
      rc=0 if kind=='negative' or (kind=='tail' and args[-1].endswith('bad-tail.y')) else 42;stdout.write(b'oracle mismatch\n')
     else:
      states=8 if kind=='short' else 256
      stdout.write(f'CPU_ONLY exact=yes, layout=W, alphabet=signed, batch=32, states={states}, placement=not-evaluated\n'.encode())
    elif args[0].endswith('/corebench'):
     raw=timing()
     stdout.write(raw.replace(b'B=32',b'B=8') if kind=='bad-time' else raw)
    else:stdout.write(b'FAKE TOOL OUTPUT\n')
    return subprocess.CompletedProcess(args,rc)
   with patch.object(hosted_compat.platform,'system',return_value='Darwin'),patch.object(hosted_compat.platform,'machine',return_value='arm64'),patch.object(hosted_compat.os,'getuid',return_value=501),patch.object(hosted_compat.subprocess,'run',side_effect=invoke),patch.object(sys,'argv',['hosted_compat.py','--panel',panel,'--out',str(out)]):
    if kind in ('compile','negative','short','tail'):
     with self.assertRaises(ValueError):hosted_compat.main()
    else:hosted_compat.main()
   r=json.loads((out/'receipt.json').read_text())
   expected=7 if panel=='core' else 10
   if kind=='compile':self.assertEqual(len(r['results']),expected-1);self.assertEqual(len(r['failures']),1)
   elif kind in ('negative','short','tail'):self.assertEqual(len(r['results']),0);self.assertEqual(len(r['failures']),expected)
   else:self.assertEqual(len(r['results']),expected);self.assertFalse(r['failures'])
   self.assertTrue(all(x['placement']=='not evaluated' for x in r['results']))
   if kind in ('normal','bad-time'):
    self.assertEqual([x['cpu_timing_valid'] for x in r['diagnostics']],[kind=='normal']*expected)
   if kind=='plan':self.assertTrue(all(x['plan_exit']==2 for x in r['diagnostics']))
 def test_short_receipt(self):self.simulate('short','core')
 def test_bad_timing_does_not_erase_exactness(self):self.simulate('bad-time','expanded')
 def test_timing(self):
  raw=timing();m=dict(layout='W',batch=32)
  hosted_compat.validate_timing(raw,m)
  for before,after in [(b'policy=cpu',b'policy=gpu'),(b'B=32',b'B=8'),(b'calls=32',b'calls=16'),
                       (b'exact=yes',b'exact=no'),(b'unknown',b'ANE'),(b'layout=W',b'layout=V'),
                       (b'policy=cpu',b'policy=cpu policy=cpu'),(b'wall_ns=320',b'wall_ns=314'),
                       (b'1,10,',b'1,4,'),(b'1,10,',b'1,10,-1,'),(b'1,10,1,',b'1,10,'),
                       (b'1,10,1,',b'1,10,bad,'),(b'1,10,1,',b'1,10,-1,'),
                       (b'load_ns=8',b'load_ns=18446744073709551616')]:
   with self.subTest(before=before,after=after),self.assertRaises(ValueError):
    hosted_compat.validate_timing(raw.replace(before,after,1),m)
 def test_core(self):self.simulate('normal','core')
 def test_expanded(self):self.simulate('normal','expanded')
 def test_compile_failure(self):self.simulate('compile','expanded')
 def test_bad_tail(self):self.simulate('tail','core')
 def test_bad_negative(self):self.simulate('negative','core')
 def test_plan_unavailable(self):self.simulate('plan','expanded')
if __name__=='__main__':unittest.main()
