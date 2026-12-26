"""Portable unit tests. No trace, device, model result or positive placement verdict is produced."""
import sys,unittest,subprocess,tempfile,os
from pathlib import Path
from unittest.mock import patch
import report
class RefusalTests(unittest.TestCase):
    def test_strict_missing_binding(self):
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run([sys.executable,'mac/report.py',d,'strict',d],capture_output=True,timeout=30)
            self.assertEqual(p.returncode,2)
            self.assertEqual(report.read(Path(d)/'strict.json')['result'],'NOT DEMONSTRATED')
    def blocked(self,profile,policy='CPU_AND_NE'):
        fake=({'host':profile,'label':'W8','policy':policy,'program':{'ops':480}},'unit')
        with patch.object(report,'binding',return_value=fake),patch.object(report,'manual',side_effect=AssertionError('unexpected review')):
            with self.assertRaises(ValueError):report.strict(None,None)
    def test_unsupported_policy(self):
        self.blocked({},'CPU_AND_GPU')
    def test_virtual(self):
        self.blocked({'machine':'arm64','hw.model':'VirtualMac2,1'})
    def test_no_engine(self):
        self.blocked({'machine':'arm64','kern.hv_vmm_present':'0','available':['MLCPUComputeDevice']})
    def test_no_identity(self):
        self.blocked({'machine':'arm64','kern.hv_vmm_present':'0','available':['MLNeuralEngineComputeDevice'],'os':None})
    def test_wrong_output_digest(self):
        r={'mode':'predict','binding':'unit','traced':True,'calls':[dict(iteration=0,exact=True,start_ns=1,end_ns=2,predict_ns=1,vector=0,input='a',actual='wrong')]}
        with patch.object(report,'read',side_effect=[r,[dict(input='a',expected='correct')]]):
            with self.assertRaisesRegex(ValueError,'wrong vector'):report.check_calls(Path('.'),None,'unit',1,True,'predict')
    def test_native_script_guards(self):
        for f in ('mac/run.sh','mac/adaptive.sh','replay.sh'):
            r=subprocess.run(['bash','-n',f]);self.assertEqual(r.returncode,0)
        if sys.platform=='linux':
            for f in ('mac/run.sh','mac/adaptive.sh'):
                p=subprocess.run(['bash',f],env={**os.environ,'KREPO':'/unused'},capture_output=True,timeout=15)
                self.assertEqual(p.returncode,2)
if __name__=='__main__':unittest.main(verbosity=2)
