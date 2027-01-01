"""Public launch boundaries and scheduler-name discovery, no Mac invocation."""
from pathlib import Path
import json, os, subprocess as sp, sys, tempfile, unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'runtime/mac'))
import native_tooling as nt

class Entry(unittest.TestCase):
    def launch(self, *args):
        env=dict(os.environ,KECCAK_PYTHON=sys.executable)
        return sp.run(['bash',str(ROOT/'Start Research.command'),*args],
                      env=env,capture_output=True,timeout=45)

    def test_verbose_rehearsal_through_public_launcher(self):
        normal=self.launch('--rehearse')
        self.assertEqual(normal.returncode,0)
        self.assertEqual(json.loads(normal.stdout)['model_calls_executed'],0)
        for args in [('--rehearse','--vvv'),('--vvv','--rehearse')]:
            r=self.launch(*args)
            self.assertEqual(r.returncode,0)
            self.assertEqual(normal.stdout,r.stdout)
            self.assertIn(b'[vvv]',r.stderr)
            self.assertNotIn(str(ROOT).encode(),r.stderr)

    def test_no_mode_injection_through_launcher(self):
        for args in [('--vvv','--vvv'),('--vvv','--hosted-cpu'),('--vvv','--record'),
                     ('--vvv --rehearse',),('--vvv','--rehearse','--check')]:
            self.assertEqual(self.launch(*args).returncode,2)

    def test_forwarding_without_mac_execution(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'launcher with spaces'
            root.mkdir()
            (root/'Start Research.command').write_bytes((ROOT/'Start Research.command').read_bytes())
            (root/'control_start.sh').write_text('printf "args=%s:%s" "$#" "${1:-}"\n')
            for args,result in [([],b'args=0:'),(['--vvv'],b'args=1:--vvv')]:
                env=dict(os.environ,KECCAK_PREFLIGHT_ONLY='0')
                self.assertEqual(sp.check_output(['bash',str(root/'Start Research.command'),*args],env=env),result)

    def test_scheduler_advertisement_is_not_capture(self):
        for templates,instruments,expected in [
                ('System Trace','Thread State Trace',(True,True)),
                ('Metal System Trace','Thread State Trace (custom)',(False,False)),
                ('','',(None,None)),(None,None,(None,None))]:
            inventory={'templates':templates,'instruments':instruments,
                       'chip':'Private detail: /Users/hidden/machine','virtual':'1'}
            with patch.object(nt,'output',side_effect=lambda d,r,k:inventory.get(k)):
                doc=nt.summarize(None,{},'Darwin','arm64','hosted-virtual')
            info=doc['scheduler_discovery']
            self.assertEqual((info['system_trace_exact_name'],info['thread_state_trace_exact_name']),expected)
            self.assertNotIn('hidden',json.dumps(doc))
            self.assertFalse(doc['processor_trace']['qualified'])
            self.assertEqual(doc['placement'],'NOT DEMONSTRATED')
