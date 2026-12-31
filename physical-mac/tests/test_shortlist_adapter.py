"""Run the real offline CLI on the repository checkout, with no physical calls."""
from copy import deepcopy
from pathlib import Path
import hashlib
import shutil
import json
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT/'shortlist_preflight.py'
sys.path.insert(0, str(ROOT))
import shortlist_preflight as adapter


class TestShortlistAdapter(unittest.TestCase):
    def invoke(self, subset, *args):
        return subprocess.run([sys.executable, '-B', str(CLI), '--subset', subset, *args],
                              capture_output=True, text=True, timeout=30)

    def test_expanded_and_core(self):
        for subset, count in [('expanded-10/1',10), ('core-7/1',7)]:
            r = self.invoke(subset)
            self.assertEqual(r.returncode, 0, r.stderr)
            p = json.loads(r.stdout)
            self.assertEqual(p['schema'], adapter.SCHEMA)
            self.assertEqual(p['subset'], subset)
            self.assertFalse(p['authorized'])
            self.assertEqual(p['placement'], 'UNRESOLVED')
            self.assertEqual(len(p['models']), count)
            self.assertEqual([x['call'] for x in p['batches']], list(range(64)))
            self.assertEqual(len({x['input'] for x in p['batches']}),64)
            self.assertEqual(p['states_per_model'],2048)
            self.assertTrue(all(m['batch']==32 and m['alphabet']=='signed' for m in p['models']))
            adapter.check(p, subset)

    def test_rehearsal_and_bad_routes(self):
        for subset, count in [('expanded-10/1',640),('core-7/1',448)]:
            run = self.invoke(subset,'--rehearse')
            self.assertEqual(run.returncode,0,run.stderr)
            result=json.loads(run.stdout)
            self.assertFalse(result['authorized'])
            self.assertEqual(result['model_calls_executed'],0)
            self.assertEqual(result['routes_checked'],count)
            self.assertEqual(result['placement'],'UNRESOLVED')
            self.assertEqual(len({r['requests_sha256'] for r in result['models']}),count//64)
        p=adapter.preflight('expanded-10/1')
        rows=list(adapter.dry_requests(p))
        self.assertEqual(len(adapter.audit_requests(p,rows)),10)
        g2=next(r for r in rows if r['label']=='New-G2-H-B32')
        for bad in (rows[:8]+[dict(rows[0],call=8)]+rows[9:],
                    [dict(g2,label=rows[0]['label'])]+rows[1:],
                    [r for r in rows if r['label']!='New-Y-W-B32'],
                    [dict(rows[0],call=False)]+rows[1:], rows+[None]):
            with self.assertRaises(ValueError):
                adapter.audit_requests(p,bad)

    def test_mutations(self):
        p = adapter.preflight('expanded-10/1')
        changes = [('authorized',True), ('subset','core-7/1'), ('placement','ANE'),
                   ('batches',p['batches'][:8]*8), ('batches',p['batches'][::-1]),
                   ('batches',p['batches'][:-1]), ('batches',p['batches']+[p['batches'][-1]]), ('models',p['models'][:-1])]
        for field, value in changes:
            m = deepcopy(p)
            m[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                adapter.check(m, 'expanded-10/1')
        for field,value in [('role','primary'), ('package_inventory_sha256','foreign'),
                            ('batch',8), ('alphabet','binary'), ('layout','V')]:
            m = deepcopy(p)
            m['models'][-1][field] = value
            with self.subTest(field=field),self.assertRaises(ValueError):
                adapter.check(m,'expanded-10/1')
        m = deepcopy(p)
        m['batches'][0]['call'] = False
        with self.assertRaises(ValueError):
            adapter.check(m,'expanded-10/1')
        m = deepcopy(p)
        m['batches'][0]['expected'] = p['batches'][1]['expected']
        with self.assertRaises(ValueError):
            adapter.check(m,'expanded-10/1')

    def test_relocated_manifest_and_verifier(self):
        with tempfile.TemporaryDirectory() as td:
            initial = Path(td)/'kit'
            initial.mkdir()
            adapter.copy_into_kit(initial)
            shutil.copyfile(ROOT/'verify_bundle.py',initial/'verify_bundle.py')
            (initial/'BUILD.json').write_text('{}') # mock seal marker, not native build evidence
            def seal(folder):
                rows = [(p.relative_to(folder).as_posix(),hashlib.sha256(p.read_bytes()).hexdigest())
                        for p in sorted(folder.rglob('*')) if p.is_file() and p!=folder/'SHA256SUMS']
                (folder/'SHA256SUMS').write_text(''.join(f'{h}  {n}\n' for n,h in rows))
            seal(initial)
            kit = Path(td)/'relocated kit'
            shutil.move(initial,kit)
            def run():
                return subprocess.run([sys.executable,'-B',str(kit/'shortlist_preflight.py'),
                                       '--subset','expanded-10/1'],capture_output=True,text=True,timeout=30)
            good = run()
            self.assertEqual(good.returncode,0,good.stderr)
            self.assertEqual(good.stdout,self.invoke('expanded-10/1').stdout)
            dry=subprocess.run([sys.executable,'-B',str(kit/'shortlist_preflight.py'),
                                '--subset','expanded-10/1','--rehearse'],capture_output=True,timeout=30)
            self.assertEqual(dry.returncode,0,dry.stderr)
            self.assertEqual(json.loads(dry.stdout),adapter.rehearse('expanded-10/1'))
            verifier=kit/'shortlist/verify_panel.py'
            original=verifier.read_bytes()
            verifier.write_bytes(b'raise RuntimeError("SWAPPED CODE EXECUTED")\n')
            seal(kit)  # outer manifest alone is not a trusted identity
            bad=run()
            self.assertNotEqual(bad.returncode,0)
            self.assertIn('untrusted verifier',bad.stderr)
            self.assertNotIn('SWAPPED CODE EXECUTED',bad.stderr)
            verifier.write_bytes(original)
            for name in ('models/SHA256SUMS','junk.pyc'):
                f=kit/'shortlist'/name
                f.write_bytes(b'ignored?')
                seal(kit)
                self.assertNotEqual(run().returncode,0)
                f.unlink()
            seal(kit)
            self.assertEqual(run().stdout,good.stdout)
            shutil.move(kit/'shortlist',Path(td)/'missing-shortlist')
            seal(kit)
            self.assertNotEqual(run().returncode,0)
            self.assertEqual(run().stdout,'')

    def test_cli_mismatch_and_no_execute(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/'plan.json'
            path.write_text(json.dumps(adapter.preflight('core-7/1')))
            self.assertEqual(self.invoke('core-7/1','--check',str(path)).returncode,0)
            wrong = self.invoke('expanded-10/1','--check',str(path))
            self.assertEqual(wrong.returncode,2)
            self.assertEqual(wrong.stdout,'')
            self.assertNotEqual(self.invoke('expanded-10/1','--execute').returncode,0)
            path.write_text(path.read_text().replace('"authorized": false','"authorized": true, "authorized": false'))
            invalid=self.invoke('core-7/1','--check',str(path))
            self.assertEqual(invalid.returncode,2)
            self.assertIn('duplicate JSON field',invalid.stderr)
            self.assertEqual(list(Path(td).iterdir()),[path])


if __name__ == '__main__':
    unittest.main()
