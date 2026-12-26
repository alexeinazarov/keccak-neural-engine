import contextlib,io,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from protocol import cohort,CPU,GPU,ANE
from receipt import hardware_provenance
import launch

class VolunteerTests(unittest.TestCase):
    def test_device_policy_cohorts(self):
        self.assertEqual(cohort('strict',123,[CPU]),[])
        self.assertEqual(cohort('strict',123,[CPU,ANE]),[('Control','CPU_AND_NE'),('W8','CPU_AND_NE'),('V32','CPU_AND_NE')])
        self.assertEqual(cohort('adaptive',123,[CPU]),[('Control','CPU_ONLY'),('W8','CPU_ONLY'),('V32','CPU_ONLY')])
        self.assertEqual(cohort('adaptive',123,[CPU,GPU])[:3],[('Control','CPU_ONLY'),('W8','CPU_AND_GPU'),('V32','CPU_AND_GPU')])
        full=cohort('adaptive',123,[CPU,GPU,ANE]);self.assertEqual(len(full),7);self.assertEqual(full[1],('W8','ALL'))
        self.assertEqual(len(cohort('full',123)),38)
    def test_metadata_rejects_impossible_values(self):
        for p in ({'chip_fabrication_country':'XX'},{'mac_assembly_month':'2099-12'},{'chip_process_designation':'TEST-NODE'}):
            with self.assertRaises(ValueError):hardware_provenance(dict(p,source='participant-reported'))
        self.assertEqual(hardware_provenance({'chip_process_designation':'TSMC N3B','source':'participant-reported'})['chip_process_designation'],'TSMC N3B')
    def test_capability_missing_strict_and_cpu_adaptive(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);root=base/'kit';root.mkdir();(root/'bin').mkdir();(root/'bin/probe').write_text('inert');(root/'BUILD.json').write_text(json.dumps({'source_commit':'a'*40}));home=base/'home';home.mkdir()
            def run(profile,devices):
                out=base/profile
                def fake(argv,log,env,*unused):
                    if log.name=='capability.log':(log.parent/'capability.json').write_text(json.dumps({'status':'queried','devices':devices}))
                    return 0
                with patch.object(launch,'ROOT',root),patch.object(launch,'invoke',side_effect=fake),patch.object(sys,'argv',['launch.py','--out',str(out),'--profile',profile,'--venv',str(base/'mock-venv'),'--trace-scope','none']),patch.dict(os.environ,HOME=str(home)),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):rc=launch.main()
                return rc,json.loads((out/'run.json').read_text())
            rc,s=run('strict',[CPU]);self.assertEqual(rc,2);self.assertEqual(s['compatibility'],'ANE_NOT_EXPOSED');self.assertEqual(s['cells'],[])
            rc,a=run('adaptive',[CPU]);self.assertEqual(rc,0);self.assertEqual(a['cells'][0]['gpu_status'],'NOT_EXPOSED');self.assertEqual(len(a['cells']),3)
