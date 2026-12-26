import hashlib,json,subprocess,sys,tempfile,unittest,zipfile,stat
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from import_result import import_receipt,inspect
from receipt import read_archive,hardware_provenance,LABELS
from launch import safe_archive

class ImportTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name);self.repo=self.root/'repo';self.repo.mkdir()
        subprocess.run(['git','init','-q',self.repo],check=True)
        subprocess.run(['git','-C',self.repo,'-c','user.name=Test','-c','user.email=test@example.invalid','commit','--allow-empty','-qm','fixture'],check=True)
        self.commit=subprocess.check_output(['git','-C',self.repo,'rev-parse','HEAD'],text=True).strip()
    def tearDown(self):self.temp.cleanup()
    def fixture(self,runid,tag='mac-0123456789ab',extra=None):
        root=self.root/runid;root.mkdir();p=hardware_provenance({'chip_fabrication_country':'TW','source':'participant-reported'})
        values={'BUILD.json':{'source_commit':self.commit,'binary_sha256':'a'*64,'packages':{k:'b'*64 for k in LABELS}},'run.json':{'schema':1,'source_commit':self.commit,'run_id':runid,'device_tag':tag,'hardware_provenance':p,'placement':'NOT DEMONSTRATED','cells':[{'label':'W8','policy':'CPU_ONLY','order':0,'directory':'00-W8-CPU_ONLY','compile_and_exact_exit':1}]},'summary.json':{'placement':'NOT DEMONSTRATED','cells':[{'label':'W8','policy':'CPU_ONLY','passed':False}]},'00-W8-CPU_ONLY/failure.json':{'exception':'BoundaryError','stage':'native_exactness','code':'nonbinary_signed_output'}}
        if extra:values.update(extra)
        for name,val in values.items():
            target=root/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(json.dumps(val))
        archive=self.root/(runid+'.zip');safe_archive(root,archive);return archive
    def test_multiple_devices_and_repeats_are_immutable(self):
        a=self.fixture('1'*32);b=self.fixture('2'*32);c=self.fixture('3'*32,'mac-abcdef123456')
        destinations=[import_receipt(x,self.repo) for x in (a,b,c)]
        self.assertEqual(len(set(destinations)),3)
        for p in destinations:self.assertTrue((p/'IMPORT.json').is_file())
        with self.assertRaises(ValueError):import_receipt(a,self.repo)
    def test_privacy_and_provenance_rejections(self):
        with self.assertRaises(ValueError):self.fixture('4'*32,extra={'00-W8-CPU_ONLY/host.json':{'username':'private'}})
        with self.assertRaises(ValueError):self.fixture('5'*32,extra={'00-W8-CPU_ONLY/host.json':{'path':'/Users/somebody/private'}})
        with self.assertRaises(ValueError):hardware_provenance({'serial_number':'should not be collected'})
        with self.assertRaises(ValueError):hardware_provenance({'chip_fabrication_country':'TW'})
    def test_bad_path_digest_and_link_rejected(self):
        for case,name,h,link in [('path','../secret.json','a'*64,False),('hash','run.json','a'*64,False),('link','run.json',hashlib.sha256(b'{}').hexdigest(),True)]:
            p=self.root/(case+'.zip')
            with zipfile.ZipFile(p,'w') as z:
                info=zipfile.ZipInfo(name)
                if link:info.external_attr=(stat.S_IFLNK|0o777)<<16
                z.writestr(info,b'{}');z.writestr('SHA256SUMS',h+'  '+name+'\n')
            with self.assertRaises(ValueError):read_archive(p)
