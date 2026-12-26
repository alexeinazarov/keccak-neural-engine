import hashlib,json,sys,tempfile,unittest,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from verify_bundle import verify
from launch import safe_archive
from publish_smoke import collect

class PortableTests(unittest.TestCase):
    def test_strict_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);(p/'model').write_bytes(b'abc');(p/'SHA256SUMS').write_text(hashlib.sha256(b'abc').hexdigest()+'  model\n');self.assertEqual(verify(p),1)
            (p/'model').write_bytes(b'bad')
            with self.assertRaises(ValueError):verify(p)
            (p/'model').write_bytes(b'abc');(p/'extra').write_text('unexpected')
            with self.assertRaises(ValueError):verify(p)
            (p/'extra').unlink();(p/'link').symlink_to('model')
            with self.assertRaises(ValueError):verify(p)
    def test_archive_byte_identity_and_privacy(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);run=p/'run';run.mkdir();cell=run/'00-W8-CPU_AND_NE';cell.mkdir();(cell/'binding.json').write_bytes(b'{ "test": 0 }\n');(cell/'trace.xml').write_text('secret raw trace');(cell/'Combined').mkdir();(cell/'Combined/index.json').write_text('{"template":"custom (hash recorded)"}\n');(cell/'Combined/record.log').write_text('secret')
            (run/'venv').mkdir();(run/'venv/host.json').write_text('{"secret":"environment"}')
            archive=p/'out.zip';self.assertEqual(safe_archive(run,archive),2)
            with zipfile.ZipFile(archive) as z:
                self.assertEqual(z.read('00-W8-CPU_AND_NE/binding.json'),b'{ "test": 0 }\n');self.assertEqual(len(z.namelist()),3)
                for l in z.read('SHA256SUMS').decode().splitlines():
                    h,f=l.split('  ',1);self.assertEqual(h,hashlib.sha256(z.read(f)).hexdigest())
            public=p/'public';public.mkdir();collect(archive,public);self.assertEqual((public/'00-W8-CPU_AND_NE/binding.json').read_bytes(),b'{ "test": 0 }\n')
if __name__=='__main__':unittest.main(verbosity=2)
