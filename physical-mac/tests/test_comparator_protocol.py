import sys,unittest,tempfile,json,hashlib,argparse
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'comparators'))
from measure import validate_csv,command
from paired import compare
class ComparatorTests(unittest.TestCase):
    def test_native_validation(self):
        good=[dict(iteration=str(i),batch='8',ns='100') for i in range(8)]
        self.assertTrue(validate_csv(good,'pair',8,8))
        for mutate in ('negative','batch','order','extra'):
            a=[dict(x) for x in good]
            if mutate=='negative':a[0]['ns']='-1'
            elif mutate=='batch':a[0]['batch']='32'
            elif mutate=='order':a[1]['iteration']='0'
            else:a[0]['inserted']='x'
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):validate_csv(a,'pair',8,8)
    def test_metal_boundary(self):
        r=dict(iteration='0',batch='8',copy_in_ns='2',submit_wait_ns='5',copy_out_ns='3',raw_service_ns='10',gpu_command_ns='3.9')
        self.assertTrue(validate_csv([r],'metal',1,8));r['raw_service_ns']='9'
        with self.assertRaises(ValueError):validate_csv([r],'metal',1,8)
    def test_bound_native_binary_and_corpus(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);b=root/'build';c=root/'corpus';b.mkdir();c.mkdir();sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
            exe=b/'native';exe.write_bytes(b'fake');(b/'build.json').write_text(json.dumps({'schema':'comparators/1','outputs':{'native':sha(exe)}}))
            names={}
            for k in ('x','y'):
                p=c/f'B8.{k}.bin';p.write_bytes(bytes(8*8*200));names[p.name]=sha(p)
            (c/'corpus.json').write_text(json.dumps({'schema':'synthetic-heldout-v1','sha256':names}))
            a=argparse.Namespace(batch=8,calls=8,corpus=c,build=b,backend='pair',model=None,policy=None,layout=None)
            argv,receipt=command(a);self.assertEqual(argv[1:4],['latency','pair','8']);self.assertEqual(receipt['binary_sha256'],sha(exe))
            exe.write_bytes(b'changed')
            with self.assertRaises(ValueError):command(a)
    def test_paired_blocks(self):
        rows=[dict(block=str(i),backend=k,batch='8',corpus_sha256='synthetic',boundary='raw',power_domain='unmeasured',wall_ns='1000',calls='1',useful_states='8',exact='yes') for i in range(12) for k in 'AB']
        self.assertEqual(compare(rows,'A','B')['rate_ratio_A_over_B'],[1,1,1])
        rows[0]['useful_states']='7'
        with self.assertRaises(ValueError):compare(rows,'A','B')
if __name__=='__main__':unittest.main()
