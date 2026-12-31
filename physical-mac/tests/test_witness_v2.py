"""Synthetic counterexamples. These schemas and numbers never represent Apple evidence."""
from pathlib import Path
import tempfile,unittest,copy,json,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'runtime'/'mac'))
import witness_v2 as w
def fixture():
    tok='a'*32
    files={'table-0.xml':('os-signpost',8),'table-1.xml':('synthetic-compute',8),
           'table-2.xml':('synthetic-partition',2),'table-3.xml':('data-loss',1),
           'table-4.xml':('synthetic-request',8)}
    mapping=[dict(segment='s'+str(j),members=[j,j+2],device='ANE',program='model',ops='ops',
                 basis='observed_partition',row='table-2.xml#'+str(j+1)) for j in range(2)]
    doc=dict(schema=w.VERSION,process='p',capture=tok,compiled='model',ops='ops',mode='predict',
             complete_inventory=True,loss='checked_zero',loss_locators=['table-3.xml#1'],
             marks=[],mapping=mapping,executions=[])
    C=[]
    for i in range(4):
        t=1000*i
        C.append(dict(iteration=i,outer_begin=t+98,start_ns=t+102,end_ns=t+398,
                      outer_end=t+402,token=tok,enabled=True))
        doc['marks'].append(dict(iteration=i,token=tok,name='Prediction',mode='predict',id=i+1,
            end_id=i+1,begin=t,end=t+300,process='p',subsystem='org.keccak.study',category='Permutation',
            begin_row=f'table-0.xml#{2*i+1}',end_row=f'table-0.xml#{2*i+2}'))
        for j in range(2):
            doc['executions'].append(dict(iteration=i,process='p',capture=tok,program='model',
                request=f'r{i}',sign_id=i+1,kind='completed_computation',segment='s'+str(j),device='ANE',
                row=f'table-1.xml#{2*i+j+1}',join_row=f'table-4.xml#{2*i+j+1}',start=t+10+120*j,end=t+90+120*j))
    return C,doc,files
def run(c,d,f,target=True):return w.validate(c,'predict',d,f,4,'ANE',target)
class Gate(unittest.TestCase):
    def test_many_to_one(self):
        off,alert,rows=run(*fixture())
        self.assertEqual((off,len(rows),alert),((98,102),16,[]))
    def test_controls(self):
        for mode,dev in [('cpu','CPU'),('gpu','GPU')]:
            c,d,f=fixture();d['mode']=mode
            for m in d['marks']:m.update(mode=mode,name='KnownControl')
            for z in d['mapping']+d['executions']:z['device']=dev
            self.assertFalse(w.validate(c,mode,d,f,4,dev)[1])
    def test_mixed(self):
        for dev in ['CPU','GPU']:
            c,d,f=fixture()
            for e in d['mapping']+d['executions']:
                if e['segment']=='s1':e['device']=dev
            self.assertEqual(len(run(c,d,f)[1]),4)
            with self.assertRaises(ValueError):run(c,d,f,False)
    def test_mutations(self):
        def neg(k,mod):
            c,d,f=fixture()
            with self.subTest(case=k):
                mod(c,d,d['marks'],d['mapping'],d['executions'])
                with self.assertRaises(ValueError):run(c,d,f)
        for k,mod in {
            'loss row is not a loss record':lambda c,d,m,g,e:d.update(loss_locators=['table-4.xml#1']),
            'boolean marker':lambda c,d,m,g,e:m[0].update(end_id=True),
            'boolean link':lambda c,d,m,g,e:e[0].update(sign_id=True),
            'boolean iteration':lambda c,d,m,g,e:m[0].update(iteration=False),
            'empty request':lambda c,d,m,g,e:e[0].update(request='   '),
            'dropped sign':lambda c,d,m,g,e:m.pop(),
            'heldout drift':lambda c,d,m,g,e:m[3].update(begin=3030),
            'bad clock':lambda c,d,m,g,e:c[0].update(outer_begin=109),
            'disabled':lambda c,d,m,g,e:c[0].update(enabled=False),
            'reused ID':lambda c,d,m,g,e:m[3].update(id=1,end_id=1),
            'lost end':lambda c,d,m,g,e:m[3].update(end_id=1),
            'different capture':lambda c,d,m,g,e:e[0].update(capture='b'*32),
            'foreign process':lambda c,d,m,g,e:e[7].update(process='q'),
            'different program':lambda c,d,m,g,e:e[0].update(program='wrong'),
            'loss':lambda c,d,m,g,e:d.update(loss='unknown'),
            'missing loss proof':lambda c,d,m,g,e:d.update(loss_locators=[]),
            'missing work':lambda c,d,m,g,e:e.pop(),
            'duplicate op':lambda c,d,m,g,e:g[0].update(members=[0,1,2]),
            'plan ordinal':lambda c,d,m,g,e:g[0].update(members=[0,30]),
            'not executed':lambda c,d,m,g,e:e[0].update(kind='scheduled'),
            'coincidence':lambda c,d,m,g,e:e[0].update(request=''),
            'borrowed request':lambda c,d,m,g,e:e[1].update(request='r1'),
            'borrowed sign':lambda c,d,m,g,e:e[1].update(sign_id=2),
            'borrowed row':lambda c,d,m,g,e:e[0].update(row=e[1]['row']),
            'cross-role':lambda c,d,m,g,e:e[0].update(row=m[0]['begin_row']),
            'noncanonical row':lambda c,d,m,g,e:e[0].update(row='table-1.xml#01'),
            'middle only':lambda c,d,m,g,e:e[0].update(start=2),
            'unknown device':lambda c,d,m,g,e:e[0].update(device='?'),
            'plan alone':lambda c,d,m,g,e:g[0].update(basis='preferred'),
            'fake loss assurance':lambda c,d,m,g,e:d.update(complete_inventory=False)
        }.items():neg(k,mod)
    def test_xml(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root);f=p/'table-0.xml';f.write_text('<trace><node><row/></node></trace>')
            item=dict(schema='os-signpost',file=f.name,run='1',matching_tables=1,status='rows',rows=1,export={'exit':0},sha256=w.fingerprint(f))
            idx={'tables':[item]};self.assertEqual(w.xml_bind(p,idx)[f.name][1],1)
            item['matching_tables']=2
            with self.assertRaises(ValueError):w.xml_bind(p,idx)
            item['matching_tables']=1;f.write_text('<trace/>')
            with self.assertRaises(ValueError):w.xml_bind(p,idx)
            item['sha256']=w.fingerprint(f)
            with self.assertRaises(ValueError):w.xml_bind(p,idx)
    def test_census(self):
        a=[dict(schema='ane-hw-intervals',status='rows',rows=35),dict(schema='coreml-os-signpost',status='empty',rows=0),
           dict(schema='os-signpost',status='rows',rows=300,matching_tables=6),
           dict(schema='ProcessCPUUsage',status='outside_filter')]
        v=w.family_table(a)
        self.assertEqual([v[k]['state'] for k in ['ane','coreml','os','cpu','gpu']],
                         ['present_rows','present_empty','partial_or_ambiguous','absent','absent'])
        self.assertEqual(v['ane']['attribution'],'unknown')
if __name__=='__main__':unittest.main()
