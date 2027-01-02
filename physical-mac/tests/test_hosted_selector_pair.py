"""Small contrasting exports of two verified instances from one simulated recording."""
import json,sys,tempfile,unittest
from types import SimpleNamespace
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'runtime/mac')]
import hosted_selector_pair as h
import witness_v2 as w

class Pair(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.d=Path(td.name);(self.d/'activity.trace').mkdir()
        self.schema=['os-signpost','private','coreml-os-signpost','os-signpost']
        raw=('<trace-toc><run number="1"><data>'+''.join(
             f'<table schema="{s}"/>' for s in self.schema)+'</data></run></trace-toc>').encode()
        (self.d/'toc.xml').write_bytes(raw)
        ids=w.identities(ET.fromstring(raw))
        idx=dict(toc_sha256=h.digest(raw),tables=[])
        self.dual=SimpleNamespace(data=dict(recording='ONE_SAVED_TRACE',typed=dict(exact_table_ordinals=[4])))
        self.ctx=self.dual,self.d,idx,{}
        for o,s in enumerate(self.schema,1):
            rank=self.schema[:o].count(s);count=self.schema.count(s)
            t=dict(schema=s,matching_tables=count,instance=rank,run='1',status='outside_filter',**ids['1',s,rank])
            idx['tables'].append(t)
            if o in (3,4):
                sel=f'/trace-toc/run[@number="1"]/data/table[@schema="{s}"]'+(f'[{rank}]' if count>1 else '')
                body=self.xml(o)
                t.update(file=f'table-{o}.xml',rows=64 if o==4 else 0,status='rows' if o==4 else 'empty',
                         export={'exit':0},sha256=h.digest(body),xpath=sel)
                (self.d/t['file']).write_bytes(body)
        self.commands=[];self.fail='';self.rechecks=['RECHECKED']*2
    def xml(self,o,alternate=False):
        target=o if not (alternate and self.fail=='wrong') else 1
        val='PRIVATE' if not (alternate and self.fail=='different') else 'MODIFIED'
        row=f'<row><v>{val}</v></row>'
        count=64 if o==4 else int(alternate and self.fail=='populated')
        echo=f'//trace-toc[1]/run[1]/data[1]/table[{target}]'
        if alternate and self.fail=='echo':
            echo=self.ctx[2]['tables'][o-1]['xpath'].replace('"','&quot;')
        return (f'<trace-query-result><node xpath="{echo}"><schema name="{self.schema[o-1]}">'
                '<col><mnemonic>name</mnemonic></col></schema>'+row*count+'</node></trace-query-result>').encode()
    def invoke(self,cmd,log,seconds):
        self.commands.append(cmd)
        if self.fail=='timeout':return dict(reason='timeout',exit=None)
        if self.fail=='cleanup':return dict(exit=0,cleanup_issues=['PRIVATE'])
        if self.fail=='error':raise OSError('PRIVATE')
        Path(cmd[-1]).write_bytes(self.xml(4 if len(self.commands)==1 else 3,True))
        return dict(exit=0)
    def audit(self,free=2**31):
        r=h.compare(self.ctx,lambda:self.rechecks.pop(0),self.invoke,space=lambda d:SimpleNamespace(free=free))
        for s in ('PRIVATE','private',str(self.d),'xpath','MODIFIED'):self.assertNotIn(s,json.dumps(r))
        self.assertEqual(list(self.d.glob('selector-probe-*')),[])
        self.assertEqual(r['placement'],'UNRESOLVED')
        return r
    def test_control_then_empty(self):
        r=self.audit();self.assertEqual(r['state'],'BOTH_EMPTY')
        self.assertTrue(r['control']['same_file_bytes'])
        self.assertEqual(len(self.commands),2)
        for cmd,o in zip(self.commands,(4,3)):
            self.assertEqual(cmd[:-1],['/usr/bin/xcrun','xctrace','export','--input',str(self.d/'activity.trace'),
                '--xpath',f'//trace-toc[1]/run[1]/data[1]/table[{o}]','--output'])
    def test_one_new_row(self):
        self.fail='populated';r=self.audit()
        self.assertEqual(r['state'],'POSITIONAL_HAS_ROWS')
        self.assertEqual(r['coreml']['positional_rows'],1)
        self.assertFalse(r['coreml']['same_parsed_node'])
    def test_echo_spelling_only(self):
        self.fail='echo';r=self.audit()
        self.assertEqual(r['state'],'BOTH_EMPTY')
        self.assertTrue(r['control']['same_parsed_node'])
        self.assertFalse(r['control']['same_file_bytes'])
    def test_failed_controls_are_not_zeros(self):
        for fail in ['different','wrong','timeout','cleanup','error']:
            with self.subTest(fail=fail):
                self.fail=fail;self.commands=[];self.rechecks=['RECHECKED']*2
                r=self.audit();self.assertEqual(r['state'],'UNAVAILABLE')
                self.assertEqual(r['attempts'],1);self.assertNotIn('coreml',r)
    def test_no_space(self):
        self.assertEqual(self.audit(1)['stage'],'CONTROL_DISK')
        self.assertEqual(self.commands,[])
    def test_no_recheck(self):
        self.rechecks=['UNAVAILABLE'];self.assertEqual(self.audit()['stage'],'INPUT_RECHECK')
        self.assertEqual(self.commands,[])
    def test_late_change(self):
        self.rechecks[-1]='RECHECK_FAILED'; r=self.audit()
        self.assertEqual(r['state'],'UNAVAILABLE');self.assertEqual(r['stage'],'FINAL_RECHECK')
    def test_no_exact_control(self):
        self.dual.data['typed']['exact_table_ordinals']=[]
        self.assertEqual(self.audit()['stage'],'SELECT')
        self.assertEqual(self.commands,[])
