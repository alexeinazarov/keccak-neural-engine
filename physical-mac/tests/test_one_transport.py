"""Synthetic export contract. Nothing here labels a real device or operation."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import one_run as r
import stream_v2
from witness_v2 import identities


class Transport(unittest.TestCase):
    def fixture(self,root,*,missing=False,duplicate=False,alien=False):
        tokens={'a':'cpu','b':'gpu','d':'predict','e':'ping','f':'ping'}
        raw=[]
        for ch,n in [('e',1),('a',2),('b',2),('d',32),('f',1)]:
            mode=tokens[ch]
            for i in range(n):
                for ph in 'BE':
                    raw.append(dict(subsystem='org.keccak.study',category='Permutation',
                         eventType='signpostEvent',processID=3 if alien and ch=='a' else 1,
                         signpostName={'predict':'Prediction','ping':'Ready'}.get(mode,'KnownControl'),
                         eventMessage=f'v2 cap={ch*32} call={i} mode={mode} phase={ph}'))
        d=root/'observer-private';d.mkdir()
        lines=[json.dumps(x) for x in raw]
        phases=[stream_v2.normalized(x) for x in lines]
        (d/'observer-private.ndjson').write_text('\n'.join(lines)+'\n')
        (d/'observer-private.err').write_text('')
        r.write_once(d/'observer-tokens.json',phases)
        receipt={'capture':'d'*32,'controls':{'cpu':[{'token':'a'*32}],'gpu':[{'token':'b'*32}]}}
        r.write_once(root/'traced.json',receipt)
        toc=ET.fromstring('<trace-toc><run number="1"><data><table schema="os-signpost"/></data></run></trace-toc>')
        ET.ElementTree(toc).write(root/'toc.xml')
        selector='/trace-toc/run[@number="1"]/data/table[@schema="os-signpost"]'
        node=ET.Element('node',xpath=selector)
        marks=[x for x in raw if 'mode=predict' in x['eventMessage']]
        if missing:marks.pop()
        if duplicate:marks.append(marks[4])
        for x in marks:
            ET.SubElement(ET.SubElement(node,'row'),'message').text=x['eventMessage']
        ET.ElementTree(node).write(root/'table-0.xml')
        table=dict(schema='os-signpost',run='1',instance=1,matching_tables=1,export={'exit':0},
                   rows=len(marks),file='table-0.xml',status='rows',xpath=selector,
                   sha256=r.sha(root/'table-0.xml'),**identities(toc)['1','os-signpost',1])
        idx=dict(valid_record=True,status='enumerated',workload_receipt=r.sha(root/'traced.json'),
                 toc_sha256=r.sha(root/'toc.xml'),tables=[table],observer_files=r.files(d,d),
                 observer=dict(ready=True,matched=True,alive_after=True,tail_ping=True,
                     observer_exit=0,pre_token='e'*32,post_token='f'*32,
                     phases=[x for x in phases if x['token']=='d'*32]))
        return idx,receipt

    def test_observer_and_xml(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            idx,rec=self.fixture(root)
            self.assertEqual(r.inspect_transport(root,idx,rec),64)
            (root/'table-0.xml').write_text('tampered')
            with self.assertRaises(ValueError):r.inspect_transport(root,idx,rec)

    def test_missing_duplicate_and_different_producer(self):
        for kind in ['missing','duplicate','alien']:
            with tempfile.TemporaryDirectory() as td:
                root=Path(td)
                idx,rec=self.fixture(root,**{kind:True})
                with self.assertRaises(ValueError,msg=kind):r.inspect_transport(root,idx,rec)

    def test_mismatched_metadata(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            idx,rec=self.fixture(root)
            idx['tables'][0]['toc_ordinal']=7
            with self.assertRaises(ValueError):r.inspect_transport(root,idx,rec)
