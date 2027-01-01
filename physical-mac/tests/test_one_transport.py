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
from witness_v2 import identities,xml_bind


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
        receipt={'producer_pid':1,'capture':'d'*32,'controls':{'cpu':[{'token':'a'*32}],'gpu':[{'token':'b'*32}]}}
        r.write_once(root/'traced.json',receipt)
        toc=ET.fromstring('<trace-toc><run number="1"><data><table schema="os-signpost"/></data></run></trace-toc>')
        ET.ElementTree(toc).write(root/'toc.xml')
        selector='/trace-toc/run[@number="1"]/data/table[@schema="os-signpost"]'
        node=ET.Element('node',xpath=selector)
        marks=[x for x in raw if 'mode=ping' not in x['eventMessage']]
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


    def tables_fixture(self,root,idx,tables,*,missing_echo=(),foreign_echo=(),runs=None):
        # A table spec is (schema, list of XML rows). None means outside_filter.
        # Each file uses its own one-based row ordinals.
        runs=runs or ['1']*len(tables)
        toc=ET.Element('trace-toc')
        for run in dict.fromkeys(runs):
            data=ET.SubElement(ET.SubElement(toc,'run',number=run),'data')
            for (schema,_),rid in zip(tables,runs):
                if rid==run:ET.SubElement(data,'table',schema=schema)
        ET.ElementTree(toc).write(root/'toc.xml')
        index=dict(idx,tables=[],toc_sha256=r.sha(root/'toc.xml'))
        ids=identities(toc)
        ranks={}
        for i,((schema,rows),run) in enumerate(zip(tables,runs)):
            group=run,schema
            pos=ranks[group]=1+ranks.get(group,0)
            n=sum(rid==run and s==schema for (s,_),rid in zip(tables,runs))
            selector=f'/trace-toc/run[@number="{run}"]/data/table[@schema="{schema}"]'
            if n>1:selector+=f'[{pos}]'
            item=dict(schema=schema,run=run,instance=pos,matching_tables=n,
                      **ids[run,schema,pos])
            index['tables'].append(item)
            if rows is None:
                item['status']='outside_filter'
                continue
            node=ET.Element('node')
            if i not in missing_echo:
                node.set('xpath','foreign' if i in foreign_echo else selector)
            node.extend(rows)
            path=root/f'table-{i}.xml'
            ET.ElementTree(node).write(path)
            item.update(xpath=selector,export={'exit':0},rows=len(rows),file=path.name,
                        status='rows' if rows else 'empty',sha256=r.sha(path))
        return index

    def test_all_marker_cuts_unqualified_but_counts_retained(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            idx,rec=self.fixture(root)
            rows=list(ET.parse(root/'table-0.xml').getroot())
            self.assertEqual(len(rows),72)
            for cut in range(1,len(rows)):
                with self.subTest(cut=cut):
                    dx=self.tables_fixture(root,idx,[('os-signpost',rows[:cut]),
                                                     ('os-signpost',rows[cut:])])
                    diagnostic={}
                    reason='multiple marker-bearing tables' if cut in (4,8) else 'trace marker literals unresolved'
                    with self.assertRaisesRegex(ValueError,reason):
                        r.inspect_transport(root,dx,rec,diagnostic=diagnostic)
                    # No row alias: same row number in different files is fine.
                    self.assertEqual(diagnostic['distinct_rows'],72)
                    self.assertEqual(diagnostic['literal_locations'],72)
                    self.assertEqual(diagnostic['marker_tables_with_literals'],2)
                    self.assertEqual(diagnostic['placement'],'UNRESOLVED')
            dx=self.tables_fixture(root,idx,[('os-signpost',rows[:4]),
                                             ('os-signpost-arg',rows[4:8]),
                                             ('os-signpost-arg',rows[8:])])
            report={}
            with self.assertRaisesRegex(ValueError,'multiple marker-bearing tables'):
                r.inspect_transport(root,dx,rec,diagnostic=report)
            self.assertEqual(report['marker_tables_with_literals'],3)

    def test_echo_required_for_all_selected_tables(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            idx,rec=self.fixture(root)
            rows=list(ET.parse(root/'table-0.xml').getroot())
            core=ET.Element('row')
            ET.SubElement(core,'message').text='synthetic row'
            chosen=[('os-signpost',rows),('coreml-os-signpost',[core]),('time-profile',[]),
                    ('os-signpost-arg',[]),('unselected',None)]
            report={}
            valid=self.tables_fixture(root,idx,chosen)
            self.assertEqual(r.inspect_transport(root,valid,rec,diagnostic=report),64)
            self.assertEqual(report['marker_tables_with_literals'],1)
            for table in range(4):
                with self.subTest(table=table):
                    bad=self.tables_fixture(root,idx,chosen,missing_echo=(table,))
                    # Existing unqualified structural reader remains available.
                    xml_bind(root,bad)
                    with self.assertRaisesRegex(ValueError,'missing XML selector echo'):
                        r.inspect_transport(root,bad,rec)
                    bad=self.tables_fixture(root,idx,chosen,foreign_echo=(table,))
                    with self.assertRaisesRegex(ValueError,'foreign or noncanonical XML selector'):
                        r.inspect_transport(root,bad,rec)

    def test_multiple_runs_and_shared_row_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            idx,rec=self.fixture(root)
            rows=list(ET.parse(root/'table-0.xml').getroot())
            bad=self.tables_fixture(root,idx,[('os-signpost',rows),('time-profile',[])],
                                    runs=['1','2'])
            with self.assertRaisesRegex(ValueError,'multiple trace runs'):
                r.inspect_transport(root,bad,rec)
            rows[0].append(rows[4][0])
            del rows[4]
            bad=self.tables_fixture(root,idx,[('os-signpost',rows)])
            with self.assertRaisesRegex(ValueError,'trace marker row reused across roles'):
                r.inspect_transport(root,bad,rec)
