"""Offline-only checks: synthetic exports and subprocess mocks, no instrumentbuilder."""
import sys
import hashlib
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from tempfile import TemporaryDirectory
import subprocess as sp
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'runtime/mac'))
import native_intervals as n
from witness_v2 import identities


class Prepare(TestCase):
    def test_unsupported(self):
        with patch.object(n.platform,'system',return_value='Linux'):
            self.assertEqual(n.prepare('/unused','--package --instrument')['state'],'NON_MAC')
        with patch.object(n.platform,'system',return_value='Darwin'):
            for help in (None,'--package-old --instrument','--package'):
                self.assertEqual(n.prepare('/unused',help)['state'],'OPTIONS_UNAVAILABLE')

    def test_build_paths_and_failures(self):
        for state in ('BUILT','BUILT_FILE','BUILD_FAILED','NO_PACKAGE','BUILD_TIMEOUT'):
            with TemporaryDirectory() as d:
                root=Path(d)
                contents=root/'Xcode.app/Contents'
                tool=contents/'Developer/usr/bin/instrumentbuilder'
                tool.parent.mkdir(parents=True)
                tool.touch()
                packages=contents/'Applications/Instruments.app/Contents/Packages'
                (packages/'Common.instrdst').mkdir(parents=True)
                (packages/'Other.instrdst').touch()
                def command(argv,**kwargs):
                    if argv[1]=='--find':
                        return sp.CompletedProcess(argv,0,stdout=str(tool))
                    self.assertEqual(argv[:2],['/usr/bin/xcrun','instrumentbuilder'])
                    self.assertEqual(argv[2:4],['-i',str(n.SOURCE)])
                    self.assertEqual(argv[6:],['-L',str(packages),'-l','Common','-l','Other'])
                    if state=='BUILD_TIMEOUT':raise sp.TimeoutExpired(argv,1)
                    if state=='BUILT':Path(argv[5]).mkdir()
                    if state=='BUILT_FILE':Path(argv[5]).touch()
                    if state=='BUILD_FAILED':kwargs['stdout'].write(f'{n.SOURCE}:1:2: do not expose this text'.encode())
                    return sp.CompletedProcess(argv,int(state=='BUILD_FAILED'))
                with patch.object(n.platform,'system',return_value='Darwin'),patch.object(n.sp,'run',side_effect=command):
                    r=n.prepare(root,'--package <path> --instrument <title>')
                self.assertEqual(r['state'],'BUILT' if state.startswith('BUILT') else state)
                if state.startswith('BUILT'):
                    self.assertEqual(r['record_args'],['--package',str(root/'native-interval-preflight/prediction.instrdst'),'--instrument',n.TITLE])
                else:self.assertEqual(r['record_args'],[])
                if state=='BUILD_FAILED':self.assertEqual(r,dict(state='BUILD_FAILED',record_args=[],exit_code=1,line=1,column=2))


class Read(TestCase):
    token='a'*32
    def fixture(self,root,*,transform=lambda x:x,cols=None,rows=2):
        cols=list(n.COLUMNS if cols is None else cols)
        xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{n.SCHEMA}"]'
        toc=ET.fromstring(f'<trace-toc><run number="1"><data><table schema="{n.SCHEMA}"/></data></run></trace-toc>')
        ET.ElementTree(toc).write(root/'toc.xml')
        x=ET.Element('trace-query-result')
        node=ET.SubElement(x,'node',xpath=xpath)
        schema=ET.SubElement(node,'schema',name=n.SCHEMA)
        for col in cols:
            ET.SubElement(ET.SubElement(schema,'col'),'mnemonic').text=col
        for i in range(rows):
            row=ET.SubElement(node,'row')
            for c in cols:
                if c=='process':
                    p=ET.SubElement(row,'process')
                    ET.SubElement(p,'pid').text='42'
                elif c=='thread':
                    t=ET.SubElement(row,'thread')
                    ET.SubElement(ET.SubElement(t,'process'),'pid').text='42'
                elif c=='auxiliary':
                    ET.SubElement(row,'sentinel')
                else:
                    typ,text={'start':('start-time',str(i*100)),
                              'duration':('duration','10'),
                              'capture-b':('string',self.token),
                              'capture-e':('string',self.token),
                              'call-b':('string',str(i)),
                              'call-e':('uint64',str(i))}[c]
                    ET.SubElement(row,typ).text=text
        transform(x)
        path=root/'table-0.xml'
        ET.ElementTree(x).write(path)
        t=dict(schema=n.SCHEMA,run='1',instance=1,matching_tables=1,
               xpath=xpath,file=path.name,status='rows' if rows else 'empty',
               rows=rows,sha256=hashlib.sha256(path.read_bytes()).hexdigest(),export=dict(exit=0))
        t.update(identities(toc)[('1',n.SCHEMA,1)])
        return t

    def test_nominal(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            for cols,state in [(list(n.COLUMNS),'UNBOUND_PROCESS'),(list(n.COLUMNS)+['process'],'DIAGNOSTIC_MATCHED')]:
                t=self.fixture(root,cols=cols)
                report,roster=n.read_intervals(root,[t],self.token,42,count=2)
                self.assertEqual(report['state'],state)
                self.assertEqual(report['matched'],2)
                self.assertEqual(roster,{0:(0,10),1:(100,110)})

    def test_foreign_token_duplicate_bad_time_missing_columns(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            def change(x,row,col,value):
                x[0][row+1][col].text=value
            for index,col,value,state in [(0,2,'b'*32,'FOREIGN_OR_CONFLICT'),(1,4,'0','FOREIGN_OR_CONFLICT'),
                                          (0,1,'101','FOREIGN_OR_CONFLICT'),(0,0,'-1','PROVENANCE_OR_DECODE_ERROR')]:
                t=self.fixture(root,transform=lambda x:change(x,index,col,value))
                report,roster=n.read_intervals(root,[t],self.token,42,count=2)
                self.assertEqual((report['state'],roster),(state,{}))
            t=self.fixture(root,cols=n.COLUMNS[:-1])
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'LAYOUT_UNRECOGNIZED')

    def test_reference_resolution_and_no_fmt_promotion(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            def refs(x):
                # Native modeler's same-file capture-b reuse in the second row.
                x[0][1][2].set('id','1')
                e=x[0][2][2];e.text=None;e.set('ref','1')
            t=self.fixture(root,transform=refs)
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'UNBOUND_PROCESS')
            def fmt_only(x):
                e=x[0][1][2];e.text=None;e.set('fmt',self.token)
            t=self.fixture(root,transform=fmt_only)
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'PROVENANCE_OR_DECODE_ERROR')
            t=self.fixture(root,transform=lambda x:x[0][1][2].set('ref','123'))
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'PROVENANCE_OR_DECODE_ERROR')

    def test_nested_pid_forward_reference(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            def forward(x):
                # The child PID resolves only via the later process column.
                a=x[0][1][-1][0];a.text=None;a.set('ref','1')
                x[0][2][-1][0].set('id','1')
            t=self.fixture(root,cols=list(n.COLUMNS)+['process'],transform=forward)
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'PROVENANCE_OR_DECODE_ERROR')

    def test_thread_pid_crosscheck_not_binding(self):
        def thread_variant(x,case):
            col=x[0][0][-1]
            ET.SubElement(col,'engineering-type').text='thread'
            a,b=(r[-1] for r in x[0][1:])
            if case=='mismatch':b[0][0].text='7'
            if case=='thread-ref':
                a.set('id','54')
                b.clear();b.set('ref','54')
            if case=='process-ref':
                a[0].set('id','52')
                b[0].clear();b[0].set('ref','52')
            if case=='pid-ref':
                a[0][0].set('id','53')
                b[0][0].clear();b[0][0].set('ref','53')
            if case=='thread-forward':
                a.clear();a.set('ref','54');b.set('id','54')
            if case=='missing-process':b.remove(b[0])
            if case=='duplicate-process':
                ET.SubElement(ET.SubElement(b,'process'),'pid').text='42'
            if case=='missing-pid':b[0].remove(b[0][0])
            if case=='fmt-only':b[0][0].text=None;b[0][0].set('fmt','42')
            if case=='conflicting-fmt':b[0][0].set('fmt','7')
            if case=='unknown-layout':b[0].tag='unknown-process'
            if case=='wrong-type':col.find('engineering-type').text='string'
            if case=='wrong-row-tag':b.tag='string'
        with TemporaryDirectory() as d:
            root=Path(d)
            for direct in (True,False):
                cols=list(n.COLUMNS)+(['process'] if direct else [])+['thread']
                wanted='DIAGNOSTIC_MATCHED' if direct else 'UNBOUND_PROCESS'
                for case in ('match','thread-ref','process-ref','pid-ref','mismatch','thread-forward',
                             'missing-process','duplicate-process','missing-pid','fmt-only','conflicting-fmt',
                             'unknown-layout','wrong-type','wrong-row-tag'):
                    with self.subTest(direct=direct,case=case):
                        t=self.fixture(root,cols=cols,transform=lambda x:thread_variant(x,case))
                        report,roster=n.read_intervals(root,[t],self.token,42,count=2)
                        if case in ('match','thread-ref','process-ref','pid-ref'):
                            self.assertEqual(report,dict(state=wanted,rows=2,matched=2,pid_bound=2 if direct else 0))
                            self.assertEqual(roster,{0:(0,10),1:(100,110)})
                        else:
                            self.assertNotIn(report['state'],('DIAGNOSTIC_MATCHED','UNBOUND_PROCESS'))
                            self.assertEqual(roster,{})
                            if case=='mismatch':self.assertEqual(report['state'],'FOREIGN_OR_CONFLICT')

    def test_thread_pid_conflict_via_prior_intern(self):
        # A previous typed process definition in an auxiliary column is
        # only relevant when the declared thread actually references it.
        def variant(x,kind):
            ET.SubElement(x[0][0][-1],'engineering-type').text='thread'
            a,b=x[0][1:]
            old=a[-2];old.tag='thread';old.set('id','54')
            proc=ET.SubElement(old,'process',id='52')
            ET.SubElement(proc,'pid',id='53').text='7'
            if kind=='thread':
                b[-1].clear();b[-1].set('ref','54')
            elif kind=='process':
                b[-1][0].clear();b[-1][0].set('ref','52')
            elif kind=='pid':
                b[-1][0][0].clear();b[-1][0][0].set('ref','53')
        with TemporaryDirectory() as d:
            root=Path(d)
            for kind in ('unreferenced','thread','process','pid'):
                t=self.fixture(root,cols=list(n.COLUMNS)+['process','auxiliary','thread'],
                               transform=lambda x:variant(x,kind))
                report,roster=n.read_intervals(root,[t],self.token,42,count=2)
                if kind=='unreferenced':
                    self.assertEqual(report['state'],'DIAGNOSTIC_MATCHED')
                    self.assertEqual(len(roster),2)
                else:
                    self.assertEqual(report['state'],'FOREIGN_OR_CONFLICT')
                    self.assertEqual(roster,{})

    def test_ambiguous_schema_mixed_contents_and_display_conflicts(self):
        def variant(name,x):
            r=x[0][1]
            if name=='duplicate_mnemonic': ET.SubElement(x[0][0][2],'mnemonic').text='process'
            if name=='blank_mnemonic':x[0][0][2][0].text=None
            if name=='extra_marker_text':r.text='contradicts'
            if name=='contradict_capture':r[2].set('fmt','b'*32)
            if name=='nested_capture':ET.SubElement(r[2],'string').text='a'*32
            if name=='contradict_numeric_call':r[4].set('fmt','1')
            if name=='swapped_order':x[0][1],x[0][2]=x[0][2],x[0][1]
            if name=='wrong_process':r[-1][0].text='41'
            if name=='nonzero_tail':r[2].tail='private'
            if name=='contradict_type':ET.SubElement(x[0][0][2],'engineering-type').text='duration'
            if name=='wrong_end':r[3].text='b'*32
            if name=='type_row_conflict':ET.SubElement(x[0][0][4],'engineering-type').text='uint64'
            if name=='duplicated_type':
                for _ in range(2): ET.SubElement(x[0][0][2],'engineering-type').text='string'
            if name=='mixed_col':x[0][0][2].text='arbitrary'
        with TemporaryDirectory() as d:
            root=Path(d)
            for name in ('duplicate_mnemonic','blank_mnemonic','extra_marker_text','contradict_capture',
                         'nested_capture','contradict_numeric_call','swapped_order','wrong_process',
                         'nonzero_tail','contradict_type','wrong_end','type_row_conflict','duplicated_type',
                         'mixed_col'):
                with self.subTest(name=name):
                    t=self.fixture(root,cols=list(n.COLUMNS)+['process'],transform=lambda x:variant(name,x))
                    report,roster=n.read_intervals(root,[t],self.token,42,count=2)
                    self.assertNotIn(report['state'],('DIAGNOSTIC_MATCHED','UNBOUND_PROCESS'))
                    self.assertEqual(roster,{})
            def typed(x):
                for i,typ in enumerate(('start-time','duration','string','string','string','uint64','process')):
                    ET.SubElement(x[0][0][i],'engineering-type').text=typ
                r=x[0][1]
                for i in range(2,6):r[i].set('fmt',r[i].text)
                r.tail='\n  '; r.text='  '
            t=self.fixture(root,cols=list(n.COLUMNS)+['process'],transform=typed)
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'DIAGNOSTIC_MATCHED')

    def test_empty_missing_hash_and_selector(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            t=self.fixture(root,rows=0)
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'EMPTY')
            t=self.fixture(root)
            self.assertEqual(n.read_intervals(root,[],self.token,42,count=2)[0]['state'],'NOT_LISTED')
            self.assertEqual(n.read_intervals(root,[t,t],self.token,42,count=2)[0]['state'],'AMBIGUOUS_TABLE')
            self.assertEqual(n.read_intervals(root,[dict(t,sha256='x')],self.token,42,count=2)[0]['state'],'PROVENANCE_OR_DECODE_ERROR')
            t=self.fixture(root,transform=lambda x:x[0].set('xpath','//trace-toc[1]/run[1]/data[1]/table[2]'))
            self.assertEqual(n.read_intervals(root,[t],self.token,42,count=2)[0]['state'],'PROVENANCE_OR_DECODE_ERROR')

if __name__=='__main__':
    import unittest
    unittest.main()
