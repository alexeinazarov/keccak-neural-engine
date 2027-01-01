"""Offline retained-interval evidence checks, no actual Apple/tool execution."""
from pathlib import Path
import tempfile
import json
import unittest
from xml.etree import ElementTree as ET
from test_projection_metadata import good,pair_fixture,Journal,START
from test_projection_identity import RECEIPT,TOKEN,PID,SID,sha
from witness_v2 import identities,verify_instances
import builtin_interval_check as check
import dual_paths as dp
import native_intervals as native

FIELDS=(('start','start-time'),('duration','duration'),('identifier','os-signpost-identifier'),
        ('process','process'),('thread','thread'),('name','signpost-name'),('subsystem','subsystem'),
        ('category','category'),('scope','string'))


def column(decl,name,tag):
    c=ET.SubElement(decl,'col')
    ET.SubElement(c,'mnemonic').text=name;ET.SubElement(c,'engineering-type').text=tag


def process(row,tag,pid,*,id=None):
    e=ET.SubElement(row,tag)
    p=ET.SubElement(e,'process') if tag=='thread' else e
    if id:p.set('id',id)
    ET.SubElement(p,'pid').text=str(pid)
    return e


def interval_root():
    root=ET.Element('trace-query-result')
    node=ET.SubElement(root,'node',xpath='//trace-toc[1]/run[1]/data[1]/table[4]')
    decl=ET.SubElement(node,'schema',name=check.SCHEMA)
    for name,tag in FIELDS:column(decl,name,tag)
    for i in range(69):
        row=ET.SubElement(node,'row')
        # Outer 32 and 37 unrelated, not identified by counts or index alone.
        start=START+20*i if i<32 else START+1000+i*20
        ET.SubElement(row,'start-time').text=str(start)
        ET.SubElement(row,'duration').text='10'
        ET.SubElement(row,'os-signpost-identifier').text=str(SID+i)
        if i==0:
            process(row,'process',PID,id='50')
            thread=ET.SubElement(row,'thread',id='51');ET.SubElement(thread,'process',ref='50')
        else:
            ET.SubElement(row,'process',ref='50');ET.SubElement(row,'thread',ref='51')
        for tag,val in (('signpost-name','Prediction'),('subsystem','org.keccak.study'),
                        ('category','Permutation'),('string','Process')):
            ET.SubElement(row,tag).text=val
    return root


def prepare(d,builtin_change=None,native_change=None,point_change=None):
    a,b=good(12,74,1),good(13,0,2)
    if point_change:point_change(a,b)
    idx,exp,nxml=pair_fixture(d,a,b,native_change)
    toc=ET.parse(d/'toc.xml')
    ET.SubElement(toc.find('run/data'),'table',schema=check.SCHEMA);toc.write(d/'toc.xml')
    ids=identities(toc.getroot());idx['toc_sha256']=sha(d/'toc.xml')
    x=interval_root()
    if builtin_change:builtin_change(x)
    p=d/'table-4.xml';ET.ElementTree(x).write(p)
    t=dict(run='1',schema=check.SCHEMA,instance=1,matching_tables=1,**ids['1',check.SCHEMA,1],
           file=p.name,rows=len(x.findall('./node/row')),
           xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{check.SCHEMA}"]',
           status='rows' if x.findall('./node/row') else 'empty',export={'exit':0},sha256=sha(p))
    idx['tables'].append(t);verify_instances(toc.getroot(),idx['tables'])
    # Real existing DualPaths native parser + clock comparison; mock only
    # xctrace export I/O. Then supply exactly its retained ephemeral proof.
    trace=d/'activity.trace';trace.mkdir()
    def invoke(args,log,limit):
        assert args[1:4]==['xctrace','export','--input'] and args[-2]=='--output' and '--xpath' in args
        ET.ElementTree(nxml).write(args[-1])
        return dict(exit=0)
    def summarize(path):
        return dict(status='rows',rows=len(ET.parse(path).findall('./node/row')))
    dual=dp.DualPaths(d,d/'dual-path-diagnostics.json',Journal(),sha,invoke,summarize)
    dual.enabled=True;dual.native_module=native;dual.data['native']['prepare']='BUILT'
    dual.finish(trace,{'exit':0},1,RECEIPT,idx)
    return idx,dual


def native_thread(pid,direct=False):
    def edit(x):
        decl=x.find('./node/schema')
        if direct:column(decl,'process','process')
        column(decl,'thread','thread')
        for i,row in enumerate(x.findall('./node/row')):
            if direct:
                if i==0:process(row,'process',PID,id='52')
                else:ET.SubElement(row,'process',ref='52')
            if i==0:
                thread=process(row,'thread',pid,id='53');thread.set('id','54')
            else:ET.SubElement(row,'thread',ref='54')
    return edit


class Builtin(unittest.TestCase):
    def inspect(self,**kwargs):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,dual=prepare(d,**kwargs)
            proof=dual.native_audit_proof or dual.native_proof
            if dual.data['native']['state']=='FOREIGN_OR_CONFLICT':
                self.assertEqual(dual.native_proof,{})
                self.assertEqual(set(dual.native_audit_proof),{'toc_sha256','xml_sha256'})
            elif dual.native_proof:
                self.assertEqual(dual.native_audit_proof,{})
            data=check.inspect_builtin_intervals(d,idx,RECEIPT,sha,proof)
            raw=json.dumps(data)
            for secret in (TOKEN,str(PID),str(SID),str(START),'Prediction','org.keccak.study','Permutation','table-','sha256','NOT_PUBLIC'):
                self.assertNotIn(secret,raw)
            self.assertEqual(data['state'],'DESCRIPTIVE_ONLY')
            for q in (*data['builtin'],data['native']):
                self.assertEqual(q['column_count'],len(q['columns']))
                for k in check.ROW_COUNTS:self.assertTrue(type(q[k]) is int and 0<=q[k]<=q['rows'])
                for k in check.CALL_COUNTS:self.assertTrue(type(q[k]) is int and 0<=q[k]<=32)
            return data,dual.data
    def test_exact_numeric_identity_and_extra_rows(self):
        r,legacy=self.inspect()
        self.assertEqual(r['point_state'],'MATCHED')
        self.assertEqual(r['point_projections'],2)
        q=r['builtin'][0]
        self.assertEqual((q['rows'],q['unique_time_calls'],q['id_time_calls'],q['both_pid_id_time_calls'],
                          q['metadata_id_time_calls']),(69,32,32,32,32))
        n=r['native']
        self.assertEqual((n['capture_call_time_calls'],n['direct_pid_capture_call_time_calls']),(32,0))
        self.assertEqual(legacy['native']['state'],'UNBOUND_PROCESS')
    def test_native_thread_bound_and_contradiction_separate(self):
        for direct in (False,True):
            for pid in (PID,1):
                with self.subTest(direct=direct,pid_matches=pid==PID):
                    r,legacy=self.inspect(native_change=native_thread(pid,direct))
                    q=r['native'];self.assertEqual(q['thread_pid_rows'],32)
                    self.assertEqual(q['native_pid_conflicting_rows'],0 if pid==PID else 32)
                    self.assertEqual(q['state'],'BOUND_ROWS' if pid==PID else 'INCONSISTENT')
                    self.assertEqual(q['thread_pid_capture_call_time_calls'],32 if pid==PID else 0)
                    expected=('DIAGNOSTIC_MATCHED' if direct else 'UNBOUND_PROCESS') if pid==PID else 'FOREIGN_OR_CONFLICT'
                    self.assertEqual(legacy['native']['state'],expected)
    def test_wrong_identifier_and_metadata(self):
        def edit(x):
            rows=x.findall('./node/row');rows[0][2].text=str(SID+77);rows[1][5].text='NOT_PUBLIC'
        q=self.inspect(builtin_change=edit)[0]['builtin'][0]
        self.assertEqual(q['unique_time_calls'],32)
        self.assertEqual(q['conflicting_time_calls'],2)
        self.assertEqual(q['id_time_calls'],30)
    def test_ambiguous_time_join(self):
        def edit(x):
            row=x.findall('./node/row')[-1];row[0].text=str(START)
        q=self.inspect(builtin_change=edit)[0]['builtin'][0]
        self.assertEqual(q['unique_time_calls'],31)
        self.assertEqual(q['ambiguous_time_calls'],1)
        self.assertEqual(q['id_time_calls'],31)
    def test_unknown_time_prevents_join_and_columns_safe(self):
        def edit(x):
            x.find('./node/schema')[0].find('engineering-type').text='NOT_PUBLIC'
        q=self.inspect(builtin_change=edit)[0]['builtin'][0]
        self.assertEqual(q['state'],'BOUND_ROWS')
        self.assertEqual(q['columns'][0]['engineering_type'],'OTHER')
        self.assertEqual(q['time_rows'],0)
        self.assertEqual(q['id_time_calls'],0)
    def test_numeric_display_is_not_raw_time(self):
        def edit(x):
            for r in x.findall('./node/row'):
                r[0].set('fmt','1');r[1].set('fmt','2')
        q=self.inspect(builtin_change=edit)[0]['builtin'][0]
        self.assertEqual(q['id_time_calls'],32)
    def test_missing_raw_cannot_infer_from_fmt(self):
        def edit(x):
            row=x.findall('./node/row')[0];row[0].set('fmt',row[0].text);row[0].text=None
        q=self.inspect(builtin_change=edit)[0]['builtin'][0]
        self.assertEqual(q['time_rows'],68)
        self.assertEqual(q['unique_time_calls'],0)
    def test_wrong_raw_thread_pid_and_end_contradiction(self):
        def edit(x):
            row=x.findall('./node/row')[0]
            row[4].clear();row[4].set('id','51')
            proc=ET.SubElement(row[4],'process');ET.SubElement(proc,'pid').text='1'
        q=self.inspect(builtin_change=edit)[0]['builtin'][0]
        self.assertEqual(q['thread_pid_rows'],69)
        self.assertEqual(q['thread_pid_match_rows'],0)
        self.assertEqual(q['conflicting_time_calls'],32)
        self.assertEqual(q['id_time_calls'],0)
    def test_no_point_join_without_exact_identity(self):
        def edit(a,b):
            b.findall('./node/row')[0][1].find('process/pid').text='1'
        r,_=self.inspect(point_change=edit)
        self.assertEqual(r['point_state'],'UNRESOLVED')
        self.assertEqual(r['builtin'][0]['time_rows'],69)
        self.assertEqual(r['builtin'][0]['id_time_calls'],0)
    def test_stale_native_and_builtin_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,dual=prepare(d)
            p=d/'native-interval-export/table-0.xml';p.write_bytes(p.read_bytes()+b'\n')
            q=check.inspect_builtin_intervals(d,idx,RECEIPT,sha,dual.native_proof)
            self.assertEqual(q['native']['state'],'UNAVAILABLE')
            self.assertEqual(q['builtin'][0]['id_time_calls'],32)
            p=d/'table-4.xml';p.write_bytes(p.read_bytes()+b'\n')
            q=check.inspect_builtin_intervals(d,idx,RECEIPT,sha,dual.native_proof)
            self.assertEqual(q['builtin'][0]['state'],'UNAVAILABLE')
    def test_duplicate_declaration_displays_closed_positions(self):
        def edit(x):
            x.find('./node/schema')[1].find('mnemonic').text='start'
        q=self.inspect(builtin_change=edit)[0]['builtin'][0]
        self.assertEqual(q['state'],'LAYOUT_UNRECOGNIZED')
        self.assertEqual(q['column_count'],9)
        self.assertEqual(q['id_time_calls'],0)

if __name__=='__main__':unittest.main()
