"""Descriptive-only synthetic inner pair evidence through the hosted entry."""
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from pathlib import Path
import tempfile
import json
import sys
import unittest
from unittest.mock import patch,Mock
import xml.etree.ElementTree as ET

from test_inner_point_check import check,make_rows,construct,host,TOKEN,START,PRIVATE,PID


def fixture(d,fault=None):
    rows=make_rows('ratio')
    for i in range(32):
        a,b,c,z=rows[10+4*i:14+4*i]
        for j,r in enumerate((a,b,c,z)):
            thread=r[1]
            tid=ET.Element('tid')
            tid.text=str(93 if i%4==0 else (93,94,94,93)[j] if i%4==1 else
                         (93,93,94,94)[j] if i%4==2 else 95)
            if i%4==3 and j==2:tid.text=None;tid.set('fmt','95')
            thread.insert(0,tid)
        for row in (b,c):
            row[9].text='com.apple.CoreML.synthetic'
            row[10].text='MPSGraph-demo'
            row[6].text='Espresso:PRIVATE'  # arbitrary label: not a segment match
            bt=ET.Element('backtrace');frame=ET.SubElement(bt,'frame')
            ET.SubElement(frame,'binary',path='/System/Library/Frameworks/CoreML.framework/Versions/A/CoreML')
            row[8]=bt
    # Forward/unknown and wrong-role references never supply a TID. Prior
    # exact ref may do so, without treating display fmt as a numeric ID.
    rows[10][1][0].set('id','9090')
    rows[11][1][0]=ET.Element('tid',ref='9090',fmt=PRIVATE)
    if fault=='wrong_tid_role':
        rows[11][1][0]=ET.Element('tid',ref=rows[10][1].get('id'),fmt='93')
    if fault=='unknown_thread':
        rows[11][1]=ET.Element('thread',ref='1234567',fmt='93')
    if fault=='unknown_layout':
        rows[11][8]=ET.Element('backtrace',ref='999999')
    if fault=='path_spoof':
        rows[11][8][0][0].set('path','/System/Library/Frameworks/CoreML.framework/../CoreML')
        rows[12][8][0][0].set('path','/tmp/'+PRIVATE+'/CoreML.framework/CoreML')
    if fault=='different_label':rows[11][6].text='<private>'
    if fault=='foreign_pid':rows[11][1].find('process/pid').text='12'
    if fault=='same_id':rows[11][5].text=rows[12][5].text='500'
    toc,items=construct(d,rows)
    p=d/items[1]['file'];tree=ET.parse(p)
    decl=tree.find('node/schema')
    for i,typ in ((0,'event-time'),(1,'thread'),(2,'process'),(3,'event-type'),
                  (5,'os-signpost-identifier'),(6,'signpost-name'),(8,'text-backtrace'),
                  (9,'subsystem'),(10,'category'),(11,'os-log-metadata')):
        ET.SubElement(decl[i],'engineering-type').text=('string' if fault=='wrong_thread_type' and i==1
                                                      or fault=='wrong_stack_type' and i==8 else typ)
    tree.write(p);items[1].update(sha256=host.sha(p),bytes=p.stat().st_size)
    idx=dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))
    receipt=dict(capture=TOKEN,producer_pid=PID,
                 calls=[dict(iteration=i,signpost_id=str(500+i)) for i in range(32)])
    return idx,receipt,p


class InnerDetails(unittest.TestCase):
    def examine(self,fault=None):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,receipt,p=fixture(d,fault)
            base=check.inspect_inner_points(d,idx,receipt,host.sha)
            if fault=='stale':p.write_bytes(p.read_bytes()+b' ')
            if fault=='base_mismatch':base['projections'][0]['pair_counts']['both_pid_pairs']-=1
            r=check.inspect_inner_details(d,idx,receipt,host.sha,base)
            for x in (PRIVATE,TOKEN,str(START),'com.apple.CoreML.synthetic','/System/Library','/tmp/'):
                self.assertNotIn(x,json.dumps(r))
            self.assertEqual(r['placement'],'UNRESOLVED')
            return r

    def test_scoped_counts_referenced_tid_and_positions(self):
        r=self.examine()
        self.assertEqual(r['state'],'DESCRIPTIVE_ONLY')
        t=r['projections'][0]
        self.assertEqual(t['qualified_pairs'],32)
        self.assertEqual(t['apple_subsystem_domain_pairs'],32)
        self.assertEqual(t['framework_segment_pairs']['subsystem']['coreml'],32)
        self.assertEqual(t['framework_segment_pairs']['name']['espresso'],0)
        self.assertEqual(t['thread_relation'],{
            'ALL_FOUR_SAME':8,'INNER_SAME_OUTER_SAME_DIFFERENT':8,
            'CORRESPONDING_ENDPOINTS':8,'OTHER_RESOLVED':0,'UNRESOLVED':8})
        self.assertEqual(t['raw_position_cells']['Q1_Q1'],8)
        self.assertEqual(t['raw_position_cells']['Q1_Q2'],8)
        self.assertEqual(t['raw_position_cells']['Q1_Q3'],8)
        self.assertEqual(t['raw_position_cells']['Q1_Q4'],8)
        self.assertEqual(t['backtrace_framework_path_rows']['coreml'],64)
        self.assertEqual(t['position_by_prediction'],['Q1_Q'+str(i) for i in range(1,5)]*8)

    def test_unresolved_and_substituted_data(self):
        cases=[
            ('wrong_tid_role','thread_relation','UNRESOLVED',9),
            ('unknown_thread','qualified_pairs',None,31),
            ('unknown_layout','backtrace_path_forms','REFERENCE_NOT_DECODED',1),
            ('wrong_stack_type','backtrace_path_forms','UNRESOLVED',64),
            ('path_spoof','backtrace_framework_path_rows','coreml',62),
            ('different_label','qualified_pairs',None,31),
            ('foreign_pid','qualified_pairs',None,31),
            ('same_id','qualified_pairs',None,31)]
        for fault,key,subkey,value in cases:
            with self.subTest(fault=fault):
                t=self.examine(fault)['projections'][0]
                self.assertEqual(t[key][subkey] if subkey else t[key],value)
        for fault in ('stale','base_mismatch','wrong_thread_type'):
            self.assertEqual(self.examine(fault)['state'],'UNAVAILABLE')

    def test_output_sanitizer(self):
        good=self.examine()['projections'][0];good.pop('ordinal')
        for change in (
                lambda x:x['raw_position_cells'].update(Q1_Q1=9),
                lambda x:x['position_by_prediction'].__setitem__(0,PRIVATE),
                lambda x:x['raw_position_cells'].update(Q3_Q1=1,Q1_Q1=7),
                lambda x:x['thread_relation'].update(UNRESOLVED=True),
                lambda x:x['framework_segment_pairs']['subsystem'].update(UNSAFE=PRIVATE),
                lambda x:x['backtrace_framework_path_rows'].update(coreml=65)):
            with self.subTest(change=change):
                v=json.loads(json.dumps(good));change(v)
                with self.assertRaises(ValueError):check.checked_details(v,32)

    def test_hosted_main_sidecar_stops_no_gate(self):
        for fault in (None,'stale','write_error'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();folder=root/'compatibility-receipt';folder.mkdir()
                d=root/'trace-calibration-private';d.mkdir()
                idx,receipt,p=fixture(d)
                def run(root,j):
                    j.inner_context=(Mock(),d,idx,receipt)
                    j.mark('ROW_SCREEN')
                    raise host.Stop('ROW_LITERAL_GAP')
                write=host.write_once
                def writer(path,value):
                    if path.name=='inner-point-diagnostics.json' and fault=='stale':
                        p.write_bytes(p.read_bytes()+b' ')
                    if path.name=='inner-point-details.json' and fault=='write_error':
                        raise OSError(PRIVATE)
                    write(path,value)
                out,err=StringIO(),StringIO()
                with patch.dict(host.os.environ,{'RUNNER_TEMP':str(root)}),\
                     patch.object(sys,'argv',['hosted_trace_check.py',str(root)]),\
                     patch.object(host,'run',side_effect=run),patch.object(host,'write_once',side_effect=writer),\
                     redirect_stdout(out),redirect_stderr(err):
                    self.assertEqual(host.main(),2)
                self.assertEqual(json.loads(out.getvalue()),dict(phase='ROW_SCREEN',state='STOPPED',transport='UNRESOLVED'))
                self.assertNotIn(PRIVATE,err.getvalue())
                base=host.read(folder/'inner-point-diagnostics.json')
                self.assertNotIn('extra_details',json.dumps(base))
                self.assertNotIn('inner-point-details',json.dumps(host.read(folder/'hosted-assessment.json')))
                extra=folder/'inner-point-details.json'
                if fault=='write_error':self.assertFalse(extra.exists())
                else:self.assertEqual(host.read(extra)['state'],'UNAVAILABLE' if fault else 'DESCRIPTIVE_ONLY')


    def test_bad_optional_inner_shape_preserves_exit(self):
        for malformed in ([], {'projections':None}, {'projections':[None]},
                          {'projections':[{'pair_counts':None}]},
                          {'projections':[{'pair_counts':{'raw_duration_ratio_pairs':True}}]}):
            with self.subTest(malformed=malformed),tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();folder=root/'compatibility-receipt';folder.mkdir()
                def run(root,j):
                    j.inner_context=()
                    j.mark('ROW_SCREEN')
                    raise host.Stop('ROW_LITERAL_GAP')
                out,err=StringIO(),StringIO()
                with patch.dict(host.os.environ,{'RUNNER_TEMP':str(root)}),\
                     patch.object(sys,'argv',['hosted_trace_check.py',str(root)]),\
                     patch.object(host,'run',side_effect=run),\
                     patch.object(host,'inner_point_diagnostics',return_value=malformed),\
                     redirect_stdout(out),redirect_stderr(err):
                    self.assertEqual(host.main(),2)
                self.assertIn('Inner detail audit unavailable',err.getvalue())
                self.assertFalse((folder/'inner-point-details.json').exists())
