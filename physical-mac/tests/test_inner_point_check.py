"""Read-only synthetic exact point projections with independent inner-row values."""
from pathlib import Path
from xml.etree import ElementTree as ET
from unittest.mock import patch
import tempfile,json,unittest
from test_message_refs import rows64
from test_message12 import construct,row12
from test_marker_explain import host,fmt,TOKEN,PRIVATE
import inner_point_check as check

PID=11
START=987_654_321_000


def decorate(row,index,call,when,*,phase='B',pid=PID,sign=None,labels=True):
    n=10000+10*index
    t=ET.Element('event-time',id=str(n),fmt=PRIVATE);t.text=str(when);row[0]=t
    th=ET.Element('thread',id=str(n+1));proc=ET.SubElement(th,'process',id=str(n+2))
    ET.SubElement(proc,'pid',id=str(n+3)).text=str(pid)
    row[1]=th;row[2]=ET.Element('process',ref=str(n+2))
    row[3]=ET.Element('event-type');row[3].text=phase
    row[5]=ET.Element('os-signpost-identifier');row[5].text=str(500+call if sign is None else sign)
    for i,tag,value in ((6,'signpost-name','Prediction'),(9,'subsystem','org.keccak.study'),(10,'category','Permutation')):
        row[i]=ET.Element(tag);row[i].text=value if labels else PRIVATE
    return row


def make_rows(fault=None,mixed=False,empty=False):
    marks=rows64();rows=[];inner=[]
    for i in range(10):rows.append(decorate(row12(fmt('unrelated')),len(rows),0,START-20+i))
    for i in range(32):
        start=START+100*i;end=start+90
        rows.append(decorate(marks[2*i],len(rows),i,start))
        count=0 if empty else i%4 if mixed else 2
        for k in range(count):
            v=decorate(row12(fmt('unrelated')),len(rows),i,start+10*(k+1),phase='B' if k==0 else 'E')
            rows.append(v);inner.append(v)
        rows.append(decorate(marks[2*i+1],len(rows),i,end,phase='E'))
    if fault=='pid':
        inner[0][1].find('process/pid').text='12'
    if fault=='unknown-pid':inner[0][2]=ET.Element('process',ref='999999')
    if fault=='reference-time':inner[0][0]=ET.Element('event-time',ref=rows[10][0].get('id'))
    if fault=='outside-time':inner[0][0].text=str(START-1)
    if fault=='reverse-time':inner[0][0].text=str(START+30)
    if fault=='different-id':inner[0][5].text='999';inner[1][5].text='999'
    if fault=='other-label':inner[0][9].text=PRIVATE
    if fault=='unknown-label':inner[0][9]=ET.Element('subsystem',ref='999999')
    if fault in ('coreml','coreml-zero','mixed-joint'):
        inner[0][9].text='com.apple.CoreML';inner[1][9].text='com.apple.coreml'
        if fault=='coreml-zero':inner[1][0].text=inner[0][0].text
        if fault=='mixed-joint':
            inner[0][1].find('process/pid').text='12'
            inner[2][5].text='999'
    return rows


class InnerPoints(unittest.TestCase):
    def run_check(self,*,fault=None,mixed=False,empty=False):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);rows=make_rows(fault,mixed,empty)
            toc,items=construct(d,rows);p=d/items[1]['file'];tree=ET.parse(p)
            decl=tree.getroot().find('node/schema')
            for i,typ in ((0,'event-time'),(1,'thread'),(2,'process'),(3,'event-type'),
                          (5,'os-signpost-identifier'),(6,'signpost-name'),(9,'subsystem'),
                          (10,'category'),(11,'os-log-metadata')):
                ET.SubElement(decl[i],'engineering-type').text=typ
            tree.write(p);items[1].update(sha256=host.sha(p),bytes=p.stat().st_size)
            idx=dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))
            receipt=dict(capture=TOKEN,producer_pid=PID,
                         calls=[dict(iteration=i,signpost_id=str(500+i)) for i in range(32)])
            if fault=='stale':p.write_text(PRIVATE)
            if fault=='optional':
                with patch.object(check,'parse_points',side_effect=RuntimeError(PRIVATE)):
                    r=check.inspect_inner_points(d,idx,receipt,host.sha)
            else:r=check.inspect_inner_points(d,idx,receipt,host.sha)
            raw=json.dumps(r)
            for x in (TOKEN,PRIVATE,str(START),'/tmp/'):self.assertNotIn(x,raw)
            self.assertEqual(r['placement'],'UNRESOLVED')
            return r

    def test_exact_positions_and_all_raw_matches(self):
        r=self.run_check();self.assertEqual(r['state'],'DESCRIPTIVE_ONLY')
        p=r['projections'][0];self.assertEqual((p['gaps_zero'],p['gaps_one'],p['gaps_two'],p['gaps_more']),(0,0,32,0))
        c=p['pair_counts']
        for k in ('pairs_checked','both_direct_pid_pairs','both_thread_pid_pairs','both_pid_pairs',
                  'both_strict_inside_raw_pairs','both_within_closed_raw_pairs','inner_same_nonzero_id_pairs',
                  'all_four_same_nonzero_id_pairs','all_four_receipt_id_match_pairs','both_study_subsystem_pairs',
                  'both_study_category_pairs','both_prediction_name_pairs','begin_end_raw_spelling_pairs',
                  'joint_pid_time_id_begin_end_pairs'):
            self.assertEqual(c[k],32,k)

    def test_not_hardcoded_and_without_inner_rows(self):
        p=self.run_check(mixed=True)['projections'][0]
        self.assertEqual((p['gaps_zero'],p['gaps_one'],p['gaps_two'],p['gaps_more']),(8,8,8,8))
        self.assertEqual(p['pair_counts']['pairs_checked'],8)
        p=self.run_check(empty=True)['projections'][0]
        self.assertEqual(p['gaps_zero'],32);self.assertEqual(p['gaps_two'],0)
        self.assertEqual(p['pair_counts']['pairs_checked'],0)

    def test_independent_mutations(self):
        for fault,key in [('pid','pid_mismatch_pairs'),('unknown-pid','pid_unresolved_pairs'),
                          ('reference-time','time_unresolved_pairs'),('outside-time','time_outside_pairs'),
                          ('reverse-time','time_order_conflict_pairs'),('different-id','all_four_id_mismatch_pairs'),
                          ('other-label','other_subsystem_pairs'),('unknown-label','subsystem_unresolved_pairs')]:
            with self.subTest(fault=fault):
                p=self.run_check(fault=fault)['projections'][0]
                self.assertEqual(p['state'],'DESCRIPTIVE_ONLY')
                self.assertEqual(p['pair_counts'][key],1)
                if fault=='different-id':self.assertEqual(p['pair_counts']['inner_same_nonzero_id_pairs'],32)

    def test_joint_count_and_coreml_lexical_hint(self):
        for fault,joint,hintjoint in [('coreml',32,1),('coreml-zero',31,0),('mixed-joint',30,0)]:
            with self.subTest(fault=fault):
                c=self.run_check(fault=fault)['projections'][0]['pair_counts']
                self.assertEqual(c['both_coreml_subsystem_hint_pairs'],1)
                self.assertEqual(c['joint_pid_time_id_begin_end_pairs'],joint)
                self.assertEqual(c['joint_coreml_subsystem_hint_pairs'],hintjoint)
                if fault=='coreml-zero':self.assertEqual(c['both_within_closed_raw_pairs'],32)

    def test_optional_fail_and_bound_digest(self):
        r=self.run_check(fault='optional');self.assertEqual(r['state'],'UNAVAILABLE')
        self.assertEqual(r['projections'][0]['gaps_two'],32)
        self.assertNotIn('pair_counts',r['projections'][0])
        r=self.run_check(fault='stale');self.assertEqual(r['state'],'UNAVAILABLE')
        self.assertEqual(r['projections'],[])
