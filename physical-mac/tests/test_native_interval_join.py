"""Portable native-to-built-in diagnostics. Synthetic XML, no Apple tooling."""
from pathlib import Path
from tempfile import TemporaryDirectory
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch
import json
from xml.etree import ElementTree as ET

from test_builtin_interval_check import prepare,endpoint_layout,column,native_thread
from test_projection_identity import RECEIPT,TOKEN,PID,SID,sha
from test_projection_metadata import START
from commission_state import write_once
import native_interval_join as join
import builtin_interval_check as builtin


def padded(a,b):
    # Artificially refuse the point message display without touching native.
    for x in (a,b):
        for row in x.findall('./node/row'):
            if len(row)>11 and row[11].get('fmt'):
                row[11].set('fmt',' '+row[11].get('fmt')+' ')


def layout49(x):
    # Only the public #49 declaration pattern, not its actual rows or data.
    endpoint_layout(x)
    decl=x.find('./node/schema')
    for n in (17,18):column(decl,f'unknown-{n}','opaque')
    for row in x.findall('./node/row'):
        for _ in range(2):ET.SubElement(row,'opaque')


def fixture(folder,*,builtin_change=layout49,native_change=None,point_change=padded):
    idx,dual=prepare(folder,builtin_change=builtin_change,native_change=native_change,point_change=point_change)
    write_once(folder/'index.json',idx);write_once(folder/'traced.json',RECEIPT)
    return idx,dual,sha(folder/'traced.json')


def inspect(folder,idx,dual,stamp,**kw):
    return join.inspect_native_interval_join(folder,idx,RECEIPT,sha,dual.native_proof,receipt_stamp=stamp,**kw)


class NativeJoin(TestCase):
    def examine(self,**kwargs):
        with TemporaryDirectory() as td:
            d=Path(td);idx,dual,stamp=fixture(d,**kwargs)
            with patch.object(builtin,'point_values',side_effect=AssertionError('point must not be used')),\
                 patch('marker_explain.explain',side_effect=AssertionError('point must not be used')):
                r=inspect(d,idx,dual,stamp)
            text=json.dumps(r)
            for s in (TOKEN,str(PID),str(SID),str(START),'Prediction','org.keccak.study','Permutation',
                      'table-','sha256','NOT_PUBLIC'):
                self.assertNotIn(s,text)
            for q in r['builtin']:
                self.assertTrue(all(type(q[k]) is int and 0<=q[k]<=q['rows'] for k in join.JOIN_ROW_COUNTS))
                self.assertTrue(all(type(q[k]) is int and 0<=q[k]<=32 for k in join.JOIN_CALL_COUNTS))
            return r,dual.data

    def test_native_roster_matches_even_when_padded_point_rejected(self):
        r,dual=self.examine()
        self.assertNotEqual(dual['typed']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
        self.assertEqual(r['state'],'DESCRIPTIVE_ONLY')
        self.assertEqual(r['native'],dict(state='UNBOUND_PROCESS',ordinal=3,calls=32,pid_bound=0))
        q=r['builtin'][0]
        self.assertEqual(q['rows'],69)
        for k in ('unique_time_calls','id_time_calls','direct_pid_id_time_calls',
                  'start_thread_pid_id_time_calls','end_thread_pid_id_time_calls',
                  'both_endpoint_thread_pid_id_time_calls','direct_and_both_endpoint_thread_pid_id_time_calls',
                  'known_metadata_id_time_calls','joint_known_metadata_id_time_calls'):
            self.assertEqual(q[k],32,k)
        self.assertEqual(q['conflicting_time_calls'],0)
        self.assertEqual(q['unresolved_identity_time_calls'],0)

    def test_native_state_never_promoted_by_builtin(self):
        r,_=self.examine(native_change=native_thread(PID,direct=True))
        self.assertEqual(r['native']['state'],'DIAGNOSTIC_MATCHED')
        self.assertEqual(r['native']['pid_bound'],32)
        r,_=self.examine(native_change=native_thread(1,direct=True))
        self.assertEqual(r['state'],'UNAVAILABLE')
        self.assertEqual(r['builtin'],[])

    def test_endpoint_process_without_points_checks_only_unique_work_rows(self):
        for case in ('ok','foreign','wrong_type','absent_type','fmt','wrong_role','ambiguous'):
            def change(x):
                layout49(x)
                c=x.find('./node/schema')[8];c.find('mnemonic').text='end-process'
                rows=x.findall('./node/row')
                for row in rows[:32]:row[8].clear();row[8].set('ref','50')
                # Unrelated foreign processes stay out of the denominator.
                rows[32][8].clear();rows[32][8].set('id','60')
                ET.SubElement(rows[32][8],'pid').text='1'
                r=rows[5][8]
                if case=='foreign':
                    r.clear();ET.SubElement(r,'pid',fmt=str(PID)).text='1'
                if case=='wrong_type':c.find('engineering-type').text='thread'
                if case=='absent_type':c.remove(c.find('engineering-type'))
                if case=='fmt':r.clear();ET.SubElement(r,'pid',fmt=str(PID))
                if case=='wrong_role':r.set('ref','61')
                if case=='ambiguous':rows[-1][0].text=rows[5][0].text
            with self.subTest(case=case):
                q=self.examine(builtin_change=change)[0]['builtin'][0]
                n=31 if case=='ambiguous' else 32
                unknown=32 if case in ('wrong_type','absent_type') else int(case in ('fmt','wrong_role'))
                conflict=int(case=='foreign');matches=n-unknown-conflict
                self.assertEqual(q['endpoint_process_calls'],
                                 {'END_PROCESS':dict(matched=matches,conflicting=conflict,unresolved=unknown)})
                self.assertEqual(q['conflicting_time_calls'],conflict)
                self.assertEqual(q['unresolved_identity_time_calls'],unknown)
                self.assertEqual(q['joint_known_metadata_id_time_calls'],matches)

    def test_native_supplemental_is_a_veto_not_a_pid_binding(self):
        for case in ('matched','foreign','fmt'):
            def change(x):
                column(x.find('./node/schema'),'start-process','process')
                for i,row in enumerate(x.findall('./node/row')):
                    p=ET.SubElement(ET.SubElement(row,'process'),'pid',fmt=str(PID))
                    if case!='fmt':p.text='1' if case=='foreign' and i==7 else str(PID)
            with self.subTest(case=case):
                r,_=self.examine(native_change=change)
                if case=='matched':
                    self.assertEqual(r['native']['state'],'UNBOUND_PROCESS')
                    self.assertEqual(r['native']['pid_bound'],0)
                    self.assertEqual(r['builtin'][0]['joint_known_metadata_id_time_calls'],32)
                else:self.assertEqual(r,join.output())

    def test_foreign_native_capture_and_duplicate_call_no_roster(self):
        for fault in ('capture','call','overlap'):
            def change(x):
                row=x.findall('./node/row')[1]
                if fault=='capture':row[2].text='f'*32
                elif fault=='call':row[4].text=row[5].text='0'
                else:row[0].text=str(START)
            with self.subTest(fault=fault):
                r,_=self.examine(native_change=change)
                self.assertEqual(r['builtin'],[])
                self.assertEqual(r['native']['calls'],0)

    def test_explicit_foreign_builtin_endpoint_blocks_correspondence_through_refs(self):
        for pos in (9,10):
            def change(x):
                layout49(x);p=x.findall('./node/row')[0][pos][0];p.clear()
                ET.SubElement(p,'pid').text='1'
            with self.subTest(pos=pos):
                r,_=self.examine(builtin_change=change);q=r['builtin'][0]
                self.assertEqual(q['unique_time_calls'],32)
                self.assertEqual(q['endpoint_pid_conflicting_time_calls'],32)
                self.assertEqual(q['conflicting_time_calls'],32)
                self.assertEqual(q['id_time_calls'],0)
                self.assertEqual(q['direct_and_both_endpoint_thread_pid_id_time_calls'],0)

    def test_missing_path_unknown_role_and_fmt_not_counted(self):
        for fault in ('wrong_role','fmt_only','undefined','wrong_declared_type','foreign_name','wrong_id'):
            def change(x):
                layout49(x);rows=x.findall('./node/row')
                if fault=='wrong_role':rows[0][9][0].set('ref','60')
                elif fault=='fmt_only':
                    p=rows[0][9][0];p.clear();ET.SubElement(p,'pid',fmt=str(PID))
                elif fault=='undefined':rows[0][9][0].set('ref','99999')
                elif fault=='wrong_declared_type':x.find('./node/schema')[9].find('engineering-type').text='process'
                elif fault=='foreign_name':rows[0][3].text='NOT_PUBLIC'
                else:rows[0][6].text=str(SID+77)
            with self.subTest(fault=fault):
                q=self.examine(builtin_change=change)[0]['builtin'][0]
                if fault in ('foreign_name','wrong_id'):
                    self.assertEqual(q['conflicting_time_calls'],1)
                    self.assertEqual(q['direct_and_both_endpoint_thread_pid_id_time_calls'],31)
                else:
                    self.assertEqual(q['unresolved_identity_time_calls'],32)
                    self.assertEqual(q['direct_pid_id_time_calls'],32)
                    self.assertEqual(q['direct_and_both_endpoint_thread_pid_id_time_calls'],0)

    def test_unknown_time_and_duplicate_time_no_positive_correspondence(self):
        for fault in ('unreadable','duplicate'):
            def change(x):
                layout49(x);last=x.findall('./node/row')[-1]
                if fault=='unreadable':last[0].set('fmt',last[0].text);last[0].text=None
                else:last[0].text=str(START)
            with self.subTest(fault=fault):
                q=self.examine(builtin_change=change)[0]['builtin'][0]
                self.assertEqual(q['ambiguous_time_calls'],1 if fault=='duplicate' else 0)
                self.assertEqual(q['unique_time_calls'],31 if fault=='duplicate' else 0)
                self.assertEqual(q['direct_and_both_endpoint_thread_pid_id_time_calls'],31 if fault=='duplicate' else 0)

    def test_digest_mutations_before_read_and_missing_receipt_stamp(self):
        paths=('index.json','traced.json','toc.xml','native-interval-export/toc.xml',
               'native-interval-export/table-0.xml','table-4.xml')
        for path in (*paths,None):
            with self.subTest(path=path),TemporaryDirectory() as td:
                d=Path(td);idx,dual,stamp=fixture(d)
                if path:
                    p=d/path;p.write_bytes(p.read_bytes()+b'\n')
                else:stamp=None
                r=inspect(d,idx,dual,stamp)
                self.assertTrue(not r['builtin'] or all(q['direct_and_both_endpoint_thread_pid_id_time_calls']==0 for q in r['builtin']))

    def test_mutation_after_read_erases_counts_and_native_input(self):
        with TemporaryDirectory() as td:
            d=Path(td);idx,dual,stamp=fixture(d);original=join.observations
            def change(path,*a,**kw):
                rows=original(path,*a,**kw)
                if path.name=='table-4.xml':
                    p=d/'native-interval-export/table-0.xml';p.write_bytes(p.read_bytes()+b'\n')
                return rows
            with patch.object(join,'observations',side_effect=change):
                self.assertEqual(inspect(d,idx,dual,stamp),join.output())

    def test_changed_receipt_content_and_invalid_ids_refused(self):
        with TemporaryDirectory() as td:
            d=Path(td);idx,dual,stamp=fixture(d);r=deepcopy(RECEIPT)
            r['calls'][1]['signpost_id']=r['calls'][0]['signpost_id']
            self.assertEqual(join.inspect_native_interval_join(d,idx,r,sha,dual.native_proof,receipt_stamp=stamp),join.output())

    def test_audit_for_semantically_rejected_native_not_a_positive_roster(self):
        with TemporaryDirectory() as td:
            d=Path(td);idx,dual,stamp=fixture(d,native_change=native_thread(1))
            self.assertTrue(dual.native_audit_proof)
            self.assertEqual(dual.native_proof,{})
            r=join.inspect_native_interval_join(d,idx,RECEIPT,sha,dual.native_audit_proof,receipt_stamp=stamp)
            self.assertEqual(r,join.output())
