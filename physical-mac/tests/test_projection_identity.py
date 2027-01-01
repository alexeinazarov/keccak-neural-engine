"""Offline diagnostic tests through bound recorder explanations; no Apple tools."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'runtime/mac'))
import projection_identity as p
from marker_explain import explain
from witness_v2 import identities,verify_instances,xml_bind

TOKEN='abcdef0123456789'*2
PID=12345678
NAMES='time thread process event-type scope identifier name format-string backtrace subsystem category message emit-location'.split()
TYPES='event-time thread process event-type string os-signpost-identifier signpost-name format-string text-backtrace subsystem category os-log-metadata return-location'.split()
TAGS=('narrative-text','string','narrative-text','uint64','narrative-text')
SID=(1<<40)+100
RECEIPT=dict(producer_pid=PID,capture=TOKEN,calls=[dict(iteration=i,signpost_id=str(SID+i)) for i in range(32)])
def sha(path):return sha256(path.read_bytes()).hexdigest()


def make_xml(width,extra,ordinal):
    root=ET.Element('trace-query-result')
    node=ET.SubElement(root,'node',xpath=f'//trace-toc[1]/run[1]/data[1]/table[{ordinal}]')
    schema=ET.SubElement(node,'schema',name='os-signpost')
    for name,tag in zip(NAMES[:width],TYPES[:width]):
        c=ET.SubElement(schema,'col')
        ET.SubElement(c,'mnemonic').text=name
        ET.SubElement(c,'engineering-type').text=tag
    for _ in range(extra):
        row=ET.SubElement(node,'row')
        row.extend(ET.Element('sentinel') for _ in range(width))
    seen={}
    for n in range(64):
        call,k=divmod(n,2);phase='BE'[k]
        row=ET.SubElement(node,'row')
        ET.SubElement(row,'event-time').text=str(100+n)
        if n==0:
            thread=ET.SubElement(row,'thread',id='2',fmt='not a typed identity')
            ET.SubElement(thread,'tid',id='3').text='740'
            process=ET.SubElement(thread,'process',id='4',fmt='not a typed identity')
            ET.SubElement(process,'pid',id='5',fmt='10').text=str(PID)
        else:ET.SubElement(row,'thread',ref='2')
        ET.SubElement(row,'process',ref='4')
        ET.SubElement(row,'event-type').text=['Begin','End'][k]
        ET.SubElement(row,'string').text='Process'
        if k==0:ET.SubElement(row,'os-signpost-identifier',id=str(1000+call),fmt='display').text=str(SID+call)
        else:ET.SubElement(row,'os-signpost-identifier',ref=str(1000+call))
        ET.SubElement(row,'signpost-name').text='Prediction'
        ET.SubElement(row,'format-string').text='demo'
        ET.SubElement(row,'sentinel')
        ET.SubElement(row,'subsystem').text='org.example'
        ET.SubElement(row,'category').text='Demo'
        parts=['v2 cap=',TOKEN,' call=',str(call),' mode=predict phase='+phase]
        payload=ET.SubElement(row,'os-log-metadata',fmt=''.join(parts))
        for j,(tag,val) in enumerate(zip(TAGS,parts)):
            if (j,val) in seen:ET.SubElement(payload,tag,ref=seen[j,val])
            else:
                ident=str(10000+5*n+j);seen[j,val]=ident
                ET.SubElement(payload,tag,id=ident,fmt=val).text=val
        if width==13:ET.SubElement(row,'sentinel')
    return root


def fixture(d,first=None,second=None):
    toc=ET.fromstring('<trace-toc><run number="1"><data><table schema="os-signpost"/>'
                      '<table schema="os-signpost" category="Synthetic"/></data></run></trace-toc>')
    ET.ElementTree(toc).write(d/'toc.xml')
    ids=identities(toc);items=[]
    for n,root in enumerate((first if first is not None else make_xml(12,74,1),
                             second if second is not None else make_xml(13,0,2)),1):
        path=d/f'table-{n}.xml';ET.ElementTree(root).write(path)
        items.append(dict(run='1',schema='os-signpost',instance=n,matching_tables=2,
                          **ids['1','os-signpost',n],
                          xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="os-signpost"][{n}]',
                          status='rows',rows=len(root.findall('./node/row')),
                          file=path.name,sha256=sha(path),export={'exit':0}))
    idx=dict(status='enumerated',tables=items,toc_sha256=sha(d/'toc.xml'))
    verify_instances(toc,items)
    xml_bind(d,idx,require_selector_echo=True,hosted_toc=toc)
    exp=explain(d,items,TOKEN,toc,sha)
    return idx,exp


class ProjectionIdentity(unittest.TestCase):
    def examine(self,mutation=None,receipt=RECEIPT):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);a,b=make_xml(12,74,1),make_xml(13,0,2)
            if mutation:mutation(a,b)
            idx,exp=fixture(d,a,b)
            result=p.inspect_identity(d,idx,receipt,sha,exp)
            raw=json.dumps(result)
            for value in (TOKEN,str(PID),str(SID),'org.example','table-','not a typed identity'):
                self.assertNotIn(value,raw)
            if result['projections']:
                self.assertEqual(len(result['projections']),result['projection_count'])
                for q in result['projections']:
                    self.assertEqual(set(q),{'ordinal','state','expected_rows',*p.COUNTS})
                    self.assertTrue(all(type(q[k]) is int and 0<=q[k]<=64 for k in p.COUNTS))
                    if q['observed_rows']==64:
                        self.assertEqual(q['both_pid_matches']+q['pid_mismatch_rows']+q['pid_unresolved_rows'],64)
                        self.assertEqual(q['signpost_id_matches']+q['signpost_id_mismatch_rows']+q['signpost_id_unresolved_rows'],64)
            return result
    def test_two_widths_nested_process_and_repeated_references(self):
        r=self.examine()
        self.assertEqual(r['state'],'MATCHED')
        self.assertEqual(r['projection_count'],2)
        for q in r['projections']:
            self.assertEqual(q['complete_identity_rows'],64)
            self.assertEqual(q['both_pid_matches'],64)
            self.assertEqual(q['signpost_id_matches'],64)
    def test_pid_mismatch_despite_friendly_display(self):
        def mutate(a,b):
            pid=b.find('./node/row/thread/process/pid')
            pid.text='99';pid.set('fmt',str(PID))
        r=self.examine(mutate)
        self.assertEqual(r['state'],'MISMATCH')
        a,b=r['projections'];self.assertEqual(a['complete_identity_rows'],64)
        self.assertEqual(b['pid_mismatch_rows'],64)
        self.assertEqual(b['both_pid_matches'],0)
    def test_direct_and_thread_different(self):
        def mutate(a,b):
            row=b.find('./node/row')
            row[2]=ET.Element('process')
            ET.SubElement(row[2],'pid').text='99'
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['direct_pid_matches'],63)
        self.assertEqual(b['thread_pid_matches'],64)
        self.assertEqual(b['pid_mismatch_rows'],1)
        self.assertEqual(b['complete_identity_rows'],63)
    def test_raw_identity_absent_format_not_substitute(self):
        def mutate(a,b):
            leaf=b.find('./node/row/thread/process/pid')
            leaf.text=None;leaf.set('fmt',str(PID))
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['state'],'UNRESOLVED')
        self.assertEqual(b['pid_unresolved_rows'],64)
    def test_refs_cannot_leak_across_exports(self):
        def mutate(a,b):
            first=b.find('./node/row');first[1]=ET.Element('thread',ref='2')
        a,b=self.examine(mutate)['projections']
        self.assertEqual(a['state'],'MATCHED')
        self.assertEqual(b['state'],'UNRESOLVED')
        self.assertEqual(b['pid_unresolved_rows'],64)
    def test_xml_id_is_not_pid(self):
        def mutate(a,b):
            process=b.find('./node/row/thread/process')
            process.set('id',str(PID))
            process.remove(process.find('pid'))
            for row in b.findall('./node/row'):row[2].set('ref',str(PID))
        b=self.examine(mutate)['projections'][1];self.assertEqual(b['pid_unresolved_rows'],64)
    def test_prior_same_tag_wrong_role_never_resolves(self):
        def mutate(a,b):
            first=b.find('./node/row')
            first[1]=ET.Element('thread',id='2')
            ET.SubElement(first[1],'process',ref='4')
            # Valid literal numeric PID under a same-tag process in the wrong column.
            extra=ET.Element('row')
            extra.extend(ET.Element('sentinel') for _ in range(13))
            extra[0]=ET.Element('process',id='4')
            ET.SubElement(extra[0],'pid').text=str(PID)
            b.find('node').insert(1,extra)
        b=self.examine(mutate)['projections'][1];self.assertEqual(b['pid_unresolved_rows'],64)
    def test_forward_and_wrong_tag_refs(self):
        def mutate(a,b):
            rows=b.findall('./node/row')
            rows[0][2].set('ref','999')
            rows[-1][2]=ET.Element('process',id='999')
            ET.SubElement(rows[-1][2],'pid').text=str(PID)
            rows[1][2].set('ref','2') # thread, not process
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['pid_unresolved_rows'],2)
        self.assertEqual(b['complete_identity_rows'],62)
    def test_reference_mixed_content(self):
        def mutate(a,b):
            row=b.find('./node/row')
            row[2].text=str(PID);row[2].set('fmt',str(PID))
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['pid_unresolved_rows'],1)
    def test_identifier_mismatch_and_absent_receipt(self):
        def mutate(a,b):
            b.find('./node/row/os-signpost-identifier').text=str(SID+20)
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['signpost_id_mismatch_rows'],2)
        self.assertEqual(b['both_pid_matches'],64)
        b=self.examine(receipt={'producer_pid':PID})['projections'][1]
        self.assertEqual(b['signpost_id_unresolved_rows'],64)
        self.assertEqual(b['both_pid_matches'],64)
    def test_receipt_duplicates_not_matched(self):
        rec=deepcopy(RECEIPT);rec['calls'][1]['signpost_id']=rec['calls'][0]['signpost_id']
        b=self.examine(receipt=rec)['projections'][1]
        self.assertEqual(b['signpost_id_unresolved_rows'],64)
    def test_missing_engineering_type(self):
        def mutate(a,b):b.find('./node/schema')[1].find('engineering-type').text='string'
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['pid_unresolved_rows'],64)
        self.assertEqual(b['thread_pid_matches'],0)
    def test_duplicate_after_use_replay_defensive(self):
        # The real marker reader rejects duplicated IDs before this optional
        # diagnostic runs. Deliberately pass old positive locators and changed
        # bound bytes to exercise our own defensive identity registry.
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,exp=fixture(d)
            item=idx['tables'][1];path=d/item['file']
            root=ET.parse(path);last=root.findall('./node/row')[-1]
            last[8]=ET.Element('pid',id='5');last[8].text=str(PID)
            root.write(path);item['sha256']=sha(path)
            r=p.inspect_identity(d,idx,RECEIPT,sha,exp)
            self.assertEqual(r['projections'][1]['state'],'UNAVAILABLE')
            self.assertEqual(r['projections'][0]['state'],'MATCHED')
    def test_bound_hash_and_locator_change(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,exp=fixture(d)
            b=d/idx['tables'][1]['file'];b.write_bytes(b.read_bytes()+b'\n')
            r=p.inspect_identity(d,idx,RECEIPT,sha,exp)
            self.assertEqual(r['projections'][1]['state'],'UNAVAILABLE')
            exp['tables'][0]['reference_decode']['typed_agreement']['row_indices_per_call'][1][0]=[1]
            self.assertEqual(p.inspect_identity(d,idx,RECEIPT,sha,exp)['projections'][0]['state'],'UNAVAILABLE')
    def test_same_row_closed_nested_pid_and_mixed_reference_tail(self):
        def mutate(a,b):
            first=b.find('./node/row')
            first[2]=ET.Element('process')
            ET.SubElement(first[2],'pid',ref='5')
            first[1].tail='  ' # harmless indentation
            b.findall('./node/row')[1][2].tail='unexpected'
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['pid_unresolved_rows'],1)
        self.assertEqual(b['direct_pid_matches'],63)
    def test_begin_end_signpost_id_reference_role(self):
        def mutate(a,b):
            first=b.find('./node/row')
            first[6]=ET.Element('os-signpost-identifier',id='9999')
            first[6].text=str(SID)
            b.findall('./node/row')[1][5].set('ref','9999')
        b=self.examine(mutate)['projections'][1]
        self.assertEqual(b['signpost_id_unresolved_rows'],1)
    def test_bound_hosted_typed_lane_unchanged(self):
        # The real hosted typed lane, using verified index/export files. Hook
        # only its public explanation callback; no new native recorder job.
        import dual_paths as dp
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,exp=fixture(d)
            baseline=dp.typed_lane(d,idx,RECEIPT,sha,explain)
            observed=[]
            def callback(*args):
                v=explain(*args)
                observed.append(p.inspect_identity(d,idx,RECEIPT,sha,v))
                return v
            self.assertEqual(dp.typed_lane(d,idx,RECEIPT,sha,callback),baseline)
            self.assertEqual(observed[0]['state'],'MATCHED')
            self.assertEqual(observed[0]['projection_count'],2)
    def test_bad_receipt_and_scope(self):
        self.assertEqual(self.examine(receipt={'producer_pid':True})['state'],'UNAVAILABLE')
        self.assertEqual(p.inspect_identity(None,{},RECEIPT,sha,{})['state'],'UNAVAILABLE')

if __name__=='__main__':unittest.main()
