"""Rebind synthetic projections through real hosted typed/native diagnostic entry.
No actual xctrace process, model, physical recording or third-party data used.
"""
from pathlib import Path
import tempfile
import json
import sys
import unittest
from copy import deepcopy
from xml.etree import ElementTree as ET
from test_projection_identity import make_xml,fixture,sha,RECEIPT,TOKEN,PID

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'runtime/mac'))
import projection_metadata as meta
import projection_identity as ident
import dual_paths as dp
import interval_clock_check as clock
import native_intervals as native
from witness_v2 import identities,verify_instances,xml_bind
from marker_explain import explain

START=12_345_678
IDS=40000


def good(width,extra,ordinal):
    root=make_xml(width,extra,ordinal)
    seen={}
    for i,r in enumerate(root.findall('./node/row')[extra:]):
        r[0].text=str(START+10*i)
        for j,val in ((3,('Begin','End')[i%2]),(4,'Process'),(6,'Prediction'),
                      (9,'org.keccak.study'),(10,'Permutation')):
            if (j,val) in seen:
                tag=r[j].tag;r[j]=ET.Element(tag,ref=seen[j,val])
            else:
                r[j].text=val
                seen[j,val]=str(IDS+i*10+j);r[j].set('id',seen[j,val]);r[j].set('fmt',val)
    return root


def pair_fixture(d,first,second,transform=None):
    idx,exp=fixture(d,first,second)
    toc=ET.parse(d/'toc.xml')
    table=ET.SubElement(toc.find('run/data'),'table',schema=native.SCHEMA)
    toc.write(d/'toc.xml')
    vals=identities(toc.getroot())
    idx['toc_sha256']=sha(d/'toc.xml')
    idx['tables'].append(dict(run='1',schema=native.SCHEMA,instance=1,
                                matching_tables=1,**vals['1',native.SCHEMA,1],status='outside_filter'))
    verify_instances(toc.getroot(),idx['tables'])
    xml=ET.Element('trace-query-result')
    node=ET.SubElement(xml,'node',xpath='//trace-toc[1]/run[1]/data[1]/table[3]')
    decl=ET.SubElement(node,'schema',name=native.SCHEMA)
    for name,tag in zip(native.COLUMNS,['start-time','duration','string','string','string','string']):
        c=ET.SubElement(decl,'col')
        ET.SubElement(c,'mnemonic').text=name;ET.SubElement(c,'engineering-type').text=tag
    for i in range(32):
        row=ET.SubElement(node,'row')
        for tag,val in zip(('start-time','duration','string','string','string','string'),
                           (str(START+20*i),'10',TOKEN,TOKEN,str(i),str(i))):
            ET.SubElement(row,tag).text=val
    if transform:transform(xml)
    return idx,exp,xml


class Journal:
    @staticmethod
    def _emit(text):pass
    @staticmethod
    def _safe(fn,*args):fn(*args)


def actual_lane(folder,a,b,*,native_change=None,artifact_callback=None,receipt=RECEIPT):
    idx,exp,native_xml=pair_fixture(folder,a,b,native_change)
    trace=folder/'activity.trace';trace.mkdir()
    def invoke(args,log,limit):
        # Mock only export I/O. No extra recording, real native reader receives
        # exact synthetic XML + verified same-run TOC, not a forged receipt.
        assert args[1:4]==['xctrace','export','--input'] and args[-2]=='--output'
        assert '--xpath' in args
        ET.ElementTree(native_xml).write(args[-1])
        return dict(exit=0)
    def summarize(path):
        return dict(status='rows',rows=len(ET.parse(path).findall('./node/row')))
    dual=dp.DualPaths(folder,folder/'dual-path-diagnostics.json',Journal(),sha,invoke,summarize)
    dual.enabled=True;dual.native_module=native;dual.data['native']['prepare']='BUILT'
    if artifact_callback:artifact_callback(folder,idx,exp)
    dual.finish(trace,{'exit':0},1,receipt,idx)
    return dual.data


class MetadataGuard(unittest.TestCase):
    def examine(self,change=None,**kwargs):
        with tempfile.TemporaryDirectory() as td:
            a,b=good(12,74,1),good(13,0,2)
            if change:change(a,b)
            r=actual_lane(Path(td),a,b,**kwargs)
            p=r['projection_metadata']
            if p['projection_count']:
                for v in p['projections']:
                    self.assertEqual(set(v),{'ordinal','state','expected_rows',*meta.COUNTS,
                                              'event_type_spellings','scope_spellings'})
                    self.assertEqual(sum(v['event_type_spellings'].values()),v['observed_rows'])
                    self.assertEqual(sum(v['scope_spellings'].values()),v['observed_rows'])
            for secret in (TOKEN,str(PID),str(START),'NOT_FOR_PUBLIC','org.keccak.study','Permutation','Prediction'):
                self.assertNotIn(secret,json.dumps(p))
            return r
    def test_nominal_two_views_real_native_lane(self):
        r=self.examine()
        self.assertEqual(r['typed']['state'],meta.EXACT)
        self.assertEqual(r['projection_identity']['state'],'MATCHED')
        self.assertEqual(r['interval_clock']['state'],'RAW_NUMERIC_EQUALITY')
        self.assertEqual(r['native']['state'],'UNBOUND_PROCESS')
        p=r['projection_metadata'];self.assertEqual(p['state'],'MATCHED')
        self.assertEqual(p['projection_count'],2)
        for v in p['projections']:
            self.assertEqual(v['complete_metadata_rows'],64)
            self.assertEqual(v['event_type_spellings']['BEGIN'],32)
            self.assertEqual(v['event_type_spellings']['END'],32)
    def test_old_triad_fails_to_detect_wrong_metadata_each_field(self):
        for j,value in ((3,'Event'),(4,'Thread'),(6,'NOT_FOR_PUBLIC'),(9,'NOT_FOR_PUBLIC'),(10,'NOT_FOR_PUBLIC')):
            with self.subTest(field=j):
                def change(a,b):
                    for root in (a,b):
                        # Change definition only; later refs still point there.
                        first=root.findall('./node/row')[-64][j];first.text=value;first.set('fmt',value)
                r=self.examine(change)
                self.assertEqual(r['typed']['state'],meta.EXACT)
                self.assertEqual(r['projection_identity']['state'],'MATCHED')
                self.assertEqual(r['interval_clock']['state'],'RAW_NUMERIC_EQUALITY')
                self.assertEqual(r['projection_metadata']['state'],'MISMATCH')
                for t in r['projection_metadata']['projections']:
                    self.assertGreater(t['metadata_mismatch_rows'],0)
    def test_wrong_boundary_and_unsupported_spellings(self):
        def wrong(a,b):
            r=b.findall('./node/row')[0];r[3].text='End';r[3].set('fmt','End')
        r=self.examine(wrong);q=r['projection_metadata']['projections'][1]
        self.assertEqual(q['metadata_mismatch_rows'],32)
        self.assertEqual(q['event_type_spellings']['END'],64)
        def alternate(a,b):
            r=b.findall('./node/row')[0];r[3].text='Interval Begin';r[3].set('fmt','Interval Begin')
        q=self.examine(alternate)['projection_metadata']['projections'][1]
        self.assertEqual(q['metadata_unresolved_rows'],32)
        self.assertEqual(q['event_type_spellings']['INTERVAL_BEGIN'],32)
    def test_display_not_raw_and_conflict(self):
        def missing(a,b):
            b.findall('./node/row')[0][3].text=None
        q=self.examine(missing)['projection_metadata']['projections'][1]
        self.assertEqual(q['event_type_spellings']['UNRESOLVED'],32)
        def conflict(a,b):
            b.findall('./node/row')[0][3].set('fmt','End')
        q=self.examine(conflict)['projection_metadata']['projections'][1]
        self.assertEqual(q['metadata_display_conflict_rows'],32)
    def test_unknown_scope_not_matched(self):
        def unknown(a,b):
            e=b.findall('./node/row')[0][4];e.text='NOT_FOR_PUBLIC';e.set('fmt','NOT_FOR_PUBLIC')
        q=self.examine(unknown)['projection_metadata']['projections'][1]
        self.assertEqual(q['scope_spellings']['OTHER'],64)
        self.assertEqual(q['metadata_unresolved_rows'],64)
    def test_wrong_role_same_tag_and_value(self):
        def wrong(a,b):
            first=b.findall('./node/row')[0]
            fake=ET.Element('event-type',id='9999');fake.text='Begin'
            first[1].append(fake) # wrong nested role on an earlier closed object.
            first[3]=ET.Element('event-type',ref='9999')
        q=self.examine(wrong)['projection_metadata']['projections'][1]
        self.assertEqual(q['event_type_matches'],32)
        self.assertGreater(q['metadata_unresolved_rows'],0)
    def test_cross_export_reference_and_type_wrong(self):
        def wrong(a,b):
            first=b.findall('./node/row')[0]
            first[3]=ET.Element('event-type',ref=str(IDS+3))
        q=self.examine(wrong)['projection_metadata']['projections'][1]
        self.assertEqual(q['metadata_unresolved_rows'],32)
        def missing(a,b):b.find('./node/schema')[9].remove(b.find('./node/schema')[9].find('engineering-type'))
        q=self.examine(missing)['projection_metadata']['projections'][1]
        self.assertEqual(q['metadata_unresolved_rows'],64)
    def test_mixed_reference_and_late_duplicate_def(self):
        def mixed(a,b):
            b.findall('./node/row')[2][3].text='Begin'
        q=self.examine(mixed)['projection_metadata']['projections'][1]
        self.assertEqual(q['metadata_unresolved_rows'],1)
        # Upstream usually rejects duplicate before hook; challenge our own
        # parser against a stale positive explanation with changed bound bytes.
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,exp,_=pair_fixture(d,good(12,74,1),good(13,0,2))
            item=idx['tables'][1];path=d/item['file'];root=ET.parse(path)
            last=root.findall('./node/row')[-1];last[8].set('id',str(IDS+3));root.write(path)
            item['sha256']=sha(path)
            out=meta.inspect_metadata(d,idx,RECEIPT,sha,exp)
            self.assertEqual(out['projections'][1]['state'],'UNAVAILABLE')
    def test_same_projection_and_native_time_mutations(self):
        def one(a,b):b.findall('./node/row')[0][0].text=str(START+1)
        self.assertEqual(self.examine(one)['interval_clock']['state'],'RAW_NUMERIC_MISMATCH')
        def both(a,b):
            for root in (a,b):
                root.findall('./node/row')[-64][0].text=str(START+1)
        self.assertEqual(self.examine(both)['interval_clock']['state'],'RAW_NUMERIC_MISMATCH')
        def native_alone(x):x.findall('./node/row')[0][0].text=str(START+1)
        self.assertEqual(self.examine(native_change=native_alone)['interval_clock']['state'],'RAW_NUMERIC_MISMATCH')
        # Shared alteration to all three views is indistinguishable as raw
        # equality. It is not a host-clock calibration or independent trace.
        def all_views(a,b):
            for root in (a,b):
                root.findall('./node/row')[-64][0].text=str(START+1)
        def joint(x):
            r=x.findall('./node/row')[0];r[0].text=str(START+1);r[1].text='9'
        r=self.examine(all_views,native_change=joint)
        self.assertEqual(r['interval_clock']['state'],'RAW_NUMERIC_EQUALITY')
        self.assertEqual(r['interval_clock']['epoch_equivalence'],'NOT_ESTABLISHED')
    def test_native_bad_join(self):
        def join(x):x.findall('./node/row')[1][4].text='0'
        r=self.examine(native_change=join)
        self.assertEqual(r['native']['state'],'FOREIGN_OR_CONFLICT')
        self.assertEqual(r['interval_clock']['state'],'NOT_COMPARABLE')
    def test_sanitizer_removes_extras_rejects_bad_counts(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,exp,_=pair_fixture(d,good(12,74,1),good(13,0,2))
            v=meta.inspect_metadata(d,idx,RECEIPT,sha,exp)
            self.assertEqual(dp.metadata_projection(v,exp),v)
            v['projections'][0]['private']='NOT_FOR_PUBLIC'
            self.assertNotIn('NOT_FOR_PUBLIC',json.dumps(dp.metadata_projection(v,exp)))
            v['projections'][0]['event_type_spellings']['BEGIN']=64
            with self.assertRaises(dp.LaneError):dp.metadata_projection(v,exp)

if __name__=='__main__':unittest.main()
