"""Nonqualifying interval inventory: real profile, fabricated data, no model claims."""
from pathlib import Path
import copy, hashlib, json, sys, tempfile, unittest, xml.etree.ElementTree as ET
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'runtime/mac'))
import ane_candidate as ac
import witness_v2 as w

SC=w.INTERNAL_ANE
def sha(data):return hashlib.sha256(data).hexdigest()
class Candidate(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);self.d=Path(td.name)
        self.toc=('<trace-toc><run number="1"><data><table schema="dummy"/>'
                  f'<table schema="{SC}"/></data></run></trace-toc>').encode()
        (self.d/'toc.xml').write_bytes(self.toc)
        ids=w.identities(ET.fromstring(self.toc))
        row=dict(run='1',schema=SC,file='table-0.xml',matching_tables=1,instance=1,
                 xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{SC}"]',export={'exit':0},**ids['1',SC,1])
        self.t=row
        self.idx=dict(toc_sha256=sha(self.toc),tables=[dict(run='1',schema='dummy',status='outside_filter',
            instance=1,matching_tables=1,**ids['1','dummy',1]),row])
        cols=''.join(f'<col><mnemonic>{m}</mnemonic><name>hidden</name><engineering-type>{t}</engineering-type></col>'
                     for m,t in ac.COLS)
        self.header=f'<trace-query-result><node xpath="//trace-toc[1]/run[1]/data[1]/table[2]"><schema name="{SC}">{cols}</schema>'
        self.row=('<row><start-time>1</start-time><duration>2</duration>'
            '<ane-event-name id="3">Apple Neural Engine</ane-event-name><metal-nesting-level>0</metal-nesting-level>'
            '<formatted-label id="4" fmt="hidden name"><string>Neural Engine</string><narrative-text> Prediction</narrative-text>'
            '</formatted-label><gpu-state>Active</gpu-state><render-buffer-depth>0</render-buffer-depth></row>')
        self.second=('<row><start-time>4</start-time><duration>2</duration>'
            '<ane-event-name ref="3"/><metal-nesting-level>0</metal-nesting-level>'
            '<formatted-label ref="4"/><gpu-state>Active</gpu-state><render-buffer-depth>0</render-buffer-depth></row>')
        self.save(self.row+self.second)
    def save(self,body):
        raw=(self.header+body+'</node></trace-query-result>').encode()
        self.t.update(rows=body.count('<row>'),status='rows' if body else 'empty',sha256=sha(raw))
        (self.d/self.t['file']).write_bytes(raw)
    def check(self,state):
        prior=copy.deepcopy(self.idx)
        r=ac.classify(self.d,self.idx)
        self.assertEqual(self.idx,prior)
        self.assertEqual(r['state'],state)
        self.assertEqual((r['owner'],r['placement'],r['qualification']),('UNKNOWN','UNRESOLVED','NOT_ELIGIBLE'))
        self.assertNotIn('hidden',json.dumps(r))
        self.assertNotIn(str(self.d),json.dumps(r))
        return r
    def test_correct(self):
        r=self.check('INTERVALS_PRESENT_OWNER_UNKNOWN')
        self.assertEqual((r['rows'],r['generic_prediction_rows']),(2,2))
    def test_candidate_not_strict_and_not_absent(self):
        q=w.family_table(self.idx['tables'])['ane']
        self.assertEqual(q['state'],'candidate_only');self.assertEqual(q['candidate_export_rows'],2)
        self.assertEqual(q['observed_rows'],0)
        for role in ('map','join','exec','loss','sign'):
            with self.assertRaises(ValueError):w.row_family({'a':(SC,2)},'a#1',role)
    def test_stays_separate(self):
        q=w.family_table(self.idx['tables']+[dict(schema='ane-hw-intervals',status='rows',rows=7)])['ane']
        self.assertEqual((q['state'],q['observed_rows'],q['candidate_export_rows']),('present_rows',7,2))
    def test_empty(self):
        self.save('');self.assertEqual(self.check('RECOGNIZED_EMPTY')['rows'],0)
        self.assertEqual(w.family_table(self.idx['tables'])['ane']['state'],'candidate_only')
    def test_failed(self):
        self.t['status']='export_failed'
        self.assertNotIn('rows',self.check('NOT_EXPORTED'))
        self.assertIsNone(w.family_table(self.idx['tables'])['ane']['candidate_export_rows'])
    def test_declaration(self):
        self.header=self.header.replace('gpu-state','other')
        self.save('');self.assertNotIn('rows',self.check('UNRECOGNIZED_LAYOUT'))
    def test_no_suffix_guess(self):
        self.t['schema']=SC+'-other'
        self.assertEqual(w.family_table(self.idx['tables'])['ane']['state'],'absent')
        # Changing just the index cannot turn a present table into NOT_LISTED.
        self.check('UNAVAILABLE')
        new=self.toc.replace(SC.encode(),self.t['schema'].encode())
        self.idx['toc_sha256']=sha(new);(self.d/'toc.xml').write_bytes(new)
        self.t.update(w.identities(ET.fromstring(new))['1',self.t['schema'],1])
        self.t.update(status='outside_filter')
        self.check('NOT_LISTED')
    def test_removed_item_does_not_imply_absence(self):
        self.idx['tables'].pop()
        self.assertEqual(self.check('UNAVAILABLE')['stage'],'DIRECTORY')
    def test_refused_mutations(self):
        for body in (self.second,self.row+self.row,self.row+self.second.replace('ref="4"','ref="3"'),
                     self.row.replace('>2</duration>','>0</duration>'),self.row.replace('>Active<','>Other<'),
                     self.row.replace('>Apple Neural Engine<','>Other<'),
                     self.row.replace('>1</start-time>','>18446744073709551615</start-time>')):
            with self.subTest(kind=body[:8]):
                self.save(body);self.assertNotIn('rows',self.check('UNRECOGNIZED_LAYOUT'))
    def test_unknown_label_not_generic(self):
        self.save(self.row.replace(' Prediction',' Load'))
        r=self.check('INTERVALS_PRESENT_OWNER_UNKNOWN')
        self.assertEqual(r['generic_prediction_rows'],0)
    def test_no_wrong_ordinal(self):
        self.header=self.header.replace('table[2]','table[1]');self.save(self.row)
        self.assertEqual(self.check('UNAVAILABLE')['stage'],'IDENTITY')
    def test_changed_files(self):
        path=self.d/'table-0.xml';before=path.read_bytes()
        path.write_bytes(before+b' ');self.check('UNAVAILABLE');path.write_bytes(before)
        (self.d/'toc.xml').write_bytes(self.toc+b' ');self.check('UNAVAILABLE')
    def test_ambiguous_never_pools(self):
        self.idx['tables'].append(self.t.copy())
        self.check('UNAVAILABLE')
        new=self.toc.replace(b'</data>',f'<table schema="{SC}"/></data>'.encode())
        self.idx['toc_sha256']=sha(new);(self.d/'toc.xml').write_bytes(new)
        ids=w.identities(ET.fromstring(new))
        for rank in [1,2]:
            t=self.idx['tables'][rank]
            t.update(ids['1',SC,rank],instance=rank,matching_tables=2,xpath=t['xpath']+f'[{rank}]')
        self.assertNotIn('rows',self.check('MULTIPLE_CANDIDATES'))
