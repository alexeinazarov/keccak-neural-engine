"""Diagnostic-only scalar reference checks; XML and workloads are synthetic."""
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
import tempfile,json,sys,unittest
from xml.etree import ElementTree as ET
from test_message12 import construct,row12
from test_marker_explain import TOKEN,FOREIGN,PRIVATE,typed,marker,fmt,host,diag,explain,verify_instances,xml_bind
from message_refs import MessageReferences,explicit


def ref(row,role,value):
    c=row[-1][role]
    c.attrib.clear();c.text=None;c.set('ref',str(value))
    return c


def definition(row,role,value):
    c=row[-1][role];c.set('id',str(value));return c


def rows64():
    # Unique IDs for first encounter of each invariant/argument; B/E share call and constants.
    rows=[]
    for i in range(32):
        for k in 'BE':
            r=row12(typed(i,k,fmt=marker(i,k)))
            if i==0 and k=='B':
                for role,n in enumerate((1,2,3,100,4)):definition(r,role,n)
                r[-1].set('id','900')
            else:
                for role,n in ((0,1),(1,2),(2,3)):ref(r,role,n)
                if k=='B':definition(r,3,100+i)
                else:ref(r,3,100+i)
                if i==0 and k=='E':definition(r,4,5)
                else:ref(r,4,4 if k=='B' else 5)
            rows.append(r)
    return rows


class References(unittest.TestCase):
    def examine(self,rows,*,engineering=None):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);toc,items=construct(d,rows)
            if engineering is not None:
                p=d/items[1]['file'];tree=ET.parse(p)
                ET.SubElement(tree.getroot().find('node/schema')[11],'engineering-type').text=engineering
                tree.write(p);items[1].update(sha256=host.sha(p),bytes=p.stat().st_size)
            verify_instances(toc,items)
            files=xml_bind(d,{'tables':items},require_selector_echo=True,hosted_toc=toc)
            result=explain.explain(d,items,TOKEN,toc,host.sha)
            for x in (TOKEN,FOREIGN,PRIVATE):self.assertNotIn(x,json.dumps(result))
            return result['tables'][0],diag.screen(d,files,TOKEN)

    def test_exact_conditional_agreement(self):
        a,strict=self.examine(rows64(),engineering='os-log-metadata')
        d=a['reference_decode']
        self.assertEqual(d['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
        self.assertEqual(d['direct_agree_rows'],1)
        self.assertEqual(d['reference_assisted_agree_rows'],63)
        self.assertEqual(d['typed_agreement']['unique'],64)
        self.assertEqual(d['typed_agreement']['row_indices_per_call'],[[[2*i+1],[2*i+2]] for i in range(32)])
        self.assertEqual(d['reference_outcomes'],{'RESOLVED_PRIOR_SCALAR':283})
        self.assertEqual(d['engineering_type'],'MATCH')
        self.assertEqual(strict['marker_distinct'],0)
        self.assertEqual(strict['ambiguous_fields'],64)

    def test_text_origin_survives_scalar_interning(self):
        for role,n in [(None,0),(0,64),(1,64),(4,32)]:
            with self.subTest(role=role):
                rows=rows64()
                if role is not None:
                    leaf=rows[0][-1][role]
                    leaf.set('fmt',leaf.text);leaf.text=None
                t,legacy=self.examine(rows,engineering='os-log-metadata')
                dec=t['reference_decode']
                self.assertEqual(dec['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
                self.assertEqual(dec['row_flags'].get('ALL_FIVE_TEXT_BACKED',0),64-n)
                self.assertEqual(dec['row_flags'].get('DEPENDS_ON_LEAF_FMT',0),n)
                self.assertEqual(legacy['marker_distinct'],0)

    def test_reference_refusals(self):
        for fault,reason in [('missing','UNRESOLVED_LOCAL'),('forward','FORWARD_OR_UNCLOSED'),
                            ('wrong-tag','WRONG_TAG'),('wrong-role','WRONG_ROLE'),
                            ('mixed','MIXED_REF'),('alias','ALIAS_OR_CYCLE'),
                            ('shadow','SHADOWED_ID'),('invalid-ref','NONCANONICAL_REF'),
                            ('unapproved','UNAPPROVED_PRIOR_SCALAR'),('same-row','UNAPPROVED_PRIOR_SCALAR')]:
            with self.subTest(fault=fault):
                rows=rows64()
                if fault=='missing':ref(rows[1],1,9999)
                if fault=='forward':ref(rows[1],1,99);definition(rows[-1],1,99);rows[-1][-1][1].attrib.pop('ref',None);rows[-1][-1][1].text=TOKEN
                if fault=='wrong-tag':ref(rows[1],1,100)
                if fault=='wrong-role':ref(rows[1],2,1)
                if fault=='mixed':ref(rows[1],1,2).set('fmt',TOKEN)
                if fault=='alias':
                    definition(rows[0],1,2).set('ref','2')
                if fault=='shadow':ET.SubElement(rows[-1][0],'string',id='2').text=TOKEN
                if fault=='invalid-ref':ref(rows[1],1,'02')
                if fault in ('same-row','unapproved'):
                    r=rows[1 if fault=='same-row' else 0]
                    ET.SubElement(r[0],'string',id='99').text='not-private'
                    ref(rows[1],1,99)
                a,_=self.examine(rows)
                d=a['reference_decode']
                self.assertNotEqual(d['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
                self.assertIn(reason,d['reference_outcomes'])
                if fault=='same-row':self.assertIn('PRIOR_CLOSED_SAME_ROW',d['prior_definition_relations'])

    def test_contradiction_and_unapproved_source(self):
        rows=rows64();ref(rows[2],3,100) # call zero referenced by call one
        a,_=self.examine(rows)
        self.assertGreater(a['reference_decode']['contradictory_rows'],0)
        self.assertNotEqual(a['reference_decode']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
        rows=rows64();definition(rows[0],1,2).text=FOREIGN
        a,_=self.examine(rows)
        self.assertIn('CONTRADICTORY_DEFINITION',a['reference_decode']['reference_outcomes'])
        self.assertNotEqual(a['reference_decode']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')

    def test_indirect_extra_and_mixed_text_downgrade(self):
        for fault in ('carrier','token','typed','mixed-text','engineering','noncanonical-id'):
            with self.subTest(fault=fault):
                rows=rows64();engineering='os-log-metadata'
                if fault=='carrier':rows.append(row12(ET.Element('os-log-metadata',ref='900')))
                if fault=='token':
                    c=ET.Element('os-log-metadata')
                    ET.SubElement(c,'string',ref='2');rows.append(row12(c))
                if fault=='typed':
                    r=row12(typed(0,'B'));r[-1].attrib.clear()
                    for role,n in enumerate((1,2,3,100,4)):ref(r,role,n)
                    rows.append(r)
                if fault=='mixed-text':rows[0][-1].text='junk'
                if fault=='engineering':engineering='unrecognized'
                if fault=='noncanonical-id':ET.SubElement(rows[-1][0],'string',id='02')
                a,_=self.examine(rows,engineering=engineering);d=a['reference_decode']
                self.assertNotEqual(d['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
                if fault in ('carrier','token','typed'):self.assertEqual(d['possible_own_indirect_rows'],1)
                if fault=='mixed-text':self.assertIn('CARRIER_MIXED_TEXT',d['row_flags'])
                if fault=='engineering':self.assertEqual(d['engineering_type'],'CONFLICT')
                if fault=='noncanonical-id':self.assertEqual(d['noncanonical_id_occurrences'],1)

    def test_numeric_display_not_authoritative(self):
        for f,expected_status in [('20.480','NUMERIC_FMT_DIFFERS'),('030','NUMERIC_LIKE_FMT_UNRESOLVED'),
                                  ('5','NUMERIC_LITERAL_CONFLICT'),('+30','NUMERIC_LIKE_FMT_UNRESOLVED')]:
            c=ET.Element('uint64',fmt=f);c.text='31'
            value,status=explicit(c)
            self.assertEqual(status,expected_status)
            if status=='NUMERIC_FMT_DIFFERS':self.assertEqual(value,'31')
            else:self.assertIsNone(value)
        c=ET.Element('uint64',fmt='31');self.assertEqual(explicit(c)[1],'NUMERIC_TEXT_INVALID')

    def test_other_file_never_supplies_definitions(self):
        # Exports have separate registries even for identical textual IDs.
        a,_=self.examine(rows64())
        self.assertEqual(a['reference_decode']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
        second=[row12(typed(0,'B',fmt=marker(0,'B')))]
        for role,n in enumerate((1,2,3,100,4)):ref(second[0],role,n)
        a,_=self.examine(second)
        self.assertEqual(a['reference_decode']['reference_outcomes'],{'UNRESOLVED_LOCAL':5})

    def test_optional_failure_does_not_erase_display(self):
        for method in ('start','end','row','schema','finish'):
            with self.subTest(method=method),patch.object(MessageReferences,method,side_effect=RuntimeError(PRIVATE)):
                a,_=self.examine(rows64())
                self.assertEqual(a['display_fmt']['state'],'EXACT_64_DISPLAY_TEXT_ONLY')
                self.assertEqual(a['reference_decode']['state'],'UNAVAILABLE')
        with patch.object(MessageReferences,'start',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.examine(rows64())

    def test_actual_hosted_cli_gate_unchanged(self):
        with tempfile.TemporaryDirectory() as td,redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            root=Path(td).resolve();(root/'compatibility-receipt').mkdir()
            def run(d,j):
                toc,items=construct(d,rows64())
                trace=d/'activity.trace';trace.mkdir();(d/'observer-private').mkdir()
                def census(*a,**kw):
                    for t in items:j.item(t)
                    return dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))
                diag.diagnose(d,trace,dict(capture=TOKEN,producer_pid=11),{},j,
                              census,lambda *a: {},host.write_once,lambda *a:0,host.sha)
            with patch.object(host,'run',side_effect=run),patch.dict(host.os.environ,{'RUNNER_TEMP':str(root)}),patch.object(sys,'argv',['hosted_trace_check.py',str(root)]):
                self.assertEqual(host.main(),2)
            result=json.loads((root/'compatibility-receipt/recorder-summary.json').read_text())
            self.assertEqual(result['reason'],'ROW_LITERAL_GAP')
            self.assertEqual(result['marker_distinct'],0)
            self.assertEqual(result['core_export_rows'],0)
            self.assertEqual(result['placement'],'UNRESOLVED')
            self.assertEqual(result['marker_explanation']['tables'][0]['reference_decode']['state'],
                             'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
