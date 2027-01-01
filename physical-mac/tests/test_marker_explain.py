"""Offline diagnostic regressions: supplied XML and the hosted CLI journal only."""
from pathlib import Path
import tempfile
import json
import sys
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO
from xml.etree import ElementTree as ET
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import hosted_trace_check as host
import telemetry_diag as diag
import marker_explain as explain
from witness_v2 import identities,verify_instances,xml_bind
from hosted_fields import PROFILES

TOKEN='b'*32
FOREIGN='f'*32
PRIVATE='NEVER_PROJECT_THIS'
def marker(i,k):return f'v2 cap={TOKEN} call={i} mode=predict phase={k}'


def fixture(d,schema='os-signpost',rows=None,*,shift=False,malformed=False):
    toc=ET.fromstring(f'<trace-toc><run number="1"><data><table schema="excluded"/><table schema="{schema}"/><table schema="coreml-os-signpost"/></data></run></trace-toc>')
    ET.ElementTree(toc).write(d/'toc.xml')
    ids=identities(toc);items=[]
    for n,name in enumerate(('excluded',schema,'coreml-os-signpost')):
        t=dict(schema=name,run='1',instance=1,matching_tables=1,**ids['1',name,1],status='outside_filter')
        if n:
            path=d/f'table-{n}.xml'
            root=ET.Element('trace-query-result')
            node=ET.SubElement(root,'node',xpath=f'//trace-toc[1]/run[1]/data[1]/table[{n+1 if not shift else n}]')
            declaration=ET.SubElement(node,'schema',name=name)
            for column in PROFILES[name][2].split():
                ET.SubElement(ET.SubElement(declaration,'col'),'mnemonic').text=column
            if malformed and n==1:declaration[0][0].text='some_unknown_'+PRIVATE
            if n==1:node.extend(rows or [])
            ET.ElementTree(root).write(path)
            count=len(node.findall('row'))
            t.update(status='rows' if count else 'empty',rows=count,file=path.name,bytes=path.stat().st_size,
                     export={'exit':0},sha256=host.sha(path),
                     xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{name}"]')
        items.append(t)
    return toc,items


def row(carrier,*,schema='os-signpost',extra=None):
    width=13 if schema=='os-signpost' else 10
    field=12 if width==13 else 10
    r=ET.Element('row')
    for n in range(1,width+1):
        if n==field:r.append(carrier)
        else:
            e=ET.SubElement(r,'string')
            if n==1 and extra:e.text=extra
    return r


def typed(i,k,*,fmt=None):
    carrier=ET.Element('os-log-metadata',{} if fmt is None else {'fmt':fmt})
    for tag,v in [('narrative-text','v2 cap='),('string',TOKEN),('narrative-text',' call='),
                  ('uint64',str(i)),('narrative-text',' mode=predict phase='+k)]:
        ET.SubElement(carrier,tag).text=v
    return carrier


def fmt(value,tag='os-log-metadata'):
    return ET.Element(tag,fmt=value)


class MarkerExplanation(unittest.TestCase):
    def examine(self,rows,*,schema='os-signpost',malformed=False):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);toc,items=fixture(d,schema,rows,malformed=malformed)
            verify_instances(toc,items)
            xml=xml_bind(d,{'tables':items},require_selector_echo=True,hosted_toc=toc)
            result=explain.explain(d,items,TOKEN,toc,host.sha)
            self.assertNotIn(TOKEN,json.dumps(result));self.assertNotIn(FOREIGN,json.dumps(result))
            self.assertNotIn(PRIVATE,json.dumps(result))
            return result['tables'][0],diag.screen(d,xml,TOKEN)

    def test_typed_and_formatted_candidates_never_qualify(self):
        rows=[row(typed(i,k,fmt=marker(i,k)+' '+PRIVATE)) for i in range(32) for k in 'BE']
        result,strict=self.examine(rows)
        self.assertEqual(strict['marker_distinct'],0)
        self.assertEqual(result['candidates']['sequence'],'EXPECTED')
        self.assertEqual(result['candidates']['unique'],64)
        self.assertEqual(result['candidates']['per_call'],[[1,1]]*32)
        for key in ('TOKEN','PREFIX','CARRIER_FMT_TOKEN_WITH_CHILDREN','TRAILING_CONTEXT',
                    'STRICT_WRONG_TAG','STRICT_HAS_CHILDREN','NESTED_TOKEN_IN_CARRIER','TYPED_TEMPLATE_EXACT'):
            self.assertEqual(result['row_flags'][key],64,key)

    def test_whole_field_only_and_fault_categories(self):
        vals=[(marker(0,'B').replace(' call=','  call='),'SEPARATOR_VARIANT'),
              (marker(1,'E')+' '+PRIVATE,'TRAILING_CONTEXT'),
              (marker(1,'B').replace(TOKEN,' '+TOKEN),'PREFIX_NOT_ADJACENT'),
              (marker(1,'B').replace(TOKEN,TOKEN+'a'),'TOKEN_BOUNDARY'),
              (marker(1,'B').replace('call=1','call=32'),'CALL_OUT_OF_RANGE'),
              (marker(1,'B').replace('call=1','call=01'),'CALL_MALFORMED'),
              (marker(1,'B').replace('mode=predict','mode=gpu'),'MODE_OTHER'),
              (marker(1,'B').replace('phase=B','phase=X'),'PHASE_INVALID'),
              (marker(1,'B').replace(' phase=B',''),'PHASE_MISSING'),
              (PRIVATE+' '+marker(1,'B'),'LEADING_CONTEXT'),
              (marker(1,'B').replace(' mode=predict',';mode=predict'),'FIELD_ORDER_OR_SEPARATOR')]
        result,_=self.examine([row(fmt(v)) for v,_ in vals])
        for _,k in vals:self.assertGreater(result['row_flags'].get(k,0),0,k)
        self.assertEqual(result['candidates']['rows'],1)
        self.assertEqual(result['candidates']['missing_candidates'],63)

    def test_duplicate_reordered_and_spoofed(self):
        rows=[row(typed(2,'E')),row(typed(0,'B')),row(typed(2,'E')),
              row(fmt(marker(3,'E'),'message')), # spoof in declared column
              row(fmt(marker(4,'E')),extra=marker(9,'B')), # competing source
              row(fmt(marker(5,'E')),extra=marker(5,'E').replace(TOKEN,FOREIGN)),
              row(fmt(marker(6,'B').replace(TOKEN,FOREIGN)))]
        a,_=self.examine(rows)
        self.assertEqual(a['candidates']['rows'],3)
        self.assertEqual(a['candidates']['unique'],2)
        self.assertEqual(a['candidates']['duplicates'],1)
        self.assertEqual(a['candidates']['sequence'],'REORDERED')
        for k in ('DECLARED_CARRIER_WRONG_TAG','TOKEN_OUTSIDE_CARRIER','FOREIGN_CAPTURE','AMBIGUOUS_SOURCES'):
            self.assertIn(k,a['row_flags'])

    def test_conflicting_fragments_and_layout(self):
        bad=typed(4,'B',fmt=marker(5,'E'))
        ref=typed(6,'B',fmt=marker(6,'B'));ref[1].attrib['ref']='1'
        spoof=typed(7,'B',fmt=marker(7,'B'));spoof[1].text=FOREIGN
        suffix_conflict=typed(8,'B',fmt=marker(9,'E')+' '+PRIVATE)
        a,_=self.examine([row(bad),row(ref),row(spoof),row(suffix_conflict)])
        self.assertEqual(a['candidates']['rows'],0)
        self.assertIn('CONFLICTING_ENDPOINTS',a['row_flags'])
        self.assertIn('TYPED_OPAQUE_OR_CONFLICT',a['row_flags'])
        a,_=self.examine([row(fmt(marker(0,'B'),'string'),schema='os-signpost-arg')],
                         schema='os-signpost-arg',malformed=True)
        self.assertEqual(a['profile'],'UNRECOGNIZED')
        self.assertEqual(a['declaration']['matching_positions'],9)
        self.assertEqual(a['candidates']['rows'],0)

    def test_shifted_and_changed_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);toc,items=fixture(d,rows=[row(typed(0,'B'))],shift=True)
            with self.assertRaises(ValueError):explain.explain(d,items,TOKEN,toc,host.sha)
            toc,items=fixture(d,rows=[row(typed(0,'B'))])
            (d/items[1]['file']).write_text('tampered')
            with self.assertRaises(ValueError):explain.explain(d,items,TOKEN,toc,host.sha)

    def test_hosted_main_emits_only_failed_bound_explanation(self):
        # Actual CLI journal, diagnostic orchestration, bind and strict screen.
        # Prior workload, census result and stream are injected, not run.
        for exact in (False,True):
            with self.subTest(exact=exact),tempfile.TemporaryDirectory() as td,redirect_stdout(StringIO()):
                root=Path(td).resolve();(root/'compatibility-receipt').mkdir()
                def run(d,j):
                    rows=[row(fmt(marker(i,k),'message') if exact else typed(i,k)) for i in range(32) for k in 'BE']
                    toc,items=fixture(d,rows=rows)
                    trace=d/'activity.trace';trace.mkdir()
                    (d/'observer-private').mkdir()
                    def census(*a,**kw):
                        for t in items:j.item(t)
                        return dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))
                    diag.diagnose(d,trace,dict(capture=TOKEN,producer_pid=11),{},j,
                                  census,lambda *a: {},host.write_once,lambda *a:0,host.sha)
                with patch.object(host,'run',side_effect=run),patch.dict(host.os.environ,{'RUNNER_TEMP':str(root)}),patch.object(sys,'argv',['hosted_trace_check.py',str(root)]):
                    self.assertEqual(host.main(),2)
                result=json.loads((root/'compatibility-receipt/recorder-summary.json').read_text())
                self.assertEqual(result['core_export_rows'],0)
                self.assertEqual(result['placement'],'UNRESOLVED')
                self.assertNotIn(TOKEN,json.dumps(result))
                if exact:
                    self.assertEqual(result['reason'],'NO_COREML_ROWS')
                    self.assertEqual(result['marker_distinct'],64)
                    self.assertNotIn('marker_explanation',result)
                else:
                    self.assertEqual(result['reason'],'ROW_LITERAL_GAP')
                    self.assertEqual(result['marker_distinct'],0)
                    self.assertEqual(result['marker_explanation']['tables'][0]['candidates']['unique'],64)
