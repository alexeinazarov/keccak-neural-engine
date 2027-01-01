"""Diagnostic-only twelve-column profile, with synthetic—not Apple—payloads."""
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO
import tempfile
import json
import sys
import unittest
from xml.etree import ElementTree as ET
from test_marker_explain import fixture,row,fmt,typed,marker,TOKEN,FOREIGN,PRIVATE,host,diag,explain,verify_instances,xml_bind


def row12(carrier,**kw):
    r=row(carrier,**kw)
    r.remove(r[-1])
    return r


def construct(d,rows,*,layout='12',shift=False):
    schema='os-signpost-arg' if layout=='9args' else 'os-signpost'
    toc,items=fixture(d,schema,rows,shift=shift)
    t=items[1]
    path=d/t['file']
    tree=ET.parse(path);decl=tree.getroot().find('node/schema')
    if layout=='9args':
        decl.remove(decl[-2]) # value shifts to 9, but other mnemonics are not inferred.
        for i in (0,1,2):decl[i][0].text='unknown'
    elif layout!='13':
        decl.remove(decl[-1])
        if layout=='changed':decl[0][0].text=PRIVATE
        if layout=='reordered':decl[0],decl[1]=decl[1],decl[0]
        if layout=='duplicate':ET.SubElement(decl[1],'mnemonic').text='thread'
    tree.write(path)
    t.update(sha256=host.sha(path),bytes=path.stat().st_size)
    return toc,items


def opaque(i,k,tag='os-log-metadata'):
    m=fmt(marker(i,k),tag)
    # This fixture represents only one possible unresolved nested layout.
    ET.SubElement(m,'narrative-text',ref='42')
    ET.SubElement(m,'string',ref='43')
    u=ET.SubElement(m,'opaque-wrapper')
    ET.SubElement(u,'uint64',ref='99')
    return m


class TwelveColumn(unittest.TestCase):
    def examine(self,rows,*,layout='12'):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);toc,items=construct(d,rows,layout=layout)
            verify_instances(toc,items)
            files=xml_bind(d,{'tables':items},require_selector_echo=True,hosted_toc=toc)
            r=explain.explain(d,items,TOKEN,toc,host.sha)
            for x in (TOKEN,FOREIGN,PRIVATE,'opaque-wrapper'):
                self.assertNotIn(x,json.dumps(r))
            return r['tables'][0],diag.screen(d,files,TOKEN)

    def test_schema_diagnostics_do_not_print_unknown_values(self):
        a,_=self.examine([],layout='9args')
        self.assertEqual(a['profile'],'UNRECOGNIZED')
        roles=a['declaration']['declared_roles']
        self.assertEqual(roles[:3],[['OTHER','ABSENT']]*3)
        self.assertEqual(roles[-1],['VALUE','ABSENT'])
        self.assertEqual(len(roles),9)
        b,_=self.examine([],layout='changed')
        self.assertEqual(b['declaration']['declared_roles'][0],['OTHER','ABSENT'])

    def test_exact_display_with_opaque_children(self):
        rows=[row12(opaque(i,k)) for i in range(32) for k in 'BE']
        a,strict=self.examine(rows)
        self.assertEqual(a['profile'],'MESSAGE_12')
        self.assertEqual(a['declaration']['matching_positions'],12)
        self.assertEqual(a['candidates']['rows'],0) # separate from legacy candidates
        b=a['display_fmt']
        self.assertEqual(b['state'],'EXACT_64_DISPLAY_TEXT_ONLY')
        self.assertEqual(b['isolated']['unique'],64)
        self.assertEqual(b['isolated']['per_call'],[[1,1]]*32)
        self.assertEqual(b['isolated']['row_indices_per_call'],[[[2*i+1],[2*i+2]] for i in range(32)])
        self.assertEqual(b['isolated']['duplicates'],0)
        self.assertEqual(b['isolated']['row_indices_omitted'],0)
        for key in ('NESTED_REFERENCE_OPAQUE','NESTED_WRAPPER','NESTED_LAYOUT_UNRECOGNIZED'):
            self.assertEqual(b['row_flags'][key],64,key)
        self.assertEqual(strict['marker_distinct'],0)
        self.assertEqual(strict['ambiguous_fields'],64)

    def test_exact_subset_cannot_hide_extra_occurrences(self):
        rows=[row12(opaque(i,k)) for i in range(32) for k in 'BE']
        a,_=self.examine(rows+[row12(opaque(0,'B','unknown-carrier'))])
        d=a['display_fmt']
        self.assertEqual(d['isolated']['unique'],64)
        self.assertEqual(d['slot']['duplicates'],1)
        self.assertEqual(d['state'],'INCOMPLETE_OR_CONFLICT')
        a,_=self.examine(rows+[row12(fmt(TOKEN))])
        d=a['display_fmt']
        self.assertEqual(d['isolated']['sequence'],'EXPECTED')
        self.assertEqual(d['token_rows_without_canonical_slot'],1)
        self.assertEqual(d['state'],'INCOMPLETE_OR_CONFLICT')

    def test_unknown_tag_and_wrong_width_do_not_promote(self):
        rows=[row12(opaque(0,'B','unknown-carrier')),row(opaque(1,'B')),
              row12(opaque(2,'E'))]
        a,_=self.examine(rows)
        b=a['display_fmt']
        self.assertEqual(b['slot']['rows'],2)
        self.assertEqual(b['isolated']['rows'],1)
        self.assertEqual(b['row_flags']['CANONICAL_FMT_OTHER_TAG'],1)
        self.assertEqual(b['row_flags']['MESSAGE_ROW_WIDTH_MISMATCH'],1)
        short=row12(opaque(3,'B'));short.remove(short[-1])
        a,_=self.examine([short])
        self.assertEqual(a['display_fmt']['row_flags']['MESSAGE_SLOT_MISSING'],1)
        self.assertEqual(a['display_fmt']['slot']['rows'],0)

    def test_missing_wrong_and_duplicate_values(self):
        rows=[row12(ET.Element('os-log-metadata',ref='1')),
              row12(fmt(marker(0,'B').replace(TOKEN,FOREIGN))),
              row12(fmt(marker(0,'B').replace('phase=B','phase=X'))),
              row12(fmt(marker(0,'B').replace('mode=predict','mode=gpu'))),
              row12(fmt(marker(0,'B').replace('call=0','call=32'))),
              row12(fmt(marker(0,'B')+' '+marker(0,'B'))),
              row12(opaque(1,'E')),row12(opaque(0,'B')),row12(opaque(1,'E'))]
        a,_=self.examine(rows);b=a['display_fmt']
        for k in ('MESSAGE_FMT_MISSING','MESSAGE_FMT_WRONG_TOKEN','MESSAGE_FMT_WRONG_PHASE',
                  'MESSAGE_FMT_WRONG_MODE','MESSAGE_FMT_WRONG_CALL','MESSAGE_FMT_REPEATED_SPINE'):
            self.assertEqual(b['row_flags'][k],1,k)
        self.assertEqual(b['isolated']['unique'],2)
        self.assertEqual(b['isolated']['duplicates'],1)
        self.assertEqual(b['isolated']['sequence'],'REORDERED')
        self.assertEqual(b['isolated']['row_indices_per_call'][1][1],[7,9])

    def test_contradictions_are_distinct_from_opaque_children(self):
        c1=typed(3,'B',fmt=marker(4,'E'))
        c2=opaque(5,'B');ET.SubElement(c2,'string').text=marker(5,'B')
        c3=opaque(6,'B');ET.SubElement(c3,'string').text=marker(6,'B').replace(TOKEN,FOREIGN)
        c4=opaque(7,'B');ET.SubElement(c4,'string').text=marker(7,'B').replace('phase=B','phase=X')
        c5=opaque(8,'B');c5.set('ref','4')
        c6=opaque(9,'B')
        rows=[row12(c) for c in (c1,c2,c3,c4,c5)] + [row12(c6,extra=marker(10,'E'))]
        a,_=self.examine(rows);b=a['display_fmt']
        self.assertEqual(b['slot']['rows'],6)
        self.assertEqual(b['isolated']['rows'],0)
        for k in ('TYPED_FRAGMENT_CONTRADICTION','NESTED_REPEATED_SPINE','NESTED_WRONG_TOKEN',
                  'NESTED_WRONG_SPINE','MESSAGE_MIXED_OR_UNKNOWN_ATTRIBUTES','OTHER_COLUMN_CAPTURE_TEXT'):
            self.assertIn(k,b['row_flags'])
        # A partial typed carrier with explicit matching fragments and unresolved refs remains display-only.
        c=typed(1,'B',fmt=marker(1,'B'));c[3].attrib['ref']='8';c[3].text=None
        a,_=self.examine([row12(c)])
        self.assertEqual(a['display_fmt']['isolated']['rows'],1)
        self.assertEqual(a['display_fmt']['row_flags']['TYPED_FRAGMENTS_UNRESOLVED'],1)

    def test_layout_requires_exact_order_and_args9_stays_unknown(self):
        for layout in ('changed','reordered','duplicate','9args'):
            with self.subTest(layout=layout):
                r=row12(opaque(0,'B'))
                if layout=='9args':r=row(fmt(marker(0,'B'),'string'),schema='os-signpost-arg');r.remove(r[8])
                a,_=self.examine([r],layout=layout)
                self.assertEqual(a['profile'],'UNRECOGNIZED')
                self.assertNotIn('display_fmt',a)
        a,_=self.examine([row(typed(0,'B',fmt=marker(0,'B')))],layout='13')
        self.assertEqual(a['profile'],'MESSAGE')
        self.assertEqual(a['candidates']['rows'],1)
        self.assertEqual(a['display_fmt']['isolated']['rows'],1)

    def test_cli_preserves_strict_stop_and_independent_core_rows(self):
        with tempfile.TemporaryDirectory() as td,redirect_stdout(StringIO()):
            root=Path(td).resolve();(root/'compatibility-receipt').mkdir()
            def run(d,j):
                rows=[row12(opaque(i,k)) for i in range(32) for k in 'BE']
                toc,items=construct(d,rows)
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
            self.assertEqual(result['ambiguous_fields'],64)
            self.assertEqual(result['core_export_rows'],0)
            self.assertEqual(result['placement'],'UNRESOLVED')
            report=result['marker_explanation']['tables'][0]['display_fmt']
            self.assertEqual(report['state'],'EXACT_64_DISPLAY_TEXT_ONLY')
            self.assertEqual(report['isolated']['unique'],64)
            self.assertNotIn(TOKEN,json.dumps(result))
