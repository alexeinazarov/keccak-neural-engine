"""Cross-check raw trace numeric intervals; no real trace, tools or clock fit."""
from pathlib import Path
import tempfile,json,unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET
from test_message_refs import rows64
from test_message12 import construct
from test_marker_explain import host,TOKEN,PRIVATE
import interval_clock_check as clock

START=982_345_671_943
def native():
    return {i:(START+i*100,START+i*100+10) for i in range(32)}


class IntervalClock(unittest.TestCase):
    def compare(self,*,fault=None,roster=None):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);rows=rows64()
            r=native() if roster is None else roster
            for i,row in enumerate(rows):
                event=ET.Element('event-time',id=str(1000+i),fmt=PRIVATE)
                event.text=str(native()[i//2][i%2])
                row[0]=event
            if fault=='reference':
                rows[3][0].attrib.clear();rows[3][0].set('ref','1000');rows[3][0].text=None
            if fault=='tag':rows[3][0].tag='sample-time'
            if fault=='missing-raw':rows[3][0].text=None
            if fault=='leading-zero':rows[3][0].text='0'+rows[3][0].text
            if fault=='text-overflow':rows[3][0].text=str(2**64)
            if fault=='invalid-order':rows[3][0].text=rows[2][0].text
            if fault=='shape':rows[3][0].append(ET.Element('nested'))
            toc,items=construct(d,rows)
            p=d/items[1]['file'];tree=ET.parse(p)
            decl=tree.getroot().find('node/schema')
            if fault!='type-absent':
                ET.SubElement(decl[0],'engineering-type').text='sample-time' if fault=='type-wrong' else 'event-time'
            ET.SubElement(decl[11],'engineering-type').text='os-log-metadata'
            tree.write(p)
            items[1].update(sha256=host.sha(p),bytes=p.stat().st_size)
            idx=dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))
            if fault=='stale':p.write_text('STALE '+PRIVATE)
            if fault=='stale-toc':(d/'toc.xml').write_text('STALE '+PRIVATE)
            if fault=='malformed':
                p.write_text('<trace-query-result><node xpath="//trace-toc[1]/run[1]/data[1]/table[2]">')
                items[1]['sha256']=host.sha(p)
            if fault=='multirun':
                tree=ET.parse(d/'toc.xml');ET.SubElement(tree.getroot(),'run',number='2');tree.write(d/'toc.xml')
                idx['toc_sha256']=host.sha(d/'toc.xml')
            if fault=='duplicate-roster':
                real=clock.explain
                def double(*a):
                    result=real(*a)
                    result['tables'].append(result['tables'][0])
                    return result
                with patch.object(clock,'explain',side_effect=double):
                    result=clock.compare_intervals(d,idx,dict(capture=TOKEN),host.sha,r)
            else:result=clock.compare_intervals(d,idx,dict(capture=TOKEN),host.sha,r)
            raw=json.dumps(result)
            for x in (TOKEN,PRIVATE,str(START),'/tmp/'):self.assertNotIn(x,raw)
            self.assertEqual(result['placement'],'UNRESOLVED')
            self.assertEqual(result['unit_equivalence'],'NOT_ESTABLISHED')
            self.assertEqual(result['epoch_equivalence'],'NOT_ESTABLISHED')
            return result

    def test_equal_and_differential_mismatch(self):
        a=self.compare()
        self.assertEqual(a['state'],'RAW_NUMERIC_EQUALITY')
        self.assertEqual((a['equal_start_values'],a['equal_end_values'],a['equal_interval_pairs']),(32,32,32))
        n=native();a,b=n[7];n[7]=(a+1,b);a,b=n[10];n[10]=(a,b+1)
        result=self.compare(roster=n)
        self.assertEqual(result['state'],'RAW_NUMERIC_MISMATCH')
        self.assertEqual((result['equal_start_values'],result['equal_end_values'],result['equal_interval_pairs']),(31,31,30))
        shifted={i:(a+100,b+100) for i,(a,b) in native().items()}
        a=self.compare(roster=shifted)
        self.assertEqual(a['mismatched_interval_pairs'],32)
        self.assertEqual(a['equal_start_values'],0)

    def test_reject_raw_and_binding_faults(self):
        cases={'reference':'TIME_REFERENCE_UNSUPPORTED','tag':'TIME_TAG_UNSUPPORTED',
               'missing-raw':'TIME_TEXT_INVALID','leading-zero':'TIME_TEXT_INVALID',
               'text-overflow':'TIME_TEXT_INVALID','invalid-order':'TIME_ORDER_INVALID',
               'shape':'TIME_SHAPE_UNSUPPORTED','type-absent':'TIME_TYPE_UNPROVEN','type-wrong':'TIME_TYPE_UNPROVEN',
               'stale':'STALE_DIGEST','stale-toc':'STALE_DIGEST','malformed':'XML_MALFORMED',
               'multirun':'SINGLE_RUN_UNPROVEN','duplicate-roster':'TYPED_CONFLICT_OR_UNAVAILABLE'}
        for fault,reason in cases.items():
            with self.subTest(fault=fault):
                a=self.compare(fault=fault)
                self.assertEqual(a['state'],'NOT_COMPARABLE')
                self.assertEqual(a['reason'],reason)
                self.assertEqual(a['compared_calls'],0)
                self.assertNotIn('equal_interval_pairs',a)

    def test_reject_native_roster(self):
        n=native();n[1]=n[0]
        self.assertEqual(self.compare(roster=n)['reason'],'NATIVE_ORDER_INVALID')
        n=native();n[1]=(True,100)
        self.assertEqual(self.compare(roster=n)['reason'],'NATIVE_ROSTER_INVALID')
        n=native();n.pop(1)
        self.assertEqual(self.compare(roster=n)['reason'],'NATIVE_ROSTER_INVALID')
        self.assertEqual(self.compare(roster={})['reason'],'NATIVE_ROSTER_MISSING')
        e=ET.Element('event-time',id='01');e.text='123'
        with self.assertRaisesRegex(clock.NotComparable,'TIME_ID_UNSUPPORTED'):clock.raw_time(e)
