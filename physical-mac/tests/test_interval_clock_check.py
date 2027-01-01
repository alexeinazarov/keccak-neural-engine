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

    def compare_multiple(self,*,fault=None):
        # A standalone 64-row table and a second 138-row projection with
        # independent local ID definitions among unrelated row elements.
        with tempfile.TemporaryDirectory() as td:
            from witness_v2 import identities
            from test_message12 import row12
            from test_marker_explain import fmt
            d=Path(td)
            first=rows64();second=rows64()
            for group in (first,second):
                for i,row in enumerate(group):
                    event=ET.Element('event-time',id=str(1000+i),fmt=PRIVATE)
                    event.text=str(native()[i//2][i%2]);row[0]=event
            if fault=='one-start':
                second[14][0].text=str(int(second[14][0].text)+1)
            if fault in ('second-shift','both-shift'):
                for row in second:row[0].text=str(int(row[0].text)+1000)
                if fault=='both-shift':
                    for row in first:row[0].text=str(int(row[0].text)+1000)
            if fault=='reference':
                second[3][0].attrib.clear();second[3][0].set('ref','1000');second[3][0].text=None
            if fault=='partial':
                second.pop()
            if fault=='duplicate':
                second[63]=second[62]
            toc,items=construct(d,first)
            ET.SubElement(toc.find('run/data'),'table',schema='os-signpost')
            ET.ElementTree(toc).write(d/'toc.xml')
            ids=identities(toc)
            t=items[1];t.update(ids['1','os-signpost',1]);t['matching_tables']=2;t['xpath']+='[1]'
            p=d/t['file'];one=ET.parse(p)
            decl=one.getroot().find('node/schema')
            ET.SubElement(decl[0],'engineering-type').text='event-time'
            ET.SubElement(decl[11],'engineering-type').text='os-log-metadata'
            one.write(p);t.update(sha256=host.sha(p),bytes=p.stat().st_size)
            root=ET.fromstring(ET.tostring(one.getroot()))
            node=root.find('node');node.set('xpath','//trace-toc[1]/run[1]/data[1]/table[4]')
            for old in node.findall('row'):node.remove(old)
            if fault=='type-wrong':node.find('schema')[0].find('engineering-type').text='sample-time'
            # unrelated rows at distinct positions do not affect locator identity.
            for i,r in enumerate(second):
                node.append(row12(fmt('unrelated','sentinel')))
                node.append(r)
            for _ in range(10):node.append(row12(fmt('unrelated','sentinel')))
            other=d/'table-3.xml';ET.ElementTree(root).write(other)
            items.append(dict(schema='os-signpost',run='1',instance=2,matching_tables=2,
                              **ids['1','os-signpost',2],status='rows',rows=len(node.findall('row')),
                              file=other.name,sha256=host.sha(other),bytes=other.stat().st_size,
                              export={'exit':0},xpath=t['xpath'][:-3]+'[2]'))
            idx=dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))
            if fault=='stale':other.write_text(PRIVATE)
            result=clock.compare_intervals(d,idx,dict(capture=TOKEN),host.sha,native())
            for x in (TOKEN,PRIVATE,str(START),'/tmp/'):self.assertNotIn(x,json.dumps(result))
            return result

    def test_all_projections_equal_without_pooling(self):
        r=self.compare_multiple()
        self.assertEqual(r['state'],'RAW_NUMERIC_EQUALITY')
        self.assertTrue(r['all_projections_compared'])
        self.assertEqual(r['projection_count'],2)
        self.assertEqual(r['compared_calls'],32)
        self.assertNotIn('equal_interval_pairs',r)
        self.assertEqual([(t['ordinal'],t['equal_interval_pairs']) for t in r['comparisons_to_native']],[(2,32),(4,32)])
        self.assertEqual([(t['left_ordinal'],t['right_ordinal'],t['equal_interval_pairs'])
                          for t in r['comparisons_between_projections']],[(2,4,32)])

    def test_one_projection_mismatches_and_shared_shift(self):
        for fault,expected in [('one-start',(32,31,31)),('second-shift',(32,0,0)),('both-shift',(0,0,32))]:
            with self.subTest(fault=fault):
                r=self.compare_multiple(fault=fault)
                self.assertEqual(r['state'],'RAW_NUMERIC_MISMATCH')
                self.assertTrue(r['all_projections_compared'])
                a,b=r['comparisons_to_native'];c=r['comparisons_between_projections'][0]
                self.assertEqual((a['equal_interval_pairs'],b['equal_interval_pairs'],c['equal_interval_pairs']),expected)
                if fault=='one-start':self.assertEqual((b['equal_start_values'],b['equal_end_values']),(31,32))

    def test_no_selection_after_projection_failure(self):
        for fault,reason in [('reference','TIME_REFERENCE_UNSUPPORTED'),('type-wrong','TIME_TYPE_UNPROVEN'),
                             ('partial','TYPED_CONFLICT_OR_UNAVAILABLE'),('duplicate','TYPED_CONFLICT_OR_UNAVAILABLE'),
                             ('stale','STALE_DIGEST')]:
            with self.subTest(fault=fault):
                r=self.compare_multiple(fault=fault)
                self.assertEqual(r['state'],'NOT_COMPARABLE')
                self.assertEqual(r['reason'],reason)
                self.assertEqual(r['compared_calls'],0)
                self.assertFalse(r['all_projections_compared'])
                self.assertEqual(r['comparisons_to_native'],[])
                self.assertEqual(r['comparisons_between_projections'],[])
                if fault in ('reference','type-wrong'):
                    self.assertEqual(r['projection_statuses'],[dict(ordinal=2,state='RAW_VALUES_READ'),
                        dict(ordinal=4,state='NOT_COMPARABLE',reason=reason)])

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
