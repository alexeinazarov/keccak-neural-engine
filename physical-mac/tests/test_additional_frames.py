"""Private-field safe supplemental mapping on synthetic tagged stacks."""
import json
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET
from test_coreml_cpu_samples import c,fixture,sha,PID,ROSTER,CLOCK,PATH


class SideFrames(unittest.TestCase):
    def read_case(self,case='good'):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);idx=fixture(root,fault='wrapped')
            path=root/'table-0.xml';doc=ET.parse(path);rows=doc.getroot()[0].findall('row')
            for i in (0,2,3,4):
                x=rows[i][-1]
                extra=ET.SubElement(x,'PRIVATE_KIND')
                if i==0:extra.set('id','909');extra.text='PRIVATE_VALUE'
                else:extra.set('ref','909')
            child=rows[0][-1]
            if case=='repeated':ET.SubElement(child,'backtrace')
            if case=='sibling-frame':ET.SubElement(child,'frame',name='PRIVATE_MARKER')
            if case=='hidden':
                child[-1].text=None
                ET.SubElement(child[-1],'frame',name='PRIVATE_MARKER')
            if case=='other-process':
                other=ET.SubElement(child,'process')
                ET.SubElement(other,'pid').text='900'
            if case=='no-stack-child':child[0].tag='UNKNOWN'
            if case=='wrong-source':
                col=rows[0][3]
                col.clear();col.tag='frame';col.set('id','805')
                ET.SubElement(col,'binary',name='CoreML',path=PATH)
                child[0][0].clear();child[0][0].set('ref','805')
            if case=='lookalike':
                child[0][0][0].set('path',PATH+'.not-the-framework')
            if case=='swapped':child[0],child[1]=child[1],child[0]
            if case=='too-many':
                for _ in range(17):ET.SubElement(child,'another')
            doc.write(path);idx['tables'][0]['sha256']=sha(path)
            a=c.inspect_cpu_samples(root,idx,{'producer_pid':PID},sha,ROSTER,CLOCK)
            p=a['projections'][0];self.assertEqual(p['state'],'SAMPLE_COUNTS_ONLY')
            self.assertEqual(p['same_pid_coreml_image'],0)
            self.assertEqual(p['same_pid_stack_unresolved'],4)
            self.assertEqual(a['placement'],'UNRESOLVED')
            self.assertNotIn('PRIVATE',json.dumps(p))
            self.assertNotIn(PATH,json.dumps(p))
            return p['additional_frames']

    def test_exact_backtrace_plus_extra_child(self):
        for case in ('good','swapped'):
            q=self.read_case(case)
            self.assertEqual(q['scope'],'NOT_STACK_ATTRIBUTION_OR_DEVICE_EVIDENCE')
            self.assertEqual(q['same_pid_counts']['coreml_path'],2)
            self.assertEqual(q['same_pid_counts']['prediction_selector'],2)
            self.assertEqual(q['raw_windows_with_selector'],2)
            self.assertEqual(q['same_pid_forms']['LITERAL_FRAME_LIST'],4)
            self.assertEqual(q['sibling_tags_all_rows'],{'OTHER':5})

    def test_no_claim_when_ambiguous_or_unbound(self):
        for case in ('repeated','sibling-frame','hidden','no-stack-child','wrong-source',
                     'lookalike','other-process','too-many'):
            with self.subTest(case=case):
                q=self.read_case(case)
                self.assertEqual(q['same_pid_counts'].get('coreml_path',0),0)
                self.assertEqual(q['raw_windows_with_image'],0)

    def test_no_attribution_without_a_clock(self):
        q=c.AdditionalFrames()
        frame=ET.fromstring('<tagged-backtrace><backtrace><frame><binary name="CoreML"/></frame></backtrace><tag/></tagged-backtrace>')
        frame[0][0][0].set('path',PATH)
        q.visit(frame,{},True,None)
        self.assertEqual(q.report()['same_pid_counts']['coreml_path'],1)
        self.assertEqual(q.report()['raw_windows_with_image'],0)
