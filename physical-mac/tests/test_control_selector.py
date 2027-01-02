"""Saved-input diagnostic only; synthetic records, no xctrace or model."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

import test_one_transport as original
import telemetry_diag
from witness_v2 import xml_bind

r=original.r


class ControlSelector(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d=self.d=Path(tmp.name)
        helper=original.Transport()
        idx,self.rec=helper.fixture(d)
        rows=list(ET.parse(d/'table-0.xml').getroot())
        # Marker-bearing instance 2 is TOC table 4, not 2. First instance is empty.
        self.idx=helper.tables_fixture(d,idx,[('unselected',None),('os-signpost',[]),
                                             ('not-selected',None),('os-signpost',rows)])
        for t in self.idx['tables'][1::2]:
            path=d/t['file']
            root=ET.Element('trace-query-result')
            node=ET.SubElement(root,'node',xpath=f'//trace-toc[1]/run[1]/data[1]/table[{t["toc_ordinal"]}]')
            ET.SubElement(node,'schema',name=t['schema'])
            node.extend(ET.parse(path).getroot())
            self.write(t,root)
        self.t=self.idx['tables'][3]
        # File order is not TOC order in the recorder.
        self.idx['tables'].reverse()

    def write(self,t,root):
        path=self.d/t['file']
        ET.ElementTree(root).write(path)
        t.update(sha256=r.sha(path),bytes=path.stat().st_size)

    def bind(self):
        return xml_bind(self.d,self.idx,require_selector_echo=True,physical_control=True)

    def test_control_only_and_complete_inventory(self):
        before=r.files(self.d,self.d)
        with self.assertRaisesRegex(ValueError,'foreign or noncanonical'):
            xml_bind(self.d,self.idx,require_selector_echo=True)
        for kw in ({},{'require_selector_echo':True,'hosted_toc':ET.parse(self.d/'toc.xml').getroot()}):
            with self.assertRaises(ValueError):xml_bind(self.d,self.idx,physical_control=True,**kw)
        self.assertEqual(self.bind(),{'table-1.xml':('os-signpost',0),'table-3.xml':('os-signpost',72)})
        self.assertEqual(r.screen_and_retain(self.d,self.idx,self.rec),64)
        screen=r.read(self.d/'private-xml-screen.json')
        self.assertEqual((screen['placement'],screen['binding']),('UNRESOLVED','LITERALS_ONLY'))
        self.assertEqual(screen['distinct_rows'],72)
        self.assertTrue(all(r.sha(self.d/k)==v for k,v in before.items()))
        self.idx['tables'].pop() # unselected, but still mandatory in the full census
        with self.assertRaisesRegex(ValueError,'incomplete TOC'):r.inspect_transport(self.d,self.idx,self.rec)

    def test_only_exact_or_exact_ordinal(self):
        x=self.t['xpath']
        raw=(self.d/self.t['file']).read_bytes()
        p=ET.fromstring(raw)[0].get('xpath')
        for bad in (x.replace('"',"'"),x.replace('=',' = '),p[:-2]+'2]',p[:-2]+'04]',
                    p.replace('run[1]','run[2]'),p.replace('data[1]','data[2]'),
                    p+' ',p+' | //*',p[1:],''):
            with self.subTest(selector=bad):
                root=ET.fromstring(raw);root[0].set('xpath',bad)
                self.write(self.t,root)
                with self.assertRaises(ValueError):self.bind()
        root=ET.fromstring(raw);root[0].set('xpath',x)
        self.write(self.t,root)
        self.assertEqual(r.inspect_transport(self.d,self.idx,self.rec),64)

    def test_fresh_digests_cannot_fix_unbound_structure(self):
        raw=(self.d/self.t['file']).read_bytes()
        for bad in ('wrong','absent','twice','late','missing_echo','bare','sibling','extra',
                    'wrapper','wrapped_row','wrapped_schema','namespace','deep','outside'):
            with self.subTest(fault=bad):
                root=ET.fromstring(raw);node=root[0]
                if bad=='wrong':node[0].set('name','other')
                if bad=='absent':node.remove(node[0])
                if bad=='twice':node.insert(0,node[0])
                if bad=='late':node[0],node[1]=node[1],node[0]
                if bad=='missing_echo':node.attrib.clear()
                if bad=='bare':root=node
                if bad=='sibling':root.append(ET.fromstring(raw)[0])
                if bad=='extra':ET.SubElement(root,'other')
                if bad=='wrapper':root.tag='other'
                if bad in ('wrapped_row','wrapped_schema'):
                    child=node[int(bad=='wrapped_row')]
                    node.remove(child);ET.SubElement(node,'wrapper').append(child)
                if bad=='namespace':node.set('{other}xpath','hidden')
                if bad=='deep':
                    el=node[0]
                    for _ in range(255):el=ET.SubElement(el,'col')
                if bad=='outside':root.append(node[1]);node.remove(node[1])
                self.write(self.t,root)
                with self.assertRaises(ValueError):self.bind()

    def test_toc_scope_and_identity(self):
        path=self.d/'toc.xml'
        raw=path.read_bytes()
        for bad in ('hash','duplicate_data','duplicate_run','second_toc','deep','indirect','namespace','attr'):
            with self.subTest(fault=bad):
                root=ET.fromstring(raw)
                if bad=='hash':root.set('other','changed')
                if bad=='duplicate_data':ET.SubElement(root[0],'data')
                if bad=='duplicate_run':ET.SubElement(root,'run',number='2')
                if bad=='second_toc':ET.SubElement(root,'trace-toc')
                if bad=='deep':
                    el=root
                    for _ in range(256):el=ET.SubElement(el,'extra')
                if bad=='indirect':ET.SubElement(root,'table',schema='other')
                if bad=='namespace':root.set('{other}hidden','1')
                if bad=='attr':root[0][0][3].set('attr','changed')
                ET.ElementTree(root).write(path)
                if bad!='hash':self.idx['toc_sha256']=r.sha(path)
                with self.assertRaises(ValueError):self.bind()

    def test_identity_conflicts_even_on_empty_projection(self):
        t=self.idx['tables'][2]
        for k,bad in [('toc_ordinal',4),('instance',2),('matching_tables',True),('attributes_sha256','e'*64),
                      ('xpath',t['xpath'][:-3]),('rows',False),('sha256','0'*64),('bytes',0),('export',{'exit':False})]:
            with self.subTest(field=k),patch.dict(t,{k:bad}):
                with self.assertRaises(ValueError):self.bind()
        self.idx['tables'].remove(t)
        with self.assertRaisesRegex(ValueError,'incomplete instances'):self.bind()

    def test_empty_xml_edited_during_marker_screen(self):
        screen=telemetry_diag.screen
        def edit(*args,**kw):
            result=screen(*args,**kw)
            with (self.d/'table-1.xml').open('ab') as f:f.write(b' ')
            return result
        with patch.object(telemetry_diag,'screen',side_effect=edit):
            with self.assertRaisesRegex(ValueError,'changed during screen'):
                r.inspect_transport(self.d,self.idx,self.rec)
