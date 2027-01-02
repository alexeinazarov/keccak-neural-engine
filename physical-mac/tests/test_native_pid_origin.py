"""Synthetic native XML through both hosted joins; xctrace export is a fixture."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree as ET

from test_native_interval_join import fixture, inspect, layout49, column, PID, RECEIPT, sha
import builtin_interval_check as builtin


def source(role, alias, *, foreign=False):
    """First definition in role; consume it in the direct (or thread) field."""
    def edit(x):
        decl=x.find('./node/schema')
        in_thread=role in ('thread','start-thread','end-thread') or alias=='thread'
        column(decl,role,'thread' if in_thread else 'process')
        if role!='process':
            column(decl,'thread' if alias=='thread' else 'process','thread' if alias=='thread' else 'process')
        for i,row in enumerate(x.findall('./node/row')):
            parent=ET.SubElement(row,'thread',id='50') if in_thread and not i else row
            if not i:
                proc=ET.SubElement(parent,'process',id='51')
                ET.SubElement(proc,'pid',id='52').text='1' if foreign else str(PID)
            elif in_thread:
                ET.SubElement(row,'thread',ref='50')
            else:
                ET.SubElement(row,'process',ref='51')
            if role=='process':
                continue
            if alias=='thread':
                ET.SubElement(row,'thread',ref='50')
            elif alias=='process':
                ET.SubElement(row,'process',ref='51')
            elif alias=='pid':
                ET.SubElement(ET.SubElement(row,'process'),'pid',ref='52')
    return edit


class NativePidOrigin(unittest.TestCase):
    def examine(self,change):
        with TemporaryDirectory() as td:
            d=Path(td)
            idx,dual,stamp=fixture(d,builtin_change=layout49,point_change=None,native_change=change)
            view=builtin.inspect_builtin_intervals(d,idx,RECEIPT,sha,dual.native_audit_proof or dual.native_proof)
            join=inspect(d,idx,dual,stamp)
            return dual.data['native'],view['native'],join,dual.native_proof

    def test_supplemental_or_unknown_source_cannot_establish_primary_pid(self):
        for role in ('start-process','end-process','other-process'):
            for alias in ('process','pid'):
                with self.subTest(role=role,alias=alias):
                    native,view,join,proof=self.examine(source(role,alias))
                    self.assertEqual(native['state'],'LAYOUT_UNRECOGNIZED')
                    self.assertEqual(native['pid_bound'],0)
                    self.assertEqual(view['direct_pid_match_rows'],0)
                    self.assertEqual((join['state'],proof),('UNAVAILABLE',{}))

    def test_foreign_is_distinct_from_unresolved(self):
        for bad,state in ((True,'FOREIGN_OR_CONFLICT'),(False,'LAYOUT_UNRECOGNIZED')):
            for alias in ('thread','process','pid'):
                with self.subTest(alias=alias,foreign=bad):
                    native,_,join,proof=self.examine(source('opaque',alias,foreign=bad))
                    self.assertEqual((native['state'],native['pid_bound']),(state,0))
                    self.assertEqual((join['state'],proof),('UNAVAILABLE',{}))

    def test_primary_definitions_still_bind(self):
        for role,alias in (('process','process'),('thread','process'),('thread','pid'),
                           ('start-thread','process'),('end-thread','pid')):
            with self.subTest(role=role,alias=alias):
                native,view,join,proof=self.examine(source(role,alias))
                self.assertEqual((native['state'],native['pid_bound']),('DIAGNOSTIC_MATCHED',32))
                self.assertEqual(view['direct_pid_match_rows'],32)
                self.assertTrue(proof)
                self.assertEqual(join['state'],'DESCRIPTIVE_ONLY')

    def test_no_direct_field_stays_unbound(self):
        def supplementary(x):
            column(x.find('./node/schema'),'end-process','process')
            for r in x.findall('./node/row'):
                ET.SubElement(ET.SubElement(r,'process'),'pid').text=str(PID)
        for change in (None,supplementary):
            native,view,join,proof=self.examine(change)
            self.assertEqual((native['state'],native['pid_bound']),('UNBOUND_PROCESS',0))
            self.assertEqual(view['direct_pid_match_rows'],0)
            self.assertTrue(proof)
            self.assertEqual(join['state'],'DESCRIPTIVE_ONLY')
