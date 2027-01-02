"""Synthetic XML through both marker readers, hosted exit and the CI notice CLI.

The OS capture, device, timing, metadata and private binding are test doubles.
"""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from test_hosted_completion_frame import fixture as observer_fixture
from test_marker_calibration import inputs, ROOT, host, dp
from test_marker_explain import TOKEN, PRIVATE, marker, typed, explain, diag
from test_message12 import construct
from test_message_refs import rows64
from test_projection_identity import TYPES
import marker_calibration as mc
import recorder_notice


def exports(d,padded,fault):
    # Reuse the declared message + empty Activity fixture. Replace the first
    # (excluded) slot with a second, separately bound message projection.
    rows=rows64()
    if padded:
        for i,row in enumerate(rows):
            row[11].set('fmt',marker(i//2,'BE'[i%2]).replace('cap=','cap= '))
            ET.SubElement(row,'sentinel')
    toc,items=construct(d,rows,layout='13' if padded else '12')
    toc.find('run/data/table').set('schema','os-signpost')
    ET.ElementTree(toc).write(d/'toc.xml')
    ids=dp.identities(toc)
    items[0]=dict(items[1],file='table-0.xml')
    template=ET.parse(d/items[1]['file'])
    for i,item in enumerate(items[:2],1):
        tree=deepcopy(template)
        node=tree.find('node')
        node.set('xpath',f'//trace-toc[1]/run[1]/data[1]/table[{i}]')
        for column,kind in zip(node.find('schema'),TYPES):
            ET.SubElement(column,'engineering-type').text=kind
        if i==2:
            last=node.findall('row')[-1]
            if fault=='missing':node.remove(last)
            if fault=='duplicate':node.append(deepcopy(last))
            if fault=='malformed':last[11][3].set('ref','99999')
            if fault=='mixed_display':last[11].set('fmt',marker(31,'E'))
            if fault=='mixed_flat':ET.SubElement(last,'message').text=marker(31,'E')
            if fault=='different_split':last[11]=typed(31,'E',fmt=marker(31,'E'))
            if fault=='injection':last[11].set('fmt',PRIVATE+'\n::error::unsafe')
        path=d/item['file'];tree.write(path)
        item.update(ids['1','os-signpost',i],instance=i,matching_tables=2,xpath=item['xpath']+f'[{i}]',
                    rows=len(node.findall('row')),sha256=host.sha(path),bytes=path.stat().st_size)
    for t in items:t['tool_state']='ok'
    return dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))


class MarkerNotice(unittest.TestCase):
    def run_case(self,padded=False,fault=None):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            folder=root/'compatibility-receipt';folder.mkdir()
            d=root/'trace-calibration-private';d.mkdir()
            trace=d/'activity.trace';trace.mkdir()
            index=exports(d,padded,fault)
            obs,receipt=observer_fixture(d,b'{"finished":1,"count":68}\n')
            def replay(root,j):
                j.data.update(record_attempts=1,record_result='ok',exact_cpu_calls=32,
                              pre_ping=True,post_ping=True,pre_ping_result='observed',post_ping_result='observed',
                              receipt_present=True,trace_present=True,toc_result='ok',instances=3)
                for phase in ('VERIFY_OUTPUTS','CLOCK_ANCHORS','RECEIPT'):j.mark(phase)
                def census(*args,**kwargs):
                    for t in index['tables']:j.item(t)
                    return index
                try:
                    diag.diagnose(d,trace,receipt,obs['observer'],j,census,host.files,host.write_once,
                        lambda p,i,r:host.check_stream(p,i,r,progress=j.data),host.sha)
                finally:
                    _,dual=inputs()
                    dual['typed'],_=dp.typed_lane(d,index,receipt,host.sha,explain.explain)
                    j.marker_dual=dual;j.marker_binding='RECHECKED'
                    if fault=='bad_counts':
                        j.data['marker_explanation']['tables'][1]['reference_decode']['row_flags']['DIRECT_TYPED_AGREES']=True
                    host.write_once(folder/'dual-path-diagnostics.json',dual)
            with patch.dict(host.os.environ,{'RUNNER_TEMP':str(root)}),patch.object(host,'run',side_effect=replay),\
                 patch.object(sys,'argv',['hosted_trace_check.py',str(root)]),redirect_stdout(StringIO()),redirect_stderr(StringIO()):
                self.assertEqual(host.main(),2)
            path=folder/'recorder-summary.json'
            self.assertEqual(host.read(path)['reason'],'ROW_LITERAL_GAP')
            if fault=='replaced':
                # The first read and the marker receipt recheck both see valid
                # JSON, but not the same bytes. Do not mix their counts.
                original=path.read_bytes()
                path.write_bytes(original+b' ')
                check=mc.check_receipt
                def replace(folder):
                    path.write_bytes(original)
                    return check(folder)
                with patch.object(mc,'check_receipt',side_effect=replace):
                    return recorder_notice.notice(path)
            if fault=='stale':path.write_bytes(path.read_bytes()+b' ')
            if fault=='no_receipt':(folder/'marker-calibration.json').unlink()
            notice=subprocess.check_output([sys.executable,'-IB',str(ROOT/'recorder_notice.py'),str(path)],text=True)
            self.assertIn('reason=ROW_LITERAL_GAP',notice)
            self.assertIn('marker_distinct_scope=FLAT_LEAF_ONLY',notice)
            for private in (PRIVATE,TOKEN,'::error::',str(root)):self.assertNotIn(private,notice)
            return notice

    def test_scoped_counts_never_pool_views_or_change_strict_exit(self):
        for padded in (False,True):
            with self.subTest(padded=padded):
                out=self.run_case(padded)
                self.assertIn('marker_distinct=0',out)
                self.assertIn('typed=1 ',out)
                self.assertIn('typed_scope=DIRECT_TEMPLATE_ONLY',out)
                self.assertIn('marker_projections=2 marker_roster=64',out)
                self.assertIn('literal_gap_shape=NESTED_'+('PADDED' if padded else 'CANONICAL')+'_FMT',out)
                self.assertIn('typed_direct_per_view=1 typed_via_refs_per_view=63',out)
                self.assertIn('marker_roster_scope=PER_VIEW_NOT_ADDITIVE',out)
                if padded:self.assertIn('candidate_scope=BEFORE_REFERENCE_RESOLUTION',out)

    def test_no_reconciliation_from_one_good_view_or_stale_receipt(self):
        for fault in ('missing','duplicate','malformed','mixed_display','mixed_flat','injection',
                      'bad_counts','different_split','stale','no_receipt','replaced'):
            with self.subTest(fault=fault):
                out=self.run_case(fault=='mixed_display',fault)
                self.assertNotIn('literal_gap_shape=',out)
                self.assertNotIn('typed_via_refs_per_view=',out)
                if fault in ('bad_counts','different_split'):
                    # Inconsistent optional counters suppress only the breakdown.
                    self.assertIn('marker_calibration=MATCHED_STRUCTURED_MARKERS_ONLY',out)
                elif fault in ('stale','no_receipt','replaced'):
                    self.assertNotIn('marker_calibration=',out)
                else:
                    self.assertIn('marker_next=TYPED_MESSAGE_ROSTER',out)
