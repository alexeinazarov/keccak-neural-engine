"""Cross-check hosted CLI, XML and live-log diagnostics with synthetic inputs."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_hosted_completion_frame as frames
import test_marker_explain as markers
import hosted_trace_check as host
import marker_explain as reader
import recorder_notice
import telemetry_diag as td


class JointDiagnosis(unittest.TestCase):
    def test_quoted_and_split_markers_remain_only_candidates(self):
        for quote in ("'",'"'):
            text=markers.marker(1,'E').replace(markers.TOKEN,quote+markers.TOKEN+quote)
            flags,candidate=reader.row_shape(markers.row(markers.typed(1,'E',fmt=text)),('MESSAGE',(12,),13),markers.TOKEN)
            self.assertEqual(candidate,(1,'E'))
            self.assertIn('SEPARATED_EXACT_REMAINDER',flags)
            flags,candidate=reader.row_shape(markers.row(markers.typed(0,'E',fmt=text)),('MESSAGE',(12,),13),markers.TOKEN)
            self.assertIsNone(candidate)
            self.assertIn('CONFLICTING_ENDPOINTS',flags)
            # Quoting alone does not provide typed or canonical evidence.
            flags,candidate=reader.row_shape(markers.row(markers.fmt(text)),('MESSAGE',(12,),13),markers.TOKEN)
            self.assertIsNone(candidate)

    def test_noncontiguous_is_not_a_single_explanation(self):
        for gap,code in [(' ','TOKEN_HORIZONTAL_PADDING'),('\t','TOKEN_HORIZONTAL_PADDING'),
                         ('\u00a0','TOKEN_OTHER_WHITESPACE'),('x','TOKEN_OTHER_SEPARATOR'),
                         ('%@','TOKEN_AFTER_FORMAT_SPECIFIER')]:
            flags=set()
            reader.shape('v2 cap='+gap+markers.TOKEN,markers.TOKEN,flags)
            self.assertIn(code,flags)
            self.assertNotIn('ADJACENT_PREFIX_TOKEN',flags)
        flags=set()
        reader.shape('v2 cap= '+markers.TOKEN+' call=32 mode=predict phase=E',markers.TOKEN,flags)
        self.assertIn('SEPARATED_OTHER_REMAINDER',flags)

    def test_both_channels_replayed_but_neither_grants_a_pass(self):
        for fault in (None,'wrong_pid','reorder','stderr'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp).resolve()
                (root/'compatibility-receipt').mkdir()
                d=root/'trace-calibration-private';d.mkdir()
                trace=d/'activity.trace';trace.mkdir()
                index,receipt=frames.fixture(d,fault=fault)
                rows=[]
                for i in range(32):
                    for be in 'BE':
                        s=markers.marker(i,be).replace(markers.TOKEN,'"'+markers.TOKEN+'"')
                        rows.append(markers.row(markers.typed(i,be,fmt=s)))
                _,items=markers.fixture(d,rows=rows)
                def replay(root,j):
                    def census(*args,**kw):
                        for item in items:j.item(item)
                        return dict(status='enumerated',tables=items,toc_sha256=host.sha(d/'toc.xml'))
                    td.diagnose(d,trace,receipt,index['observer'],j,census,host.files,host.write_once,
                        lambda p,i,r:host.check_stream(p,i,r,progress=j.data),host.sha)
                with patch.object(host,'run',side_effect=replay),patch.dict(host.os.environ,{'RUNNER_TEMP':str(root)}),patch.object(sys,'argv',['hosted_trace_check.py',str(root)]),redirect_stdout(StringIO()):
                    self.assertEqual(host.main(),2)
                path=root/'compatibility-receipt/recorder-summary.json'
                doc=host.read(path);notice=recorder_notice.notice(path)
                self.assertEqual(doc['reason'],'ROW_LITERAL_GAP')
                self.assertEqual(doc['marker_distinct'],0)
                self.assertEqual(doc['core_export_rows'],0)
                self.assertEqual(doc['transport'],'UNRESOLVED')
                self.assertEqual(doc['stream'],'REPLAY_ERROR')
                self.assertIn('marker_distinct=0',notice)
                self.assertIn('candidate_endpoints=64',notice)
                self.assertIn('attribution=UNVERIFIED',notice)
                self.assertIn('separated=64',notice)
                self.assertEqual('diagnostic_body=68_RECHECKED' in notice, fault is None)
                for token in [frames.CAP,frames.BEFORE,frames.AFTER,str(tmp),'PRIVATE']:
                    self.assertNotIn(token,path.read_text()+notice)

    def test_notice_not_a_raw_data_channel(self):
        payload='secret\n::error::unsafe'
        table=dict(ordinal=4,rows=20,profile='MESSAGE',row_flags=dict(TOKEN=3,ADJACENT_PREFIX_TOKEN=payload),candidates=dict(unique=payload))
        d=dict(schema='hosted-recorder/4',scope='HOSTED_W8_CPU',state='STOPPED',phase='ROW_SCREEN',
               reason='ROW_LITERAL_GAP',stream='REPLAY_ERROR',raw_gate=payload,
               marker_explanation=dict(state='STRUCTURAL_ONLY',scope='PER_TABLE_NOT_EVENT_OR_DEVICE',
               tables=[table,dict(table,ordinal=7,row_flags=dict(TOKEN=2))]))
        r=recorder_notice.failure_details(d)
        self.assertEqual(r['message_table'],4)
        self.assertEqual(r['token_rows'],3)
        self.assertNotIn(payload,str(r))
        self.assertNotIn('candidate_endpoints',r)
        self.assertFalse(recorder_notice.failure_details(dict(d,state='DIAGNOSTIC_ONLY')))
