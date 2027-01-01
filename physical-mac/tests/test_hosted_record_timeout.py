"""Actual hosted CLI launches one synthetic recorder command; no native tools."""
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from pathlib import Path
import json
import sys
import tempfile
import types
import unittest
from unittest.mock import patch,Mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import hosted_trace_check as host
import stream_v2


class RecordTimeout(unittest.TestCase):
    def test_parent_deadline_and_unchanged_trace_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve()
            (t/'compatibility-receipt').mkdir()
            kit=t/'keccak-mac-kit';(kit/'bin').mkdir(parents=True);(kit/'mac').mkdir()
            src=t/'smoke-result/01-W8-CPU_ONLY';src.mkdir(parents=True)
            (src/'probe').write_bytes(b'synthetic')
            (kit/'bin/probe').write_bytes(b'synthetic')
            (kit/'mac/Probe.swift').write_bytes((ROOT/'runtime/mac/Probe.swift').read_bytes())
            commit='synthetic'
            host.write_once(kit/'BUILD.json',dict(source_commit=commit,
                             binary_sha256=host.sha(src/'probe'),packages={'W8':'fixture'}))
            calls=[];out=StringIO();log=StringIO()
            def invoke(args,path,seconds):
                # Exact production callback is reached once; a timeout must
                # still stop strict recording without exporting or retrying.
                self.assertIn('tool deadline 150 s',log.getvalue())
                calls.append((args,seconds))
                return dict(exit=None,reason='timeout',elapsed=150)
            def observe(probe,mode,once,obsdir,calls,ping_attempts):
                self.assertEqual(ping_attempts,1)
                return once(),dict(ready=True,tail_ping=False)
            census=Mock(side_effect=AssertionError('unexpected export'))
            modules={
                'verify_bundle':types.SimpleNamespace(verify=lambda _:None),
                'report':types.SimpleNamespace(binding=lambda _:(dict(label='W8',policy='CPU_ONLY',package_sha256='fixture'),'fixture'),
                    check_calls=lambda *args:[]),
                'record':types.SimpleNamespace(invoke=invoke,census=census,summarize=lambda _:None),
            }
            with patch.dict(sys.modules,modules),patch.dict(host.os.environ,{'RUNNER_TEMP':str(t),'GITHUB_SHA':commit}), \
                 patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),patch.object(sys,'path',list(sys.path)), \
                 patch.object(host.platform,'system',return_value='Darwin'),patch.object(host.platform,'machine',return_value='arm64'), \
                 patch.object(host.os,'geteuid',return_value=501),patch.object(host.runner,'require_vm'), \
                 patch.object(host.sp,'check_output',side_effect=['Core ML\n','OS Signpost\n','--instrument\n']), \
                 patch.object(stream_v2,'run',side_effect=observe),redirect_stdout(out),redirect_stderr(log):
                self.assertEqual(host.main(),2)
            self.assertEqual(len(calls),1)
            args,seconds=calls[0]
            self.assertEqual(seconds,150)
            self.assertEqual(args[:7],['/usr/bin/xcrun','xctrace','record','--template','Core ML','--instrument','OS Signpost'])
            self.assertEqual(args[args.index('--time-limit')+1],'45s')
            self.assertEqual(args[-2:],['trace','32'])
            self.assertEqual(args[args.index('--launch')+1:args.index('--launch')+4],['--',str(src/'probe'),'predict'])
            census.assert_not_called()
            receipt=host.read(t/'compatibility-receipt/recorder-summary.json')
            self.assertEqual(receipt['record_attempts'],1)
            self.assertEqual(receipt['record_ms'],150000)
            self.assertEqual(receipt['reason'],'TIMEOUT')
            self.assertEqual(json.loads(out.getvalue())['state'],'STOPPED')
