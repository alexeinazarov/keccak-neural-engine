"""Synthetic recorder preflight tests. Do not exercise xctrace or produce a device verdict."""
import sys
import os
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import hosted_trace_check as probe


class TraceCalibration(unittest.TestCase):
    def test_require_coreml(self):
        for bad in ['Core ML Debug','Other','Core ML (missing)']:
            with self.assertRaises(ValueError):probe.choose(bad,'os_signpost','--instrument value')

    def test_exact_options(self):
        base=['--template','Core ML']
        self.assertEqual(probe.choose('Core ML','os_signpost','--instrument <value>'),
                         base+['--instrument','os_signpost'])
        self.assertEqual(probe.choose('Core ML','os_signpost','--instrumentation'),base)
        self.assertEqual(probe.choose('Core ML','my os_signpost','--instrument value'),base)

    def test_literal_transport_and_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);tok='a'*32
            rows=[f'<row><data>v2 cap={tok} call={i} mode=predict phase={phase}</data></row>'
                  for i in range(32) for phase in 'BE']
            f=root/'table-0.xml'
            for events,n,duplicates in [(rows,64,0),(rows[:-1],63,0),(rows+[rows[4]],64,1)]:
                f.write_text('<node>'+''.join(events)+'</node>')
                xml={'table-0.xml':('os-signpost',len(events))}
                r=probe.count_tokens(root,xml,tok)
                self.assertEqual((r['marker_distinct'],r['marker_duplicates']),(n,duplicates))
                self.assertEqual(probe.count_tokens(root,xml,'f'*32)['marker_distinct'],0)
                self.assertEqual(probe.count_tokens(root,{'table-0.xml':('time-profile',1)},tok)['marker_distinct'],0)

    def test_reject_foreign_pid(self):
        import json
        # Isolate our *additional* producer-ID check after the shared replay gate.
        with tempfile.TemporaryDirectory() as d,patch.object(probe,'verify_raw',return_value=True):
            token='1'*32
            sub=Path(d)/'observer-private';sub.mkdir()
            line=dict(subsystem='org.keccak.study',category='Permutation',processID=24,
                      eventMessage=f'v2 cap={token} call=0 mode=predict phase=B')
            (sub/'observer-private.ndjson').write_text(json.dumps(line))
            with self.assertRaisesRegex(ValueError,'observer producer'):
                probe.check_stream(Path(d),{'observer':dict(ready=True,matched=True,alive_after=True,tail_ping=True)},
                                   dict(capture=token,producer_pid=25))

    def test_vm_guard(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(ValueError):probe.runner.require_vm()
