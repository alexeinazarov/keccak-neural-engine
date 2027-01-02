"""Aggregate consistency only. The XML is synthetic and the binding a test double."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_marker_calibration import inputs, mc, ROOT
from test_projection_metadata import good, fixture


class MarkerContradictions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Real display + reference resolution for both supported widths.
        with tempfile.TemporaryDirectory() as td:
            _,explanation=fixture(Path(td),good(13,0,1),good(12,74,2))
        strict,dual=inputs()
        strict['marker_explanation']=explanation
        cls.good=(strict,dual)

    def test_existing_receipts_and_unrelated_extensions(self):
        for strict,dual in (inputs(),deepcopy(self.good)):
            for table in strict['marker_explanation']['tables']:
                table['reference_decode']['typed_agreement']['future_counter']=3
                if 'declaration' in table:
                    table['declaration']['declared_roles'][8][1]='OTHER'
            self.assertEqual(mc.evaluate(strict,dual)['state'],'REPLAY_CONSISTENT_STRUCTURED_MARKERS')
            self.assertEqual(mc.evaluate(strict,dual,live_binding='RECHECKED')['state'],
                             'MATCHED_STRUCTURED_MARKERS_ONLY')

    def test_incompatible_redundant_claims(self):
        for i,change in enumerate((
            lambda t,a:a.update(duplicates=1,unique=63,missing_candidates=1,complete_call_pairs=31),
            lambda t,a:a.update(begins=33,ends=31),
            lambda t,a:a.update(row_indices_omitted=0.0),
            lambda t,a:t['reference_decode'].update(shadowed_id_occurrences=False),
            lambda t,a:t['display_fmt']['isolated']['row_indices_per_call'][1].reverse(),
            lambda t,a:t['display_fmt']['slot'].update(sequence='REORDERED'),
            lambda t,a:t['display_fmt'].update(token_rows_without_canonical_slot=1),
            lambda t,a:t['display_fmt'].update(state='INCOMPLETE_OR_CONFLICT'),
            lambda t,a:t['declaration']['declared_roles'][2].__setitem__(1,'STRING'),
            lambda t,a:t['declaration']['declared_roles'][11].__setitem__(1,'OTHER'),
        )):
            with self.subTest(case=i):
                strict,dual=deepcopy(self.good)
                table=strict['marker_explanation']['tables'][i%2]
                change(table,table['reference_decode']['typed_agreement'])
                for binding in ('REPLAY_ONLY','RECHECKED'):
                    result=mc.evaluate(strict,dual,live_binding=binding)
                    self.assertEqual(result['state'],'UNRESOLVED')
                    self.assertEqual(result['first_unfulfilled_marker_requirement'],'TYPED_MESSAGE_ROSTER')

    def test_cli_rejects_reordered_display_without_conflating_candidate_counts(self):
        strict,dual=deepcopy(self.good)
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            (d/'dual-path-diagnostics.json').write_text(json.dumps(dual))
            for expected in (0,2):
                (d/'recorder-summary.json').write_text(json.dumps(strict))
                p=subprocess.run([sys.executable,'-IB',str(ROOT/'marker_calibration.py'),'--replay',td],
                                 capture_output=True,text=True,timeout=20)
                self.assertEqual(p.returncode,expected,p.stderr)
                result=json.loads(p.stdout)
                self.assertEqual(result['state'],'UNRESOLVED' if expected else 'REPLAY_CONSISTENT_STRUCTURED_MARKERS')
                self.assertEqual(result['private_binding'],'REPLAY_ONLY')
                strict['marker_explanation']['tables'][1]['display_fmt']['slot']['row_indices_per_call'][1].reverse()
