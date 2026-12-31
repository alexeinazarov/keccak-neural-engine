"""Cross-check synthetic source records; no real trace decoder or Mac required."""
from pathlib import Path
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import sys
import unittest

from shadow_review import compare, DecodedComputation
from verify_panel import check_schedule, preflight

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[2] / 'physical-mac/runtime/mac'))
import witness_v2

TOKEN = 'f' * 32
TARGET = TOKEN, 'test-A', 'fixture', 'test-op-list'


def fixture(device='ANE'):
    calls, marks, work, source = [], [], [], []
    mapping = dict(row='maps#1', program='fixture', ops='test-op-list',
                   basis='observed_partition', members=[0], segment='block', device=device)
    for i in range(32):
        t = (i+1)*10000 + ((i*307) % 819)
        calls.append(dict(iteration=i, enabled=True, token=TOKEN, outer_begin=t-10,
                          start_ns=t, end_ns=t+800, outer_end=t+810))
        marks.append(dict(name='Prediction', mode='predict', iteration=i, process='test-A',
                          token=TOKEN, id=i+1, end_id=i+1, begin=t-5, end=t+805,
                          subsystem='org.keccak.study', category='Permutation',
                          begin_row=f'marks#{2*i+1}', end_row=f'marks#{2*i+2}'))
        work.append(dict(iteration=i, process='test-A', capture=TOKEN, program='fixture',
                         request=f'req-{i}', sign_id=i+1, kind='completed_computation',
                         row=f'events#{i+1}', join_row=f'links#{i+1}', segment='block',
                         start=t+100, end=t+700, device=device))
        source.append(DecodedComputation(*TARGET, i, f'req-{i}', i+1, f'events#{i+1}',
                                         f'links#{i+1}', 'block', device, t+100, t+700,
                                         marks[-1].copy(), deepcopy(mapping),
                                         'completed_computation'))
    doc = dict(schema=witness_v2.VERSION, mode='predict', capture=TOKEN, process='test-A',
               loss='checked_zero', complete_inventory=True, compiled='fixture',
               ops='test-op-list', loss_locators=['loss#1'], marks=marks,
               mapping=[mapping], executions=work)
    files = {'marks': ('os-signpost',64), 'maps': ('fixture-map',1), 'loss': ('data-loss',1),
             'events': ('fixture-computation',32), 'links': ('fixture-link',32)}
    return calls, doc, files, source


class Bindings(unittest.TestCase):
    def test_all_rotations(self):
        calls, doc, files, source = fixture()
        for k in range(32):
            for i, e in enumerate(doc['executions']):
                e['join_row'] = f'links#{1+(i+k)%32}'
            # The existing structural validator cannot detect shifted identities.
            witness_v2.validate(calls, 'predict', doc, files, 1, 'ANE', True)
            result = compare(doc, TARGET, source)
            self.assertEqual(result['bindings'], 'mismatch' if k else 'compared rows agree')
            self.assertEqual(result['placement'], 'UNRESOLVED')

    def test_fallback_without_complete_coverage(self):
        for device in ('CPU', 'GPU'):
            calls, doc, files, source = fixture(device)
            doc['complete_inventory'] = False
            doc['executions'].clear()
            with self.assertRaises(ValueError):
                witness_v2.validate(calls, 'predict', doc, files, 2, 'ANE', True)
            result = compare(doc, TARGET, source[:1])
            self.assertEqual(result['findings'], [(0, device, 'events#1')])
            self.assertEqual(result['placement'], 'UNRESOLVED')
            self.assertEqual(result['bindings'], 'mismatch')
            self.assertFalse(compare(doc, TARGET, [replace(source[0], process='B')])['findings'])

    def test_no_inference_from_claims_or_dispatch(self):
        _, doc, _, source = fixture()
        doc['executions'][0]['device'] = 'CPU'
        self.assertEqual(compare(doc, TARGET)['bindings'], 'no decoder')
        for decoded in (None, [], source):
            self.assertFalse(compare(doc, TARGET, decoded)['findings'])
        dispatch = replace(source[0], device='CPU', kind='host_dispatch')
        self.assertFalse(compare(doc, TARGET, [dispatch])['findings'])
        for row in ('CPU', dict(kind='host_dispatch', device='CPU')):
            with self.assertRaises(ValueError):
                compare(doc, TARGET, [row])

    def test_identity(self):
        _, doc, _, source = fixture()
        for key, value in dict(row='events#2', sign_id=True, request='new', process='other',
                               capture='a'*32, program='other', kind='host_dispatch').items():
            changed = deepcopy(doc)
            changed['executions'][0][key] = value
            self.assertEqual(compare(changed, TARGET, source)['bindings'], 'mismatch')

    def test_physical_schedule(self):
        plan = preflight(ROOT)
        check_schedule(ROOT, json.loads(json.dumps(plan)))
        self.assertFalse(plan['authorized'])
        self.assertEqual(len(plan['models']), 10)
        self.assertEqual(len(plan['batches']), 64)
        raw = (ROOT/'panel.x').read_bytes()
        for j, row in enumerate(plan['batches']):
            self.assertEqual(row['input'], hashlib.sha256(raw[6400*j:6400*(j+1)]).hexdigest())
        for key, field, value in [('models','batch',8), ('models','label','V32'),
                                  ('models','model_sha256','foreign'), ('batches','call',False),
                                  ('batches','expected',plan['batches'][1]['expected'])]:
            bad = deepcopy(plan)
            bad[key][0][field] = value
            with self.assertRaises(ValueError):
                check_schedule(ROOT, bad)
