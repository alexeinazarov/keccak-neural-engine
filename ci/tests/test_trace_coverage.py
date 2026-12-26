import json
import tempfile
import unittest
from pathlib import Path
from trace_probe import schema_selection, safe_tree_summary


class TraceCoverageTests(unittest.TestCase):
    def test_priority_and_explicit_omissions(self):
        schemas = ['device-gpu-info','gpu-aps-stream','gpu-counter-info','gpu-counter-value',
                   'gpu-performance-device-state-intervals','gpu-performance-state-info',
                   'gpu-shader-profiler-interval','metal-gpu-intervals',
                   'metal-application-command-buffer-submissions','metal-command-buffer-completed']
        chosen, coverage = schema_selection('Metal System Trace', schemas, limit=3)
        status = {x['schema']:x['status'] for x in coverage}
        self.assertEqual(chosen, ['metal-gpu-intervals','metal-application-command-buffer-submissions','metal-command-buffer-completed'])
        self.assertEqual(status['gpu-aps-stream'],'not_selected_budget')
        self.assertEqual(status['metal-gpu-submission-to-command-buffer-id'],'not_advertised')
        self.assertNotEqual(status['gpu-counter-value'],'exported_empty')

    def test_stream_larger_than_original_limit(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'sample.xml'
            with p.open('w') as f:
                f.write('<root>')
                for i in range(6000):
                    f.write('<row><duration fmt="5 ms"/><device fmt="GPU"/><path>'+('private_'+ 'x'*2100)+'</path></row>')
                f.write('</root>')
            self.assertGreater(p.stat().st_size,12_000_000)
            result=safe_tree_summary(p)
            self.assertEqual(result['rows'],6000)
            self.assertGreater(len(result['retained_safe_rows']),0)
            self.assertLessEqual(len(result['retained_safe_rows']),4000)
            self.assertLessEqual(result['retained_compact_bytes'],result['retained_compact_bytes_limit'])
            self.assertEqual(result['allowlisted_cells_by_tag']['duration'],6000)
            self.assertNotIn('private_',json.dumps(result))

    def test_empty_distinct_from_omitted(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'sample.xml';p.write_text('<root/>')
            self.assertEqual(safe_tree_summary(p)['rows'],0)
            _, coverage=schema_selection('Core ML', [])
            self.assertTrue(all(x['status']=='not_advertised' for x in coverage))


if __name__ == '__main__': unittest.main()
