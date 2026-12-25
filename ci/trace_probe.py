"""Bounded, opt-in Instruments capture. Public output is a sanitized capability/event summary.

Raw traces are local only (they may include paths, process names or machine IDs).
A trace's presence is not evidence that a specific Core ML op ran on a GPU/ANE.
"""
import argparse
import collections
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

TEMPLATES = ('Core ML', 'Metal System Trace', 'CPU Counters', 'Time Profiler')
SAFE_VALUE = re.compile(r'^(?:[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?:\s*(?:ns|us|µs|ms|s|B|KB|MB|GB|%|W|mW|J|mJ))?|CPU|GPU|ANE|Neural Engine|Apple Neural Engine|MLCPUComputeDevice|MLGPUComputeDevice|MLNeuralEngineComputeDevice)$', re.I)
SAFE_SCHEMA = re.compile(r'^[A-Za-z0-9_.-]{1,120}$')


def execute(args, timeout):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, check=False)
        # Do not publish arbitrary process output. Classify known diagnostic conditions only.
        text = (p.stdout + p.stderr).lower()
        issues = [name for name, tokens in {'permission_denied': ('permission denied', 'not authorized', 'not permitted'),
                  'unsupported': ('not supported', 'unavailable', 'no devices'), 'no_template': ('template not found', 'unknown template'),
                  'developer_tools': ('developer tools access', 'developer mode'), 'recording_failed': ('failed to record', 'recording failed')}.items()
                  if any(t in text for t in tokens)]
        return {'returncode': p.returncode, 'diagnostic_categories': issues}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'unavailable': type(exc).__name__}


def safe_tree_summary(path):
    if path.stat().st_size > 12_000_000:
        return {'status': 'export_exceeds_12MB_summary_limit', 'bytes': path.stat().st_size}
    root = ET.parse(path).getroot()
    count = 0; cells = collections.Counter(); tags = collections.Counter(); numeric_rows = []
    for row in root.iter('row'):
        count += 1
        safe = {}
        for child in row:
            tag = child.tag.rsplit('}', 1)[-1]
            if not SAFE_SCHEMA.fullmatch(tag): continue
            tags[tag] += 1
            # Only known telemetry field names; no arbitrary process/user/path strings.
            if not re.search(r'duration|timestamp|time|device|compute[-_]?unit|weight|power|energy|bytes|cycles|counter', tag, re.I): continue
            val = child.attrib.get('fmt', '') or (child.text or '').strip()
            if SAFE_VALUE.fullmatch(val):
                safe[tag] = val; cells[tag] += 1
        if safe and len(numeric_rows) < 4000:
            numeric_rows.append(safe)
    return {'status': 'summarized', 'rows': count, 'columns_by_tag': dict(tags),
            'allowlisted_cells_by_tag': dict(cells), 'retained_safe_rows': numeric_rows,
            'retained_row_limit': 4000, 'warning': 'Tool-defined trace events; rows and numeric fields are not automatically attributed to an operation or physical device.'}


def probe(output, trace_dir, templates=TEMPLATES, variant_run=None):
    output.mkdir(parents=True, exist_ok=True); trace_dir.mkdir(parents=True, exist_ok=True)
    results = []
    cases=[('B',t) for t in templates]
    if variant_run: cases += [(k,t) for k in ('R','C') for t in ('Core ML','Metal System Trace')]
    for idx, (variant,template) in enumerate(cases):
        trace = trace_dir / f'{idx}.trace'; toc = trace_dir / f'{idx}-toc.xml'
        rec = {'template': template, 'variant':variant,'workload':f'{variant}8 ALL, synthetic fixed seed, distinct from untraced timing samples'}
        rec['record'] = execute(['xcrun', 'xctrace', 'record', '--template', template, '--output', str(trace),
                                 '--time-limit', '15s', '--launch', '--', sys.executable,
                                 str(Path(__file__).with_name('native_probe.py')), '--trace-workload', '--batch', '8', '--policy', 'ALL', '--seconds', '8','--variant',variant] + (['--variant-run',variant_run] if variant_run else []), 45)
        rec['trace_present'] = trace.exists()
        rec['tables'] = []
        if rec['trace_present'] and rec['record'].get('returncode') == 0:
            rec['toc'] = execute(['xcrun','xctrace','export','--input',str(trace),'--toc','--output',str(toc)], 20)
            if toc.exists() and rec['toc'].get('returncode') == 0:
                try:
                    root = ET.parse(toc).getroot(); schemas = sorted({t.attrib.get('schema','') for t in root.iter('table') if SAFE_SCHEMA.fullmatch(t.attrib.get('schema',''))})
                    rec['available_schemas'] = schemas
                    # Bounded exports, only relevant actual trace tables.
                    chosen = [s for s in schemas if re.search(r'coreml|core-ml|metal|gpu|neural|cpu[-_]?counter|time-profile',s,re.I)][:6]
                    for j, schema in enumerate(chosen):
                        xml = trace_dir / f'{idx}-{j}.xml'
                        xpath = f'/trace-toc/run[@number="1"]/data/table[@schema="{schema}"]'
                        status=execute(['xcrun','xctrace','export','--input',str(trace),'--xpath',xpath,'--output',str(xml)],20)
                        row={'schema':schema,'export':status}
                        if xml.exists() and status.get('returncode') == 0:
                            try: row.update(safe_tree_summary(xml))
                            except (OSError, ET.ParseError) as exc: row['error']=type(exc).__name__
                        rec['tables'].append(row)
                except (OSError, ET.ParseError) as exc: rec['toc_parse_error']=type(exc).__name__
        results.append(rec)
        (output/'instruments-summary.json').write_text(json.dumps(results,indent=2)+'\n')
        print(template, rec['record'], 'trace present:',rec['trace_present'],flush=True)
    # No elevated access, and no incidental per-process power inventory is published.
    power=execute(['powermetrics','-i','1000','-n','1','--samplers','cpu_power,gpu_power,ane_power'],10)
    (output/'power-capability.json').write_text(json.dumps({'probe':power,'scope':'Unprivileged capability check only; no workload-attributed Joules or physical device counters. Actual synchronized measurement requires an appropriate physical Mac.'},indent=2)+'\n')


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--local-trace-dir',type=Path);p.add_argument('--variant-run');a=p.parse_args()
    if sys.platform != 'darwin': p.error('Instruments requires macOS')
    if a.local_trace_dir: probe(a.output,a.local_trace_dir,variant_run=a.variant_run)
    else:
        with tempfile.TemporaryDirectory(prefix='keccak-trace-') as t: probe(a.output,Path(t),variant_run=a.variant_run)
