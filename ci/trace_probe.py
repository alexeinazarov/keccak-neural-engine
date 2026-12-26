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
import time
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


# Schema selection is by scientific question, not alphabetical position. An
# omitted table remains unknown even if another exported table has zero rows.
TRACE_PRIORITIES = {
    'Core ML': ('coreml-os-signpost', 'metal-gpu-intervals', 'metal-application-command-buffer-submissions',
                'metal-gpu-submission-to-command-buffer-id', 'metal-command-buffer-completed',
                'gpu-counter-value', 'gpu-performance-device-state-intervals', 'device-gpu-info'),
    'Metal System Trace': ('metal-gpu-intervals', 'metal-application-command-buffer-submissions',
                           'metal-gpu-submission-to-command-buffer-id', 'metal-command-buffer-completed',
                           'metal-driver-intervals', 'metal-gpu-counter-intervals',
                           'gpu-performance-device-state-intervals', 'device-gpu-info'),
    'CPU Counters': ('cpu-counter-value', 'cpu-counter-info', 'time-profile'),
    'Time Profiler': ('time-profile',),
}
RELEVANT_SCHEMA = re.compile(r'coreml|core-ml|metal|gpu|neural|cpu[-_]?counter|time-profile|signpost', re.I)
SUMMARY_LIMIT_BYTES = 64_000_000
ROW_LIMIT = 4000
RETAINED_BYTES_LIMIT = 32_768


def schema_selection(template, schemas, limit=8):
    wanted = TRACE_PRIORITIES.get(template, ())
    relevant = sorted({s for s in schemas if SAFE_SCHEMA.fullmatch(s) and RELEVANT_SCHEMA.search(s)})
    order = [s for s in wanted if s in relevant]
    # Prefer activity/interval/counter schemas to metadata for non-exact names.
    remaining = [s for s in relevant if s not in order]
    order += sorted(remaining, key=lambda s: (not bool(re.search(r'interval|submission|signpost|counter-value|time-profile', s, re.I)), s))
    selected = order[:limit]
    coverage = [{'schema':s,'status': 'pending_export' if s in selected else 'not_selected_budget'} for s in relevant]
    coverage += [{'schema':s,'status':'not_advertised'} for s in wanted if s not in relevant]
    return selected, coverage


def safe_tree_summary(path):
    size = path.stat().st_size
    if size > SUMMARY_LIMIT_BYTES:
        return {'status': 'export_exceeds_summary_limit', 'bytes': size, 'summary_limit_bytes': SUMMARY_LIMIT_BYTES}
    count = 0; cells = collections.Counter(); tags = collections.Counter(); numeric_rows = []; retained_bytes = 0
    stack = []; row_depth = 0
    # Streaming parser: never retain the full XML or arbitrary field values.
    for event, elem in ET.iterparse(path, events=('start','end')):
        tag = elem.tag.rsplit('}',1)[-1]
        if event == 'start':
            stack.append(elem)
            if tag == 'row': row_depth += 1
            continue
        if tag == 'row':
            count += 1; safe = {}
            for child in elem:
                field = child.tag.rsplit('}', 1)[-1]
                if not SAFE_SCHEMA.fullmatch(field): continue
                tags[field] += 1
                if not re.search(r'duration|timestamp|time|device|compute[-_]?unit|weight|power|energy|bytes|cycles|counter', field, re.I): continue
                if re.search(r'(?:^|[-_])(?:id|uuid|serial|address|path|process|user|host)(?:$|[-_])',field,re.I): continue
                val = child.attrib.get('fmt', '') or (child.text or '').strip()
                if len(val)<=64 and SAFE_VALUE.fullmatch(val):
                    cells[field] += 1
                    if len(safe)<12: safe[field] = val
            if safe and len(numeric_rows) < ROW_LIMIT:
                encoded_size=len(json.dumps(safe,separators=(',',':')).encode('utf-8'))+1
                if retained_bytes+encoded_size<=RETAINED_BYTES_LIMIT:
                    retained_bytes+=encoded_size;numeric_rows.append(safe)
            row_depth -= 1
        # Keep child fields until their row is processed, then discard the row.
        if row_depth == 0:
            if len(stack)>1: stack[-2].remove(elem)
            elem.clear()
        stack.pop()
    return {'status': 'summarized', 'rows': count, 'bytes': size, 'columns_by_tag': dict(tags),
            'allowlisted_cells_by_tag': dict(cells), 'retained_safe_rows': numeric_rows,
            'retained_row_limit': ROW_LIMIT, 'retained_compact_bytes':retained_bytes,'retained_compact_bytes_limit':RETAINED_BYTES_LIMIT, 'warning': 'Tool-defined trace events; rows and numeric fields are not automatically attributed to an operation or physical device.'}


def probe(output, trace_dir, templates=TEMPLATES, variant_run=None):
    output.mkdir(parents=True, exist_ok=True); trace_dir.mkdir(parents=True, exist_ok=True)
    results = []
    cases=[('B',t) for t in templates]
    if variant_run: cases += [(k,t) for k in ('R','C') for t in ('Core ML','Metal System Trace')]
    cases += [('control-cpu','CPU Counters'),('control-mps','Metal System Trace')]
    global_deadline=time.monotonic()+900  # leave headroom for the native CI gate
    for idx, (variant,template) in enumerate(cases):
        trace = trace_dir / f'{idx}.trace'; toc = trace_dir / f'{idx}-toc.xml'
        control=variant.startswith('control-')
        rec = {'template':template,'variant':variant,'workload':('known-answer matrix multiplication positive control' if control else f'{variant}8 ALL, synthetic fixed seed, distinct from untraced timing samples')}
        if global_deadline-time.monotonic()<45:
            rec.update(record={'unavailable':'global_trace_time_budget'},trace_present=False,tables=[])
            results.append(rec);continue
        receipt=trace_dir / f'{idx}-workload-receipt.json'
        if control:
            workload=[str(Path(__file__).with_name('trace_control.py')),'--device',variant.removeprefix('control-'),'--seconds','5','--receipt',str(receipt)]
        else:
            workload=[str(Path(__file__).with_name('native_probe.py')), '--trace-workload', '--batch', '8', '--policy','ALL','--seconds','8','--variant',variant,'--trace-receipt',str(receipt)] + (['--variant-run',variant_run] if variant_run else [])
        rec['record'] = execute(['xcrun','xctrace','record','--template',template,'--output',str(trace),'--time-limit','15s','--launch','--',sys.executable]+workload,45)
        if receipt.is_file():
            try:rec['workload_receipt']=json.loads(receipt.read_text())
            except (OSError,ValueError):rec['workload_receipt']={'status':'unreadable'}
        else:rec['workload_receipt']={'status':'not_recorded'}
        rec['trace_present'] = trace.exists()
        rec['tables'] = []
        if rec['trace_present'] and rec['record'].get('returncode') == 0:
            rec['toc'] = execute(['xcrun','xctrace','export','--input',str(trace),'--toc','--output',str(toc)], 20)
            if toc.exists() and rec['toc'].get('returncode') == 0:
                try:
                    root = ET.parse(toc).getroot(); schemas = sorted({t.attrib.get('schema','') for t in root.iter('table') if SAFE_SCHEMA.fullmatch(t.attrib.get('schema',''))})
                    rec['available_schemas'] = schemas
                    chosen, coverage = schema_selection(template, schemas)
                    rec['schema_coverage'] = coverage
                    rec['export_policy'] = {'max_tables':8,'per_recording_wall_budget_s':75,'summary_limit_bytes':SUMMARY_LIMIT_BYTES}
                    by_schema = {r['schema']:r for r in coverage}
                    deadline = min(time.monotonic() + 75,global_deadline)
                    for j, schema in enumerate(chosen):
                        remaining = deadline - time.monotonic()
                        if remaining < 1:
                            by_schema[schema]['status'] = 'not_exported_time_budget'
                            continue
                        xml = trace_dir / f'{idx}-{j}.xml'
                        xpath = f'/trace-toc/run[@number="1"]/data/table[@schema="{schema}"]'
                        status=execute(['xcrun','xctrace','export','--input',str(trace),'--xpath',xpath,'--output',str(xml)],min(20,remaining))
                        row={'schema':schema,'export':status}
                        if xml.exists() and status.get('returncode') == 0:
                            try:
                                row.update(safe_tree_summary(xml))
                                outcome = ('exported_empty' if row['rows']==0 else 'exported_rows') if row['status']=='summarized' else row['status']
                            except (OSError, ET.ParseError) as exc:
                                row['error']=type(exc).__name__; outcome='summary_failed'
                        else: outcome='export_failed'
                        by_schema[schema]['status'] = outcome
                        rec['tables'].append(row)
                except (OSError, ET.ParseError) as exc: rec['toc_parse_error']=type(exc).__name__
        results.append(rec)
        (output/'instruments-summary.json').write_text(json.dumps(results,separators=(',',':'))+'\n')
        print(template, rec['record'], 'trace present:',rec['trace_present'],flush=True)
    (output/'instruments-summary.json').write_text(json.dumps(results,separators=(',',':'))+'\n')
    # No elevated access, and no incidental per-process power inventory is published.
    power=execute(['powermetrics','-i','1000','-n','1','--samplers','cpu_power,gpu_power,ane_power'],10)
    (output/'power-capability.json').write_text(json.dumps({'probe':power,'scope':'Unprivileged capability check only; no workload-attributed Joules or physical device counters. Actual synchronized measurement requires an appropriate physical Mac.'},indent=2)+'\n')


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--local-trace-dir',type=Path);p.add_argument('--variant-run');a=p.parse_args()
    if sys.platform != 'darwin': p.error('Instruments requires macOS')
    if a.local_trace_dir: probe(a.output,a.local_trace_dir,variant_run=a.variant_run)
    else:
        with tempfile.TemporaryDirectory(prefix='keccak-trace-') as t: probe(a.output,Path(t),variant_run=a.variant_run)
