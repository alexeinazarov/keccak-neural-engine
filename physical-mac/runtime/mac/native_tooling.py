"""Public Apple tool capability discovery and separate CPU trace calibration.
No ANE dispatch, private API, privilege change, upload, or placement verdict.
Inventory records *advertised* capabilities, never observed device execution.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

SCHEMA = 'native-tooling/2'
COMMANDS = {
    'macos': ['/usr/bin/sw_vers', '-productVersion'],
    'build': ['/usr/bin/sw_vers', '-buildVersion'],
    'chip': ['/usr/sbin/sysctl', '-n', 'machdep.cpu.brand_string'],
    'model': ['/usr/sbin/sysctl', '-n', 'hw.model'],
    'virtual': ['/usr/sbin/sysctl', '-n', 'kern.hv_vmm_present'],
    'logical-cpus': ['/usr/sbin/sysctl', '-n', 'hw.logicalcpu'],
    'physical-cpus': ['/usr/sbin/sysctl', '-n', 'hw.physicalcpu'],
    'memory-bytes': ['/usr/sbin/sysctl', '-n', 'hw.memsize'],
    'developer-dir': ['/usr/bin/xcode-select', '-p'],
    'xcode': ['/usr/bin/xcodebuild', '-version'],
    'xctrace': ['/usr/bin/xcrun', '--find', 'xctrace'],
    'templates': ['/usr/bin/xcrun', 'xctrace', 'list', 'templates'],
    'instruments': ['/usr/bin/xcrun', 'xctrace', 'list', 'instruments'],
    'record-help': ['/usr/bin/xcrun', 'xctrace', 'help', 'record'],
    'export-help': ['/usr/bin/xcrun', 'xctrace', 'help', 'export'],
    'powermetrics-help': ['/usr/bin/powermetrics', '--help'],
}
LIMIT = 2 * 1024**2
EXPECTED = 'CPU_CONTROL_OK 1999999000000'
CONTROL = r'''
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) uint64_t keccak_trace_cpu_control(void) {
    volatile uint64_t sum = 0;
    for (uint64_t i = 0; i < UINT64_C(2000000); ++i) sum += i;
    return sum;
}
int main(void) {
    uint64_t answer = keccak_trace_cpu_control();
    if (answer != UINT64_C(1999999000000)) return 3;
    printf("CPU_CONTROL_OK %" PRIu64 "\n", answer);
    return 0;
}
'''

def write(path, data):
    with path.open('x') as out:
        json.dump(data, out, sort_keys=True, indent=2, allow_nan=False)
        out.write('\n')

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def run(argv, log, timeout=15):
    # Raw output stays local. A failed or timed-out probe is not silently retried.
    with log.open('xb') as f:
        try:
            rc = subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT,
                                timeout=timeout, check=False).returncode
            result = {'status': 'ok' if rc == 0 else 'nonzero', 'exit': rc}
        except subprocess.TimeoutExpired:
            result = {'status': 'timeout', 'exit': None}
        except OSError as exc:
            result = {'status': type(exc).__name__, 'exit': None}
    result.update(bytes=log.stat().st_size, sha256=sha(log))
    if result['bytes'] > LIMIT:
        result['status'] = 'oversize'
    return result

def output(directory, records, name):
    if records.get(name, {}).get('status') != 'ok':
        return None
    path = directory / (name + '.txt')
    if not path.is_file() or path.is_symlink() or path.stat().st_size > LIMIT:
        return None
    if sha(path) != records[name]['sha256']:
        return None
    return path.read_text(errors='replace').strip()

def exact_template(listing, name):
    # Refuse approximate names, headings and help text. A future format may need
    # a revised parser; the original listing remains available for inspection.
    return listing is not None and name in {line.strip() for line in listing.splitlines()}

def summarize(directory, records, system, arch, scope):
    def get(name):
        return output(directory, records, name)
    chip = get('chip') or ''
    model = get('model') or ''
    vm = get('virtual')
    # Explicit hosted context overrides all heuristics. Neither model name nor
    # a sysctl alone is hardware attestation.
    if scope == 'hosted-virtual' or vm == '1' or 'virtual' in (chip + model).lower():
        host = 'hosted-or-reported-virtual'
    elif system == 'Darwin' and arch == 'arm64' and vm == '0' and re.fullmatch(r'Mac[0-9]+,[0-9]+', model):
        host = 'physical-candidate'
    else:
        host = 'unresolved'
    generation = re.fullmatch(r'Apple M([1-9][0-9]*)(?: (?:Pro|Max|Ultra))?', chip)
    version = get('macos') or ''
    os_match = re.fullmatch(r'(\d+)\.(\d+)(?:\.\d+)?', version)
    os_eligible = bool(os_match and tuple(map(int, os_match.groups())) >= (15, 4))
    # M4 and later is the documented prerequisite family, not a guarantee of
    # tool availability. For all, effective recording needs a positive control.
    chip_eligible = bool(generation and int(generation.group(1)) >= 4)
    templates = get('templates')
    instruments = get('instruments')
    record_help = get('record-help') or ''
    export_help = get('export-help') or ''
    flags = all(re.search(r'(?<![\w-])' + re.escape(f) + r'(?![\w-])', record_help)
                for f in ('--template','--output','--time-limit','--launch','--target-stdout'))
    flags = flags and all(re.search(r'(?<![\w-])' + re.escape(f) + r'(?![\w-])', export_help)
                          for f in ('--toc','--input','--output'))
    advertised = exact_template(templates, 'Processor Trace')
    prereq = host == 'physical-candidate' and os_eligible and chip_eligible and advertised and flags
    build = get('build') or ''
    xcode = (get('xcode') or '').splitlines()
    xcode_version = xcode[0] if xcode and re.fullmatch(r'Xcode \d+(?:\.\d+){0,2}', xcode[0]) else None
    def positive_int(key, maximum):
        value=get(key) or ''
        return int(value) if re.fullmatch(r'[1-9][0-9]{0,15}',value) and int(value)<=maximum else None
    # No paths, serial, username, hostname, instrument listing, or raw logs in this
    # sanitized, CI-shareable receipt. Store tool output locally under 0700 only.
    return {
        'schema': SCHEMA, 'scope': scope, 'host_classification': host,
        'chip_generation': int(generation.group(1)) if generation else None,
        'macos': version if os_match else None,
        'macos_build': build if re.fullmatch(r'[0-9]{2}[A-Z][0-9]{1,6}[a-z]?',build) else None,
        'xcode_version': xcode_version,
        'exposed_topology': {'logical_cpu_count':positive_int('logical-cpus',4096),
                             'physical_cpu_count_reported':positive_int('physical-cpus',4096),
                             'memory_bytes_reported':positive_int('memory-bytes',2**53),
                             'virtual_flag_reported':int(vm) if vm in ('0','1') else None,
                             'scope':'guest/OS reported, not underlying physical hardware attestation'},
        'processor_trace': {
            'documented_os_prerequisite': os_eligible,
            'documented_chip_prerequisite': chip_eligible,
            'template_advertised': advertised if templates is not None else None,
            'required_cli_flags_advertised': bool(flags),
            'ready_for_supervised_probe': bool(prereq),
            'qualified': False,
        },
        'templates_advertised': {name: exact_template(templates, name) if templates is not None else None
                                 for name in ('Core ML','Metal System Trace','Time Profiler','Processor Trace','Points of Interest','System Trace')},
        # Use the same signed-off inventory calls; never record merely because a tool is listed.
        'scheduler_discovery': {
            'thread_state_trace_exact_name': (exact_template(instruments,'Thread State Trace')
                                               if instruments else None),
            'system_trace_exact_name': (exact_template(templates,'System Trace')
                                         if templates else None),
            'scope': 'exact name lookup only, not a capture',
        },
        'probe_statuses': {key: rec['status'] for key, rec in records.items()},
        'counter_access': 'NOT TESTED; no private IOReport call',
        'placement': 'NOT DEMONSTRATED',
    }

def inventory(directory, scope):
    directory.mkdir(mode=0o700)
    system, arch = platform.system(), platform.machine()
    if system != 'Darwin' or arch != 'arm64':
        records = {key: {'status': 'not_native_arm64_macos'} for key in COMMANDS}
    else:
        records = {key: run(cmd, directory / (key + '.txt')) for key, cmd in COMMANDS.items()}
    write(directory / 'raw-command-receipts.json', records)
    summary = summarize(directory, records, system, arch, scope)
    write(directory / 'inventory.json', summary)
    return summary

def toc_census(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > LIMIT:
        return None
    try:
        # xctrace produces this local XML; disallow entity declarations nonetheless.
        data = path.read_bytes()
        if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
            return None
        root = ET.fromstring(data)
    except (ET.ParseError, OSError):
        return None
    if root.tag != 'trace-toc':
        return None
    tables = [t.get('schema') for r in root.findall('run') for t in r.findall('data/table')]
    if not tables or any(not x for x in tables):
        return None
    return {'table_count': len(tables), 'toc_sha256': sha(path)}

def cpu_probe(directory, summary):
    result = {'schema': SCHEMA, 'placement': 'NOT DEMONSTRATED',
              'qualified': False, 'status': 'blocked', 'scope': 'separate CPU control'}
    def finish(status):
        result['status'] = status
        write(directory / 'cpu-probe.json', result)
        return result
    if (not summary['processor_trace']['ready_for_supervised_probe']
            or summary['scope'] != 'physical-candidate' or os.environ.get('CI')
            or os.geteuid() == 0):
        return finish('prerequisite_or_context_blocked')
    if shutil.disk_usage(directory).free < 5 * 1024**3:
        return finish('insufficient_free_disk')
    src, binary = directory / 'cpu-control.c', directory / 'cpu-control'
    with src.open('x') as f:
        f.write(CONTROL)
    result['source_sha256'] = sha(src)
    result['compile'] = run(['/usr/bin/xcrun','clang','-g','-O0','-fno-inline',
                             '-std=c11',str(src),'-o',str(binary)],directory/'compile.txt',30)
    if result['compile']['status'] != 'ok' or not binary.is_file():
        return finish('compile_failed')
    result['binary_sha256'] = sha(binary)
    result['untraced'] = run([str(binary)],directory/'untraced.txt')
    if result['untraced']['status'] != 'ok' or (directory/'untraced.txt').read_text().strip() != EXPECTED:
        return finish('cpu_control_failed')
    trace, stdout = directory/'cpu.trace', directory/'traced-stdout.txt'
    result['record'] = run(['/usr/bin/xcrun','xctrace','record','--template','Processor Trace',
                            '--output',str(trace),'--time-limit','5s','--target-stdout',str(stdout),
                            '--launch','--',str(binary)],directory/'record.txt',45)
    if result['record']['status'] != 'ok' or not trace.exists() or trace.is_symlink():
        return finish('record_failed_or_permission_refused')
    if (not stdout.is_file() or stdout.is_symlink() or stdout.stat().st_size > LIMIT
            or stdout.read_text().strip() != EXPECTED or sha(binary) != result['binary_sha256']):
        return finish('traced_control_output_missing_or_wrong')
    result['traced_stdout_sha256'] = sha(stdout)
    toc = directory/'toc.xml'
    result['export'] = run(['/usr/bin/xcrun','xctrace','export','--input',str(trace),
                            '--toc','--output',str(toc)],directory/'export.txt',30)
    census = toc_census(toc) if result['export']['status'] == 'ok' else None
    if census is None:
        return finish('trace_toc_unavailable')
    result['toc'] = census
    # Deliberately never qualify from a nonempty TOC. A reviewer must establish
    # symbol/PC coverage, exact process, intervals and loss in actual trace data.
    return finish('capture_retained_semantic_review_required')

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--scope', choices=('hosted-virtual','physical-candidate'), required=True)
    p.add_argument('--capture-cpu', action='store_true',
                   help='explicitly launch only the short, separate CPU diagnostic')
    a = p.parse_args(argv)
    if a.capture_cpu and a.scope != 'physical-candidate':
        p.error('CPU trace recording is restricted to supervised physical-candidate scope')
    os.umask(0o077)
    directory = a.out.expanduser().absolute()
    if directory.resolve() != directory or directory.exists():
        p.error('output must be a new path without symlink traversal')
    summary = inventory(directory, a.scope)
    if a.capture_cpu:
        result = cpu_probe(directory, summary)
        print(result['status'])
        return 0 if result['status'] == 'capture_retained_semantic_review_required' else 2
    print(json.dumps(summary, sort_keys=True))
    return 0

if __name__ == '__main__':
    sys.exit(main())
