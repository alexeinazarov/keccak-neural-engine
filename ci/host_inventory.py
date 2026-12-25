"""Allowlisted, public-safe host inventory (never serial numbers, UUIDs, hostnames or env dumps)."""
import argparse
import json
import os
import platform
import subprocess
import sys
from pathlib import Path


def command(args, timeout=15):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return {'returncode': p.returncode, 'stdout': p.stdout.strip() if p.returncode == 0 else None}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'unavailable': type(exc).__name__}


def inventory():
    d = {'system': platform.system(), 'release': platform.release(), 'machine': platform.machine(),
         'python': platform.python_version(), 'logical_cpu_count': os.cpu_count(),
         'runner': {k: os.environ.get(k) for k in ('RUNNER_OS', 'RUNNER_ARCH', 'ImageOS', 'ImageVersion', 'GITHUB_ACTIONS')},
         'host_kind': 'GitHub-hosted VM (workflow context)' if os.environ.get('GITHUB_ACTIONS') == 'true' else 'local host; virtualization not inferred'}
    if sys.platform == 'darwin':
        keys = ('hw.model', 'hw.machine', 'hw.memsize', 'hw.ncpu', 'hw.physicalcpu', 'hw.logicalcpu',
                'hw.cachelinesize', 'hw.l1icachesize', 'hw.l1dcachesize', 'hw.l2cachesize',
                'hw.l3cachesize', 'hw.perflevel0.physicalcpu', 'hw.perflevel1.physicalcpu',
                'machdep.cpu.brand_string', 'kern.hv_vmm_present', 'kern.osversion')
        d['sysctl'] = {k: command(['sysctl', '-n', k]) for k in keys}
        d['macos'] = command(['sw_vers'])
        d['xcode'] = command(['xcodebuild', '-version'])
        d['xctrace_templates'] = command(['xcrun', 'xctrace', 'list', 'templates'])
        d['compiler_available'] = command(['xcrun', '--find', 'coremlcompiler']).get('returncode') == 0
        prof = command(['system_profiler', '-json', 'SPHardwareDataType', 'SPDisplaysDataType'])
        if prof.get('returncode') == 0:
            raw = json.loads(prof['stdout'])
            whitelist = {'chip_type', 'machine_model', 'machine_name', 'number_processors', 'physical_memory',
                         'sppci_model', 'sppci_cores', 'sppci_bus', 'spdisplays_metal', 'spdisplays_vram',
                         'spdisplays_vendor', 'spdisplays_device-id'}
            d['system_profiler'] = {k: [{f: v for f, v in row.items() if f in whitelist} for row in rows] for k, rows in raw.items()}
        else:
            d['system_profiler'] = {'unavailable': prof.get('unavailable', prof.get('returncode'))}
    elif sys.platform == 'linux':
        # Avoid lscpu's arbitrary host text; record only these known fields.
        p = command(['lscpu', '-J'])
        if p.get('returncode') == 0:
            allowed = {'Architecture:', 'CPU(s):', 'Model name:', 'Vendor ID:', 'Hypervisor vendor:', 'Virtualization type:',
                       'Thread(s) per core:', 'Core(s) per socket:', 'Socket(s):', 'L1d cache:', 'L1i cache:', 'L2 cache:', 'L3 cache:'}
            d['lscpu'] = {row['field']: row['data'] for row in json.loads(p['stdout'])['lscpu'] if row['field'] in allowed}
        d['memory_total_bytes'] = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
    else:
        d['processor'] = platform.processor()
    return d


if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('--output', type=Path, required=True); a = p.parse_args()
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(inventory(), indent=2, sort_keys=True) + '\n')
