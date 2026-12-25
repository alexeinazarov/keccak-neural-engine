"""Mac runtime characterization of immutable B1/B8 packages.

The pure Torch implementation remains unchanged. This harness records estimates,
exactness, end-to-end wall/CPU time and process memory; none is a hardware counter.
"""
import argparse
import collections
import csv
import json
import os
import platform
import random
import re
import resource
import statistics
import sys
import tempfile
import time
from pathlib import Path

from artifact_identity import LINUX_RUN, verified_package, digest, model_payload

MODES = ('CPU_ONLY', 'CPU_AND_GPU', 'ALL', 'CPU_AND_NE')
SEED = 20261225


def error_info(exc):
    text = str(exc).replace('\n', ' ')[:500]
    text = re.sub(r'(?:/[^\s]+)+', '<path>', text)
    text = re.sub(r'\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b', '<uuid>', text)
    return {'type': type(exc).__name__, 'message': text}


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n')


def summary(xs):
    if not xs:
        return None
    q = statistics.quantiles(xs, n=4, method='inclusive') if len(xs) > 1 else [xs[0]] * 3
    return {'n': len(xs), 'minimum': min(xs), 'q1': q[0], 'median': statistics.median(xs), 'q3': q[2], 'maximum': max(xs)}


def device_info(d):
    if d is None:
        return None
    return {'class': type(d).__name__, 'total_core_count': getattr(d, 'total_core_count', None)}


def plan_records(compiled, mode):
    from coremltools.models.compute_plan import MLComputePlan
    cp = MLComputePlan.load_from_path(str(compiled), compute_units=mode)
    rows = []
    for ordinal, op in enumerate(cp.model_structure.program.functions['main'].block.operations):
        usage = cp.get_compute_device_usage_for_mlprogram_operation(op)
        cost = cp.get_estimated_cost_for_mlprogram_operation(op)
        rows.append({'ordinal': ordinal, 'operator': op.operator_name,
                     'outputs': [x.name for x in op.outputs],
                     'preferred': device_info(usage.preferred_compute_device) if usage else None,
                     'supported': [device_info(x) for x in usage.supported_compute_devices] if usage else [],
                     'estimated_relative_weight': cost.weight if cost else None})
    return rows


def predict_exact(model, inp, out, x):
    import numpy as np
    import torch
    y = model.predict({inp: x.numpy().copy()})[out]
    if y.shape != tuple(x.shape) or not np.isfinite(y).all() or not np.all((y == 0) | (y == 1)):
        raise AssertionError('Native output shape or exact binary invariant failed BEFORE casting')
    return torch.from_numpy(y.astype(np.float16))


def time_call(fn):
    wall = time.perf_counter_ns(); cpu = time.process_time_ns()
    result = fn()
    return result, time.perf_counter_ns() - wall, time.process_time_ns() - cpu


def peak_rss_bytes():
    # getrusage.ru_maxrss: bytes on Darwin, KiB on Linux.
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == 'darwin' else 1024)


def package_compile(package):
    import coremltools as ct
    # Public API; compiles the given exact package into a host-specific .mlmodelc.
    from coremltools.models.utils import compile_model
    compiled, elapsed, cpu = time_call(lambda: compile_model(str(package)))
    return Path(compiled), elapsed, cpu


def compiled_manifest(compiled):
    return [{'path': p.relative_to(compiled).as_posix(), 'bytes': p.stat().st_size, 'sha256': digest(p)}
            for p in sorted(compiled.rglob('*')) if p.is_file() and not p.is_symlink()]


def load(compiled, mode):
    import coremltools as ct
    return ct.models.CompiledMLModel(str(compiled), compute_units=mode)


def exact_checks(fn, batch):
    import torch
    from validate import verify_raw, verify_sponge, states
    from oracle import permutation
    from probes import pack, eq
    verify_raw(fn, batch)
    verify_sponge(fn, batch)
    data = states(8)[:batch]
    x = pack(b''.join(data))
    reference = pack(b''.join(permutation(a) for a in data))
    eq(fn(x), reference)
    eq(fn(x.flip(0)), reference.flip(0))
    changed = x.clone(); changed[0, 0] = 1 - changed[0, 0]
    y = fn(changed)
    assert torch.equal(y[1:], reference[1:]) and not torch.equal(y[0], reference[0])
    return {'raw_states': 128, 'messages_each_domain': 87, 'domains': [6, 1],
            'binary_check_before_cast': True, 'batch_reversal_and_single_row_mutation': True}


def run(output, repeats, warmup):
    import coremltools as ct
    import numpy as np
    import torch
    from coremltools.models.compute_device import MLComputeDevice
    from oracle import permutation
    from probes import pack, eq
    from validate import states
    if sys.platform != 'darwin' or platform.machine() != 'arm64' or not __debug__:
        raise RuntimeError('Requires native arm64 macOS and assertions enabled')
    torch.set_num_threads(1)
    output.mkdir(parents=True, exist_ok=True)
    report = {'environment_claim': 'No inference of physical GPU or ANE use from a device class or policy.',
              'versions': {'torch': torch.__version__, 'coremltools': ct.__version__, 'numpy': np.__version__},
              'seed': SEED, 'warmups_per_configuration': warmup, 'samples_per_configuration': repeats,
              'devices': {}, 'models': [], 'configurations': [], 'failures': []}
    for k, fn in [('all', MLComputeDevice.get_all_compute_devices), ('available', ct.models.MLModel.get_available_compute_devices)]:
        try: report['devices'][k] = [device_info(d) for d in fn()]
        except Exception as exc: report['devices'][k] = {'unavailable': error_info(exc)}
    write_json(output / 'native-characterization.json', report)
    rng = random.Random(SEED); samples = []
    with tempfile.TemporaryDirectory(prefix='keccak-compiled-') as td:
        import shutil
        for batch in (1, 8):
            package, hashes = verified_package(LINUX_RUN, batch)
            item = {'batch': batch, 'canonical_source_run': LINUX_RUN.name, 'package_file_sha256': hashes}
            report['models'].append(item)
            try:
                c, elapsed, cpu = package_compile(package)
                # Preserve one stable path during this run; don't ship host-specialized binaries as portable.
                compiled = Path(td) / f'f{batch}.mlmodelc'; shutil.copytree(c, compiled)
                item.update(compile_wall_ns=elapsed, compile_process_cpu_ns=cpu, compiled_files=compiled_manifest(compiled))
                spec = ct.models.utils.load_spec(str(model_payload(package)))
                inp, out = spec.description.input[0].name, spec.description.output[0].name
            except Exception as exc:
                item['compile_error'] = error_info(exc); report['failures'].append(f'B{batch} compile: {type(exc).__name__}')
                write_json(output / 'native-characterization.json', report); continue
            configs = []; modes = list(MODES); rng.shuffle(modes)
            data = states(8)[:batch]; x = pack(b''.join(data)); ref = pack(b''.join(permutation(z) for z in data))
            for label in modes:
                rec = {'batch': batch, 'policy': label, 'status': 'started', 'placement_kind': 'compiler estimate, not observed execution'}
                report['configurations'].append(rec)
                try:
                    mode = getattr(ct.ComputeUnit, label)
                    model, t, cpu = time_call(lambda: load(compiled, mode))
                    rec.update(load_wall_ns=t, load_process_cpu_ns=cpu)
                    fn = lambda y, m=model: predict_exact(m, inp, out, y)
                    y, t, cpu = time_call(lambda: fn(x)); eq(y, ref)
                    rec.update(first_prediction_wall_ns=t, first_prediction_process_cpu_ns=cpu)
                    print(f'B{batch} {label}: validating exact output', flush=True)
                    rec['exactness'] = exact_checks(fn, batch)
                    try:
                        rows = plan_records(compiled, mode)
                        path = output / f'plan-b{batch}-{label}.json'; write_json(path, rows)
                        rec['plan'] = {'path': path.name, 'operations': len(rows),
                            'preferred_counts': dict(collections.Counter((r['preferred'] or {}).get('class', 'unknown') for r in rows)),
                            'estimated_weights_present': sum(r['estimated_relative_weight'] is not None for r in rows)}
                    except Exception as exc:
                        rec['plan'] = {'unavailable': error_info(exc)}
                    for _ in range(warmup): eq(fn(x), ref)
                    rec['status'] = 'verified'; configs.append((label, fn, rec))
                except AssertionError as exc:
                    rec['status'] = 'correctness_failure'; rec['error'] = error_info(exc); report['failures'].append(f'B{batch} {label} incorrect output')
                except Exception as exc:
                    rec['status'] = 'runtime_unavailable_or_failed'; rec['error'] = error_info(exc)
                    if label == 'CPU_ONLY': report['failures'].append(f'B{batch} CPU_ONLY unavailable: {type(exc).__name__}')
                write_json(output / 'native-characterization.json', report)
            # Interleave samples across policies of the SAME batch; do not time setup, reference or comparison.
            for trial in range(repeats):
                order = configs.copy(); rng.shuffle(order)
                for ordinal, (label, fn, rec) in enumerate(order):
                    try:
                        y, wall, cpu = time_call(lambda: fn(x)); eq(y, ref)
                        samples.append({'batch': batch, 'policy': label, 'trial': trial, 'order': ordinal,
                                        'wall_ns': wall, 'process_cpu_ns': cpu, 'process_lifetime_peak_rss_bytes': peak_rss_bytes()})
                    except Exception as exc:
                        rec['status'] = 'benchmark_failure'; report['failures'].append(f'B{batch} {label} benchmark {type(exc).__name__}')
            for label, fn, rec in configs:
                data = [z for z in samples if z['batch'] == batch and z['policy'] == label]
                rec['warm_wall_ns'] = summary([z['wall_ns'] for z in data]); rec['warm_process_cpu_ns'] = summary([z['process_cpu_ns'] for z in data])
                rec['process_lifetime_peak_rss_bytes'] = peak_rss_bytes()
            write_json(output / 'native-characterization.json', report)
    with (output / 'native-samples.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['batch','policy','trial','order','wall_ns','process_cpu_ns','process_lifetime_peak_rss_bytes'])
        writer.writeheader(); writer.writerows(samples)
    report['timing_scope'] = 'Synchronous compiled-model Python predict, including input copy and binary output conversion/check. No scalar oracle or equality comparison in timed call. Process CPU/RSS are not device utilization or memory traffic.'
    report['first_prediction_scope'] = 'First prediction of a loaded configuration; shared compiler/device caches may already be warm.'
    write_json(output / 'native-characterization.json', report)
    print('Native policy checks:', [(r['batch'], r['policy'], r['status']) for r in report['configurations']], flush=True)
    if report['failures']: raise RuntimeError('Mandatory native gate or correctness failure; inspect JSON')


def trace_workload(batch, policy, seconds):
    """Fixed synthetic workload for an independent Instruments recording, not benchmark samples."""
    import coremltools as ct
    import numpy as np
    package, _ = verified_package(LINUX_RUN, batch)
    model = ct.models.MLModel(str(package), compute_units=getattr(ct.ComputeUnit, policy))
    spec = model.get_spec(); inp = spec.description.input[0].name; out = spec.description.output[0].name
    x = np.random.default_rng(SEED).integers(0, 2, (batch, 1600), dtype=np.int16).astype(np.float16)
    stop = time.monotonic() + seconds; n = 0
    while time.monotonic() < stop:
        y = model.predict({inp: x})[out]
        if y.shape != x.shape or not np.all((y == 0) | (y == 1)): raise AssertionError('Trace workload invariant failure')
        n += 1
    print('Trace workload predictions:', n)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path); parser.add_argument('--repeats', type=int, default=31); parser.add_argument('--warmup', type=int, default=5)
    parser.add_argument('--trace-workload', action='store_true'); parser.add_argument('--batch', type=int, choices=[1, 8], default=8)
    parser.add_argument('--policy', choices=MODES, default='ALL'); parser.add_argument('--seconds', type=int, default=8)
    args = parser.parse_args()
    if args.trace_workload: trace_workload(args.batch, args.policy, args.seconds)
    else:
        if args.output is None or not 1 <= args.repeats <= 500 or not 0 <= args.warmup <= 100: parser.error('Invalid output/repeat/warmup')
        run(args.output, args.repeats, args.warmup)
