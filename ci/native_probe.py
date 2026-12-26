"""Mac runtime characterization of immutable B1/B8 packages.

The pure Torch implementation remains unchanged. This harness records estimates,
exactness, end-to-end wall/CPU time and process memory; none is a hardware counter.
"""
import argparse
import collections
import csv
import hashlib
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

from artifact_identity import ROOT, LINUX_RUN, verified_package, digest, model_payload

MODES = ('CPU_ONLY', 'CPU_AND_GPU', 'ALL', 'CPU_AND_NE')
VARIANTS = tuple('BSPHRC')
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
        row={'ordinal':ordinal,'operator':op.operator_name,'outputs':[x.name for x in op.outputs],
             'preferred':None,'supported':[],'estimated_relative_weight':None}
        try:
            usage=cp.get_compute_device_usage_for_mlprogram_operation(op)
            if usage:
                row['preferred']=device_info(usage.preferred_compute_device)
                row['supported']=[device_info(x) for x in usage.supported_compute_devices]
        except Exception as exc:row['device_usage_error']=error_info(exc)
        try:
            cost=cp.get_estimated_cost_for_mlprogram_operation(op)
            if cost: row['estimated_relative_weight']=float(cost.weight)
        except Exception as exc:row['relative_weight_error']=error_info(exc)
        rows.append(row)
    return rows


def verified_variant_run(run_name):
    if not re.fullmatch(r'[0-9]+-[0-9]+', run_name):
        raise ValueError('Variant run must be a numeric run ID and attempt')
    path = ROOT / 'results' / 'runs' / run_name
    meta = json.loads((path / 'run.json').read_text())
    if meta['gate'] != 'linux-variants' or meta['job_result'] != 'success' or run_name != f"{meta['run_id']}-{meta['run_attempt']}":
        raise ValueError('Expected a successfully published Linux variant run')
    return path


def encoded_input(kind, x):
    from variant_study import encode
    return encode(kind, x).numpy().copy()


def decode_native(kind, y, input_shape):
    import numpy as np
    import torch
    from variant_study import decode
    if y.shape != input_shape or not np.isfinite(y).all():
        raise AssertionError('Native output shape or finite invariant failed BEFORE casting')
    if kind == 'H':
        good = (y >= 0) & (y <= 255) & (y == np.floor(y))
    else:
        good = (y == 1) | (y == (0 if kind == 'B' else -1))
    if not np.all(good):
        raise AssertionError('Native encoded value invariant failed BEFORE casting')
    return decode(kind, torch.from_numpy(y.astype(np.float16)))


def predict_variant(model, inp, out, kind, x):
    packed = encoded_input(kind, x)
    y = model.predict({inp: packed})[out]
    return decode_native(kind, y, packed.shape)


def phased_prediction(model, inp, out, kind, x):
    """Directly time stages in ONE invocation, separate from untraced paths."""
    from variant_study import encode
    start=time.perf_counter_ns()
    arr=time_call(lambda: encode(kind,x).numpy())
    packed=time_call(arr[0].copy)
    predicted=time_call(lambda: model.predict({inp:packed[0]})[out])
    decoded=time_call(lambda: decode_native(kind,predicted[0],packed[0].shape))
    return decoded[0], {'encode_wall_ns':arr[1], 'copy_wall_ns':packed[1], 'predict_wall_ns':predicted[1],
                        'decode_wall_ns':decoded[1], 'encode_cpu_ns':arr[2], 'copy_cpu_ns':packed[2],
                        'predict_cpu_ns':predicted[2],'decode_cpu_ns':decoded[2],
                        'whole_instrumented_wall_ns':time.perf_counter_ns()-start}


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
    from probes import pack, unpack, eq
    checked = verify_raw(fn, batch)
    domains = verify_sponge(fn, batch)
    data = states(8)[:batch]
    x = pack(b''.join(data))
    reference = pack(b''.join(permutation(a) for a in data))
    eq(fn(x), reference)
    eq(fn(x.flip(0)), reference.flip(0))
    changed = x.clone(); changed[0, 0] = 1 - changed[0, 0]
    y = fn(changed)
    changed_expected = pack(permutation(unpack(changed[:1])) + (unpack(reference[1:]) if batch>1 else b''))
    eq(y, changed_expected)
    assert not torch.equal(y[0],reference[0])
    return {'raw_states': checked, 'messages_each_domain': domains['6']['messages'], 'domains': [6, 1],
            'binary_check_before_cast': True, 'batch_reversal_and_single_row_mutation': True,
            'executed_checks':{'domains':domains,'mutated_row_exact':True,'unaffected_rows_checked':batch-1,'reversal_nontrivial':batch>1}}


def run(output, repeats, warmup, variant_run=None):
    import coremltools as ct
    import numpy as np
    import torch
    import psutil
    process = psutil.Process()
    from coremltools.models.compute_device import MLComputeDevice
    from oracle import permutation
    from probes import pack, unpack, eq
    from validate import states
    if sys.platform != 'darwin' or platform.machine() != 'arm64' or not __debug__:
        raise RuntimeError('Requires native arm64 macOS and assertions enabled')
    torch.set_num_threads(1)
    output.mkdir(parents=True, exist_ok=True)
    report = {'environment_claim': 'No inference of physical GPU or ANE use from a device class or policy.',
              'versions': {'torch': torch.__version__, 'coremltools': ct.__version__, 'numpy': np.__version__},
              'seed': SEED, 'warmups_per_configuration': warmup, 'samples_per_configuration': repeats,
              'variant_run': variant_run,
              'devices': {}, 'models': [], 'configurations': [], 'failures': []}
    for k, fn in [('all', MLComputeDevice.get_all_compute_devices), ('available', ct.models.MLModel.get_available_compute_devices)]:
        try: report['devices'][k] = [device_info(d) for d in fn()]
        except Exception as exc: report['devices'][k] = {'unavailable': error_info(exc)}
    write_json(output / 'native-characterization.json', report)
    rng = random.Random(SEED); samples = []; phases=[]
    variant_path = verified_variant_run(variant_run) if variant_run else None
    # B always uses the original canonical packages. Other variants use the exact Linux CI output.
    variants = VARIANTS if variant_path else ('B',)
    matrix=[(b,k) for b in (1,8) for k in rng.sample(list(variants),len(variants))]
    report['randomized_variant_block_order']=[{'batch':b,'variant':k} for b,k in matrix]
    with tempfile.TemporaryDirectory(prefix='keccak-compiled-') as td:
        import shutil
        for batch, kind in matrix:
            source = LINUX_RUN if kind == 'B' else variant_path
            package, hashes = verified_package(source, batch, None if kind == 'B' else kind)
            item = {'batch': batch, 'variant': kind, 'canonical_source_run': source.name, 'package_file_sha256': hashes}
            report['models'].append(item)
            try:
                c, elapsed, cpu = package_compile(package)
                # Preserve one stable path during this run; don't ship host-specialized binaries as portable.
                compiled = Path(td) / f'{kind}{batch}.mlmodelc'; shutil.copytree(c, compiled)
                item.update(compile_wall_ns=elapsed, compile_process_cpu_ns=cpu, compiled_files=compiled_manifest(compiled))
                spec = ct.models.utils.load_spec(str(model_payload(package)))
                inp, out = spec.description.input[0].name, spec.description.output[0].name
            except Exception as exc:
                item['compile_error'] = error_info(exc); report['failures'].append(f'{kind}{batch} compile: {type(exc).__name__}')
                write_json(output / 'native-characterization.json', report); continue
            configs = []; modes = list(MODES); rng.shuffle(modes)
            data = states(8)[:batch]; x = pack(b''.join(data)); ref = pack(b''.join(permutation(z) for z in data))
            for label in modes:
                rec = {'batch': batch, 'variant': kind, 'policy': label, 'status': 'started', 'placement_kind': 'compiler estimate, not observed execution'}
                report['configurations'].append(rec)
                try:
                    mode = getattr(ct.ComputeUnit, label)
                    rec['process_rss_before_load_bytes']=process.memory_info().rss
                    model, t, cpu = time_call(lambda: load(compiled, mode))
                    rec.update(load_wall_ns=t, load_process_cpu_ns=cpu,process_rss_after_load_bytes=process.memory_info().rss)
                    fn = lambda y, m=model, k=kind: predict_variant(m, inp, out, k, y)
                    y, t, cpu = time_call(lambda: fn(x)); eq(y, ref)
                    rec.update(first_prediction_wall_ns=t, first_prediction_process_cpu_ns=cpu)
                    print(f'{kind}{batch} {label}: validating exact output', flush=True)
                    rec['exactness'] = exact_checks(fn, batch)
                    try:
                        rows = plan_records(compiled, mode)
                        path = output / f'plan-b{batch}-{kind}-{label}.json'; write_json(path, rows)
                        rec['plan'] = {'path': path.name, 'operations': len(rows),
                            'preferred_counts': dict(collections.Counter((r['preferred'] or {}).get('class', 'unknown') for r in rows)),
                            'estimated_weights_present': sum(r['estimated_relative_weight'] is not None for r in rows)}
                    except Exception as exc:
                        rec['plan'] = {'unavailable': error_info(exc)}
                    for _ in range(warmup): eq(fn(x), ref)
                    rec['status'] = 'verified'; configs.append((label, fn, rec, model))
                except AssertionError as exc:
                    rec['status'] = 'correctness_failure'; rec['error'] = error_info(exc); report['failures'].append(f'{kind}{batch} {label} incorrect output')
                except Exception as exc:
                    rec['status'] = 'runtime_unavailable_or_failed'; rec['error'] = error_info(exc)
                    if label == 'CPU_ONLY': report['failures'].append(f'{kind}{batch} CPU_ONLY unavailable: {type(exc).__name__}')
                write_json(output / 'native-characterization.json', report)
            # Interleave samples across policies of the SAME representation/batch. Both
            # prepared-array predict and full wrapper are observed, in balanced randomized order.
            prepacked = encoded_input(kind, x)
            for trial in range(repeats):
                order = configs.copy(); rng.shuffle(order)
                for ordinal, (label, fn, rec, model) in enumerate(order):
                    try:
                        paths = ['prepared_predict','full_wrapper']; rng.shuffle(paths)
                        for path_order,path in enumerate(paths):
                            if path == 'prepared_predict':
                                y, wall, cpu = time_call(lambda: model.predict({inp:prepacked})[out])
                                eq(decode_native(kind,y,prepacked.shape),ref)
                            else:
                                y, wall, cpu = time_call(lambda: fn(x)); eq(y,ref)
                            samples.append({'batch': batch, 'variant':kind, 'policy':label, 'path':path, 'path_order':path_order,
                                            'trial':trial,'order':ordinal,'wall_ns':wall,'process_cpu_ns':cpu,
                                            'process_lifetime_peak_rss_bytes':peak_rss_bytes(),'process_current_rss_bytes':process.memory_info().rss})
                    except Exception as exc:
                        rec['status'] = 'benchmark_failure'; report['failures'].append(f'{kind}{batch} {label} benchmark {type(exc).__name__}')
            # Diagnostic stage timings after the paired untraced-path samples.
            # Instrumentation itself perturbs timing; do not merge these with
            # prepared/full-wrapper distributions or subtract separate calls.
            phase_rng = random.Random(SEED+batch+ord(kind))
            for trial in range(min(repeats,15)):
                order=configs.copy();phase_rng.shuffle(order)
                for ordinal,(label,fn,rec,model) in enumerate(order):
                    try:
                        y, measures=phased_prediction(model,inp,out,kind,x);eq(y,ref)
                        phases.append({'batch':batch,'variant':kind,'policy':label,'trial':trial,'order':ordinal,
                                       'input_sha256':hashlib.sha256(unpack(x)).hexdigest(),
                                       'output_sha256':hashlib.sha256(unpack(y)).hexdigest(),'verified':True,**measures})
                    except Exception as exc:
                        rec['status']='phase_benchmark_failure';report['failures'].append(f'{kind}{batch} {label} phase benchmark {type(exc).__name__}')
            for label, fn, rec, model in configs:
                data = [z for z in samples if z['batch']==batch and z['variant']==kind and z['policy']==label]
                rec['warm']={path:{'wall_ns':summary([z['wall_ns'] for z in data if z['path']==path]),'process_cpu_ns':summary([z['process_cpu_ns'] for z in data if z['path']==path])} for path in ('prepared_predict','full_wrapper')}
                rec['process_lifetime_peak_rss_bytes'] = peak_rss_bytes()
            write_json(output / 'native-characterization.json', report)
    with (output / 'native-samples.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['batch','variant','policy','path','path_order','trial','order','wall_ns','process_cpu_ns','process_lifetime_peak_rss_bytes','process_current_rss_bytes'])
        writer.writeheader(); writer.writerows(samples)
    if phases:
        with (output/'native-phases.csv').open('w',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=list(phases[0]));writer.writeheader();writer.writerows(phases)
    report['phase_timing_scope']='Separately instrumented calls after untraced paired paths; encode, copy, synchronous predict bridge/output retrieval and exact decode each directly timed in the same invocation, with external scalar-oracle comparison and hashes outside the timed span. Instrumentation overhead and unmeasured gaps remain; not device transfer or kernel time.'
    report['phase_samples']=len(phases)
    report['timing_scope'] = 'Two paths: prepared_predict is synchronous Core ML predict including Python/bridge dispatch but excludes host encoding and output check. full_wrapper includes exact host encoding, input copy, output invariant and decoding. Scalar oracle/equality comparison excluded from both. Process CPU/RSS are not device utilization or memory traffic. Cross-variant timings are sequential blocks, not paired across different model loads.'
    report['first_prediction_scope'] = 'First prediction of a loaded configuration; shared compiler/device caches may already be warm.'
    write_json(output / 'native-characterization.json', report)
    print('Native policy checks:', [(r['variant'],r['batch'], r['policy'], r['status']) for r in report['configurations']], flush=True)
    if report['failures']: raise RuntimeError('Mandatory native gate or correctness failure; inspect JSON')


def trace_workload(batch, policy, seconds, kind="B", variant_run=None, receipt=None):
    """Fixed synthetic workload for an independent Instruments recording, not benchmark samples."""
    import coremltools as ct
    import numpy as np
    source = LINUX_RUN if kind == 'B' else verified_variant_run(variant_run)
    package, _ = verified_package(source,batch,None if kind=='B' else kind)
    model = ct.models.MLModel(str(package), compute_units=getattr(ct.ComputeUnit, policy))
    spec = model.get_spec(); inp = spec.description.input[0].name; out = spec.description.output[0].name
    import torch
    from probes import pack,unpack
    from oracle import permutation
    raw=torch.from_numpy(np.random.default_rng(SEED).integers(0,2,(batch,1600),dtype=np.int16).astype(np.float16))
    x=encoded_input(kind,raw)
    expected=pack(b''.join(permutation(unpack(raw[i:i+1])) for i in range(batch)))
    assert torch.equal(decode_native(kind,model.predict({inp:x})[out],x.shape),expected)
    stop = time.monotonic() + seconds; n = 0
    while time.monotonic() < stop:
        y = model.predict({inp: x})[out]
        if not torch.equal(decode_native(kind,y,x.shape),expected): raise AssertionError('Trace workload exactness failure')
        n += 1
    if receipt is not None:
        write_json(receipt,{'status':'exact' if n else 'no_predictions','iterations':n,'variant':kind,'batch':batch,'policy':policy,'output_sha256':hashlib.sha256(unpack(expected)).hexdigest(),'scope':'Trace workload correctness receipt, not device placement'})
    print('Trace workload predictions:', n)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path); parser.add_argument('--repeats', type=int, default=31); parser.add_argument('--warmup', type=int, default=5)
    parser.add_argument('--trace-workload', action='store_true'); parser.add_argument('--trace-receipt',type=Path); parser.add_argument('--batch', type=int, choices=[1, 8], default=8)
    parser.add_argument('--policy', choices=MODES, default='ALL'); parser.add_argument('--seconds', type=int, default=8)
    parser.add_argument('--variant',choices=VARIANTS,default='B');parser.add_argument('--variant-run')
    args = parser.parse_args()
    if args.trace_workload: trace_workload(args.batch,args.policy,args.seconds,args.variant,args.variant_run,args.trace_receipt)
    else:
        if args.output is None or not 1 <= args.repeats <= 500 or not 0 <= args.warmup <= 100: parser.error('Invalid output/repeat/warmup')
        run(args.output,args.repeats,args.warmup,args.variant_run)
