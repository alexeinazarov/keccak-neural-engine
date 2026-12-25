"""Compare archived serialized artifacts without altering either original.

Only the two documented PyTorch provenance keys may be normalized. A canonical
comparison is NOT the original file hash; new native runs use the exact Linux
package bytes, checked against the original CI evidence manifest.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINUX_RUN = ROOT / 'results/runs/51841335842-1'
MAC_RUN = ROOT / 'results/runs/51841595248-1'
# Only these two metadata values may be normalized. No graph fields are touched.
NORMALIZE = {'com.github.apple.coremltools.source', 'coremltools-component-torch'}


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def verified_package(run, batch, variant=None):
    if variant is not None and variant not in 'BSPHRC':
        raise ValueError('Unknown representation')
    name = f'f{batch}' if variant is None else f'variant-{variant}{batch}'
    prefix = f'graphs/{name}/model.mlpackage/'
    package = run / prefix.rstrip('/')
    manifest = json.loads((run / 'results/artifact_sha256.json').read_text())
    expected = {r['path'][len(prefix):]: r for r in manifest if r['path'].startswith(prefix)}
    actual = {p.relative_to(package).as_posix(): p for p in package.rglob('*') if p.is_file()}
    if not expected or actual.keys() != expected.keys():
        raise ValueError(f'Package manifest mismatch: {package}')
    for name, file in actual.items():
        row = expected[name]
        if file.is_symlink() or file.stat().st_size != row['bytes'] or digest(file) != row['sha256']:
            raise ValueError(f'Package integrity mismatch: {name}')
    return package, {k: v['sha256'] for k, v in sorted(expected.items())}


def model_payload(package):
    return package / 'Data/com.apple.CoreML/model.mlmodel'


def normalize_model(path):
    from coremltools.proto import Model_pb2
    spec = Model_pb2.Model()
    spec.ParseFromString(path.read_bytes())
    metadata = spec.description.metadata.userDefined
    k = 'com.github.apple.coremltools.source'
    provenance = {k: metadata[k]}
    if metadata[k] == 'torch==2.7.0+cpu':
        metadata[k] = 'torch==2.7.0'
    # The second value is not a description metadata entry: it is in the
    # ML Program buildInfo dictionary of STRING-valued protobuf records.
    found = 0
    for entry in spec.mlProgram.attributes['buildInfo'].immediateValue.dictionary.values:
        keys = entry.key.immediateValue.tensor.strings.values
        if list(keys) == ['coremltools-component-torch']:
            vals = entry.value.immediateValue.tensor.strings.values
            assert len(vals) == 1
            provenance['coremltools-component-torch'] = vals[0]
            if vals[0] == '2.7.0+cpu': vals[0] = '2.7.0'
            found += 1
    assert found == 1
    return spec.SerializeToString(deterministic=True), provenance


def logical_package_manifest(package):
    m = json.loads((package / 'Manifest.json').read_text())
    entries = m['itemInfoEntries']
    root = entries[m['rootModelIdentifier']]
    return {'version': m['fileFormatVersion'], 'root': root,
            'entries': sorted(entries.values(), key=lambda e: e['path'])}


def compare():
    l1, lm = verified_package(LINUX_RUN, 1)
    l8, lm8 = verified_package(LINUX_RUN, 8)
    m1, mm = verified_package(MAC_RUN, 1)
    a, pa = normalize_model(model_payload(l1))
    b, pb = normalize_model(model_payload(m1))
    differences = {k: [pa.get(k), pb.get(k)] for k in NORMALIZE if pa.get(k) != pb.get(k)}
    weights = 'Data/com.apple.CoreML/weights/weight.bin'
    model = 'Data/com.apple.CoreML/model.mlmodel'
    same_normalized = a == b
    same_nonmetadata = all(lm.get(k) == mm.get(k) for k in set(lm) | set(mm) if k != model)
    manifest_equal = logical_package_manifest(l1) == logical_package_manifest(m1)
    other_differences = sorted(k for k in set(lm) | set(mm) if k != model and lm.get(k) != mm.get(k))
    if not same_normalized or lm[weights] != mm[weights] or not manifest_equal or other_differences != ["Manifest.json"]:
        raise AssertionError('The archived graph or weights differ after limited normalization')
    expected_diffs = {'com.github.apple.coremltools.source': ['torch==2.7.0+cpu', 'torch==2.7.0'],
                      'coremltools-component-torch': ['2.7.0+cpu', '2.7.0']}
    if differences != expected_diffs:
        raise AssertionError(f'Unexpected metadata differences: {differences}')
    return {'source_run': LINUX_RUN.name, 'comparison_run': MAC_RUN.name,
            'linux_b1_files': lm, 'linux_b8_files': lm8, 'mac_b1_files': mm,
            'metadata_differences': differences, 'normalized_protobuf_equal': same_normalized,
            'normalized_deterministic_protobuf_sha256': hashlib.sha256(a).hexdigest(),
            'weights_equal': lm[weights] == mm[weights], 'other_package_files_equal': same_nonmetadata,
            'other_raw_file_differences': other_differences, 'logical_package_manifest_equal': manifest_equal,
            'manifest_difference': 'Generated item UUIDs and root identifier; same file entries and root path.',
            'original_model_sha256_equal': lm[model] == mm[model],
            'scope': 'Only two known metadata values normalized in memory. All historical raw artifacts unchanged. Native experiments consume canonical Linux packages verbatim.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    result = compare()
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print('Archived model equivalence verified; native input package hashes recorded.')
