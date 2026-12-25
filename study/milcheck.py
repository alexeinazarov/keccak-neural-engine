"""Small, fail-closed interpreter for the emitted straight-line MIL subset.
This is independent offline inspection of saved bytes, never Apple inference.
"""

import json
import struct
from collections import Counter
from pathlib import Path

import coremltools as ct
import numpy as np
from coremltools.proto import MIL_pb2


def shape_and_type(v):
    t = v.type.tensorType
    s = tuple(d.constant.size for d in t.dimensions)
    assert len(s) == t.rank and all(s)
    return s, np.dtype(MIL_pb2.DataType.Name(t.dataType).lower())


def readval(v, blob):
    s, dt = shape_and_type(v)
    if v.HasField("blobFileValue"):
        b = v.blobFileValue
        assert b.fileName == "@model_path/weights/weight.bin"
        magic, tag, n, p = struct.unpack_from("<IIQQ", blob, b.offset)
        assert magic == 0xDEADBEEF and n == dt.itemsize * int(np.prod(s))
        assert p + n <= len(blob)
        a = np.frombuffer(blob[p : p + n], dtype=dt)
    else:
        msg = v.immediateValue.tensor
        [(field, data)] = msg.ListFields()
        if field.name == "bytes":
            a = np.frombuffer(data.values, dtype=dt)
        else:
            a = np.array(data.values, dtype=dt)
    return a.reshape(s)


def eval_op(o, a):
    x = a.get("x")
    if o in ("gather", "gather_along_axis"):
        axis = int(a["axis"])
        i = a["indices"]
        assert (i >= 0).all() and i.max() < x.shape[axis] and int(a.get("batch_dims", 0)) == 0
        return (np.take if o == "gather" else np.take_along_axis)(x, i, axis=axis)
    if o == "reshape":
        return x.reshape(tuple(a["shape"]))
    if o == "transpose":
        return x.transpose(tuple(a["perm"]))
    if o == "concat":
        assert not a.get("interleave", False)
        return np.concatenate(a["values"], axis=int(a["axis"]))
    if o == "slice_by_index":

        def val(key, i):
            return None if a.get(key + "_mask", [False] * x.ndim)[i] else int(a[key][i])

        sl = tuple(
            slice(val("begin", i), val("end", i), int(a.get("stride", [1] * x.ndim)[i]))
            for i in range(x.ndim)
        )
        y = x[sl]
        return (
            y.squeeze(axis=tuple(np.nonzero(a["squeeze_mask"])[0])) if "squeeze_mask" in a else y
        )
    if o == "matmul":
        assert not a["transpose_x"] and not a["transpose_y"]
        return np.matmul(x, a["y"])
    if o == "floor":
        return np.floor(x)
    if o == "abs":
        return np.abs(x)
    if o == "identity":
        return x
    if o in ("add", "sub", "mul"):
        return {"add": np.add, "sub": np.subtract, "mul": np.multiply}[o](x, a["y"])
    raise ValueError(o)


class Saved:
    def __init__(self, name):
        root = Path("graphs", name, "model.mlpackage")
        spec = ct.utils.load_spec(str(root))
        f = spec.mlProgram.functions["main"]
        block = f.block_specializations[f.opset]
        [v] = f.inputs
        self.shape, self.dtype = shape_and_type(v)
        self.input = v.name
        [self.output] = block.outputs
        assert (
            spec.description.input[0].name == v.name
            and spec.description.output[0].name == self.output
        )
        for io in [spec.description.input[0], spec.description.output[0]]:
            assert tuple(io.type.multiArrayType.shape) == self.shape
            assert io.type.multiArrayType.dataType == 65552  # FLOAT16
        blobfile = root / "Data/com.apple.CoreML/weights/weight.bin"
        blob = blobfile.read_bytes() if blobfile.exists() else b""
        self.const = {}
        self.ops = []
        sizes = {self.input: int(np.prod(self.shape)) * self.dtype.itemsize}
        dep = {self.input}
        uses = Counter()
        for op in block.operations:
            assert not op.blocks
            [o] = op.outputs
            n = o.name
            assert n not in sizes
            if op.type == "const":
                c = readval(op.attributes["val"], blob)
                self.const[n] = c
                sizes[n] = c.nbytes
                continue
            args = {k: [b.name for b in x.arguments] for k, x in op.inputs.items()}
            refs = sum(args.values(), [])
            assert all(i in sizes for i in refs)
            if dep.intersection(refs):
                dep.add(n)
            shape, dt = shape_and_type(o)
            assert dt == np.float16
            sizes[n] = dt.itemsize * int(np.prod(shape))
            self.ops.append((op.type, args, n, shape, dt, refs))
            uses.update(refs)
        assert self.output in dep
        # Conservative materialize-all logical traffic and producer/last-consumer lifetimes.
        live = peak = total = traffic = 0
        for typ, args, n, s, dt, refs in self.ops:
            traffic += sizes[n] + sum(sizes[r] for r in refs)
            if n != self.output:
                live += sizes[n]
                total += sizes[n]
                peak = max(peak, live)
            for r in refs:
                uses[r] -= 1
                if not uses[r] and r != self.input and r not in self.const:
                    live -= sizes[r]
        assert live == 0
        self.stats = dict(
            input=self.input,
            output=self.output,
            shape=list(self.shape),
            dtype=self.dtype.name,
            ops=len(self.ops),
            const_ops=len(self.const),
            input_dependent=len(dep) - 1,
            types=dict(Counter(t[0] for t in self.ops)),
            constants_B=sum(x.nbytes for x in self.const.values()),
            peak_temp_B=peak,
            total_temp_B=total,
            logical_io_B=traffic,
            package_B=sum(p.stat().st_size for p in root.rglob("*") if p.is_file()),
        )

    def __call__(self, x, binary=False, watch=None):
        assert x.shape == self.shape and x.dtype == self.dtype
        v = {**self.const, self.input: x}
        for typ, args, n, s, dt, refs in self.ops:
            a = {k: ([v[r] for r in rs] if k == "values" else v[rs[0]]) for k, rs in args.items()}
            y = eval_op(typ, a)
            assert y.dtype == dt and y.shape == s, (n, typ, y.dtype, y.shape, dt, s)
            if binary:
                ok = (y == 0) | (y == 1)
                if typ == "sub":
                    ok |= y == -1
                assert ok.all(), (typ, n)
            if watch is not None:
                watch(typ, n, y)
            v[n] = y
        return v[self.output]


def search_audit():
    from probes import corpus, pack

    raw, out = corpus()
    rows = json.loads(Path("results/search.json").read_text())
    d = {}
    for name, r in rows.items():
        m = Saved(name)
        a, b = pack(raw, r["k"]).numpy(), pack(out, r["k"]).numpy()
        for i in range(0, len(a), r["batch"]):
            y = m(a[i : i + r["batch"]], binary=r["k"] == 1)
            np.testing.assert_array_equal(b[i : i + r["batch"]], y)
        d[name] = dict(m.stats, offline_cases=len(a), median_us=r["median_us"], k=r["k"])
        if name == "flat":
            ix = m.const[m.ops[0][1]["indices"][0]]
            assert sorted(ix.tolist()) == list(range(1600))
            print("flat index dtype and range", ix.dtype, ix.min(), ix.max())
            Path("results/flat_indices.json").write_text(json.dumps(ix.tolist()))
        print(name, d[name], flush=True)

    def frontier(keys):
        def dominates(r, s):
            return all(r[k] <= s[k] for k in keys) and any(r[k] < s[k] for k in keys)

        return [name for name, r in d.items() if not any(dominates(v, r) for v in d.values())]

    keys = ["ops", "peak_temp_B", "logical_io_B"]
    p = dict(
        static=frontier(keys),
        with_cpu=frontier(keys + ["median_us"]),
        with_const_cpu=frontier(keys + ["median_us", "constants_B"]),
    )
    Path("results/mil.json").write_text(json.dumps(dict(candidates=d, pareto=p), indent=2))
    print(p)


if __name__ == "__main__":
    search_audit()
