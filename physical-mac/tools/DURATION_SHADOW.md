# Optional host-duration shadow replay (local diagnostic)

At the project owner's request, retain **Kalman as the primary prediction** and
log the fixed stochastic jump/reset predictor, rolling-four benchmark, and
fixed training median (non-temporal MAE-aligned null) for later backtesting. This does not select a model from its eventual error. It
does not modify the recorder, any measurement, a gate, clock acceptance or a
placement claim. No new capture, Core ML invocation, executable, permission,
network request or CI job is involved.

## One entry point for existing receipts

This is an opt-in, separate step **after a benchmark has completed**. It is
not enabled by, and is not applicable to, the six-call PID clock-control
experiment. This diagnostics-only change does not add the historical
64-call hosted panel producer to main: use the panel route below only for
a compatible verified recording already available from a suitable workflow.
Alternatively use the existing untraced cell or a bounded duration stream
when appropriate; neither starts any benchmark.

From the repository root, after the ordinary workflow has completed, use:

```bash
python3 -B physical-mac/tools/duration_shadow.py panel \
  --receipt /path/to/compatibility-receipt/one-hosted-cpu.json \
  --sha256 <verified-panel-file-SHA256> \
  --build-sha256 <verified-BUILD.json-SHA256> \
  --recording-id H023 \
  --out /path/to/new-duration-shadow
```

This is the existing hosted ten-model CPU_ONLY panel format. The companion
`BUILD.json` in the same directory supplies the reported build OS and source
commit; or provide its path with `--build`. Its expected digest is also
required and checked against the exact bytes read. Build OS is reported
companion metadata, not independently authenticated by these hashes. The current panel has 64 measured
calls per model, already timed: **no additional warmup is removed**. It checks
the exact 10-model roster, source commit, unique bindings, vector indices and
digest forms, distinct inputs, exact flags, policy, per-call binding and
positive ordered duration arithmetic. A matching panel receipt is not a new
oracle, freshness or hardware validation. The expected SHA-256 must come from
the independently checked private receipt/record; hashing an untrusted file
yourself does not authenticate it. This adapter does not independently
reconstruct model, compiler, host or vectors. Legacy panels without the
current per-call binding field are unsupported here rather than weakened.

For an existing untraced cell with a verified 72-call receipt:

```bash
python3 -B physical-mac/tools/duration_shadow.py untraced \
  --cell /path/to/verified-cell \
  --sha256 <verified-untraced.json-SHA256> \
  --recording-id P004 \
  --out /path/to/new-duration-shadow
```

Reads only `untraced.json`, `binding.json` and `vectors/expected.json`.
Validates the binding-file hash, exact ordered calls, repeated vector schedule
and input/actual digests against the supplied expected file. It removes the
first eight warmup calls, as the original report does, and then uses the
remaining 64. Requested policy is included in the summary as metadata only.
The cohort is labelled UNTRACED_CELL, not physical hardware, because this
receipt cannot independently establish whether it ran on a physical Mac.

Both commands create a **new** private output directory (0700) containing
`predictions.jsonl`, `truth.jsonl` and `summary.json` (0600). A failed/incomplete
replay never writes a successful summary and may leave partial logs (one
forecast without truth); do not reuse that directory. The diagnostic exit
status is separate from the original run. No original file is modified.
Use a fresh caller-assigned pseudonym per distinct recording in your local
collection (H followed by 3–6 digits for a hosted panel; P for an untraced
cell; S for stream). Never use a private actual recording identifier or reuse a
pseudonym for different recordings. For an exact repeat of the same recording,
use the same pseudonym in a new output directory to compare bytes. There is
no cross-directory global ID registry; this namespace is the caller’s.
Prediction and truth join on synthetic recording ID, cohort, model and
zero-based index in the **timed** sequence (40–63). No absolute timestamps,
private paths, raw identifiers, digest strings or input/output values are
emitted. The per-call truth line contains only duration, method errors and
probabilistic score/interval status.

## Numerical policy

One 40-call training fit per series; sample mean and SD for the Gaussian prior,
noise SD from the median absolute deviation of the 39 training first differences
about their median divided by 0.67448975√2. Prior then replayed over training
(empirical Bayes). Kalman matched gradual latent rho=15/16, observation variance
from the fixed training noise; stochastic shadow redraws a level independently
with fixed probability 1/16 at each next call, retaining exact Gaussian
run-length mixture components and using log-sum-exp. Rolling4 uses the four
strictly previous durations. The fixed median uses exactly the first 40
timed durations (after any documented warmup removal), in µs; it stays
unchanged throughout the held-out suffix. Forecasts include Kalman's 90% Gaussian
predictive interval and SD, exact jump-mixture predictive mean and SD (not a
Gaussian interval for the mixture), rolling mean and `fixed_median_us`.
Truth logs the fixed-median absolute error under `fixed_median`; the summary
reports its MAE/RMSE like the other methods. No density or predictive interval
is assigned to either point-only benchmark. Truth scores MAE/RMSE,
Kalman and jump predictive negative log density in µs units, Kalman interval
misses. Degenerate training noise or variance is rejected rather than
disguised with a tuned correction. No refit on the remaining 24 calls.

The code write/flushes prediction **before consuming the next observation**
and requires an ordered next/observe transaction. Archived replay is a logical
ordering check over a static file, not live time-stamped forecasting, and JSON
decoding necessarily reads the receipt bytes before replay. No observation
timestamps or device-clock bridge are inferred. Negative log density is a
proper score in stated units (not a probability). Extreme thin-tail Gaussian
misses can dominate scores. A better predictive score does not prove jumps,
stationarity, attribution, independent sensors, actual device placement or
absence of fallback. All results remain descriptive.

## Future duration-only stream

An external caller may feed a bounded ordered duration-only stream, without
integrating the diagnostic into the timed measurement path:

```bash
python3 -B physical-mac/tools/duration_shadow.py stream \
  --recording-id S020 --model W8 --count 24 --out /path/to/new-duration-shadow < durations.ndjson
```

Each line contains exactly `{"index":0,"duration_ns":230000}` with actual successive
integer index and positive integer duration. First 40 records calibrate; next
declared count (1–1024) are observations, followed by EOF. The tool emits and
flushes the forecast before reading each next held-out record. Duplicate,
missing, malformed, out-of-order and extra records refuse completion. The
stream interface is separate from measured workload: **do not** pace a
benchmarked prediction on diagnostic computation or logger I/O. There is no
live recorder hook, scheduling, intervention or external timestamp authority.

The numerical state machine is adapted from the independently audited private
Mac-Timing-Kalman-and-Jump-Log-01 kit. Portable regression tests:

```bash
python3 -B -m unittest discover -s physical-mac/tests -p test_duration_shadow.py -v
```
