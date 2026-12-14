# Deployment-budgeted planning

CipherShape enumerates a deliberately small plan space. It chooses a supported
plan for a fixed public workload and deployment budget. It does not change the
cryptographic security target to improve a result.

| Choice | Supported alternatives | Tradeoff |
| --- | --- | --- |
| Client layout | packed vector; one ciphertext per scalar | Packing reduces uploads; scalar layout removes reduction rotations. |
| Rotation keys | direct powers of two; unit step; sparse basis | Fewer keys reduce setup bytes but compose more online rotations. |
| Multi-output work | shared graph; independent per-output lowering | Sharing reuses equal intermediates; independent lowering recomputes them. |
| Lifetime | retain; release at last use | Last-use release reduces live ciphertext storage. Combined with independent lowering it permits recomputation instead of retention. |

The Cartesian product has 24 candidate configurations. Some lower to identical
plans, especially for a single output or a layout requiring no rotations. The
planner breaks cost ties by lower live memory, then setup bytes, then a
deterministic program digest.

## Read a deployment decision

From the repository root with the current CLI installed, compare a selection, an infeasible budget and the smallest live storage budget that passes this model.

```sh
costs=benchmarks/results/development-costs.json
ciphershape plan analytics --costs "$costs" --requests 2
ciphershape plan analytics --costs "$costs" --max-live-bytes 1 --details
# The preceding command returns 2. Use the reported minimum for this retry.
ciphershape plan analytics --costs "$costs" --max-live-bytes 6561535
```

- A selected plan exits 0. Its `program_id` identifies the compiled program. Pass the same coefficients, request count and limits to `compile` or the planner variant of `demo` to reproduce that selection.
- An infeasible budget exits 2 with `status: infeasible`, a null selection and no request windows. Each rejection count refers to distinct plans. A plan can violate multiple limits. `--details` includes every requirement and limit it exceeds.
- Each `single_limit_changes` entry is the minimum value of one adjustable budget field that admits at least one candidate with all other settings fixed. An empty object offers no such change. A real run can still exceed a projection. Examine setup and workload measurements before spending more resources.
- Invalid options and malformed coefficients exit 2 with a diagnostic on stderr. Supply each planning flag once. A file declaring `"measured": true` must include all the fields in the [archived example](../benchmarks/results/development-costs.json). To explore partial overrides, omit that declaration and the remaining terms use provisional defaults.

`--requests` is the expected volume from 1 to 1,000,000, default 10. The model applies one `--upload-bytes-per-second` rate in both directions, default 10,000,000. Lowering that rate to 10,000 for analytics changes the first switch to request 703. Run `ciphershape plan --help` for the available limits. A Python caller can use `explain(workload, costs, details=True)` from `ciphershape.planner` with a custom `Budget`.

The planner checks estimated online time against both `--max-online-seconds`
and the actual evaluator timeout. Request that timeout with `--max-seconds`.
It defaults to 30 and cannot exceed the fixed 60-second native ceiling.
The JSON reports the effective `evaluation_timeout_seconds` separately
from the requested budget. A `max_native_seconds` rejection cannot be
resolved by raising a limit. For example, adding 35 seconds of fixed request
overhead to the provisional model gives a minimum timeout of 35.606 seconds
for analytics. Adding 95 instead gives no timeout remedy.

`--max-upload-bytes` and `--max-online-seconds` filter estimates only.
The worker checks actual payloads, setup size, live storage and process
memory separately. Serialization overhead and run-to-run timing variation
can invalidate a plan that fits exactly at a projected threshold.
Coefficients and bandwidth must yield finite projections for every
configuration from one through one million requests, including when the
current request count is small.

The report uses `ciphershape-plan-v1`. `cost_model` labels the supplied declaration. The digest `coefficients_sha256` covers effective coefficients including defaults, serialized as Python `json.dumps(asdict(costs), sort_keys=True)` in UTF-8. The [archive provenance](../benchmarks/results/calibration-provenance.json) instead covers the exact cost file bytes. Neither digest validates hardware, fit or forecast accuracy.

## How costs are compared

The estimated objective in seconds equals the fixed term plus the request count times the per-request term.

```text
setup_time + setup_bytes / bandwidth
+ request_count * (
    native_online_time
    + client_encryption_time + client_decryption_time
    + (request_bytes + response_bytes) / bandwidth
  )
```

The solver validates the graph once and lowers each distinct combination of layout, actual rotation steps, sharing and lifetime once. The public `choose` API retains all 24 rows in their original order. `plan` reports 16 distinct program IDs for analytics and 12 for the model. Different sharing labels can still identify the same instruction sequence for a single output.

The fixed and per-request terms are rounded as Python floats. Ranking uses their exact rational values so rounding the displayed total cannot move a tie. The difference between any two costs is affine in volume. With a fixed tie order, each winning plan therefore owns one contiguous interval. The solver finds the last winning integer by binary search. All interval endpoints are inclusive. The checks in [test_planning.py](../tests/test_planning.py) enumerate all configurations independently at the transitions.

Native online time sums measured instruction costs, per-request overhead and
rotation-key loading cost. Setup includes context and evaluation-key artifacts.
Feasibility checks cover setup bytes, upload/payload bytes, online time, live
ciphertext bytes, total memory admission and native instruction/input limits.
The total-memory estimate combines setup artifacts and live ciphertexts; it is
an admission model rather than a complete allocator model. Process peak RSS
(resident memory) is reported separately. The current launcher takes its
own worker's usage from [wait4](https://docs.python.org/3.11/library/os.html#os.wait4).
[macOS](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_resource.c)
reports bytes and [Linux](https://man7.org/linux/man-pages/man2/getrusage.2.html)
reports KiB. This removes the previous dependency on a system timing utility
and its host clock metadata. The launcher has different startup overhead.
The frozen results keep their original instrumentation.

The compiler validates shapes, interval bounds and a conservative level budget
before lowering. Plans count ciphertext and plaintext products, rotations,
relinearizations, output masks, input ciphertexts and peak live ciphertexts.
Each export includes a full-packing binary mask. Runtime traces record actual
scale and levels under OpenFHE's automatic rescaling.
Automatic rescaling/alignment is charged inside measured
OpenFHE primitive times; the trace exposes resulting levels rather than an
exact count of every internal library rescale call. Layouts are chosen at the
client boundary; this version inserts no internal layout conversions, so its
conversion count is zero. It supports no bootstrap or decryption fallback.

All reuse is confined to one stateless invocation with matching program, input,
context and key epoch. There is no server cache indexed by secret plaintext and
no cross-owner reuse. Equal public graph nodes can share within that invocation.

## Calibration and comparison

`scripts/study.py` measures development graphs at the fixed CKKS profile.
Instruction costs use medians of native trace samples. Key bytes, ciphertext
bytes and setup are measured. The marginal setup/key-loading estimators can be
noisy; raw samples and estimator notes accompany the coefficients. Defaults in
`Costs()` are uncalibrated and must be labeled as such.

The frozen confirmation study compares:

1. Packed independent per-output lowering with last-use release.
2. Packed shared lowering retaining all intermediates.
3. Tuned layout/key choices with shared lowering and last-use release.
4. Full bounded deployment-budget search.

Identical graphs, output meanings, tolerances, security parameters and hardware
apply to all four. Predictions over one and 100 requests are amortization
estimates; they are not 100 executed trials. Two changed-input requests per
variant measure first and repeated execution. The single-output model is a
negative control for multi-output sharing. A speedup or universal benefit is
not assumed.

## Relation to HEIR

[HEIR already optimizes ciphertext layouts and kernels](https://heir.dev/docs/design/layout/),
hoists conversions and deduplicates common work in rotation cost analysis.
[EVA](https://github.com/microsoft/EVA) also compiles vector arithmetic to homomorphic operations.
Packing, common-subexpression elimination and joint layout/kernel selection
are established compiler techniques. CipherShape's scoped contribution is an
explicit deployment objective over multi-output work, reusable key-basis size,
request frequency, transfer and retention/recomputation in a bounded runnable
system. It does not establish a new general layout optimizer.

There is currently no matched external HEIR measurement in the retained study.
The internal baselines are not HEIR substitutes. An external comparison requires
matching operators, scalar-output masking, precision, security, hardware and
all client/setup/transfer costs before making performance claims.
