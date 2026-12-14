"""Bounded deployment search; no claim to invent packing or graph sharing."""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from fractions import Fraction
from itertools import product
import hashlib
import json
import math
from typing import Any

from .graph import MAX_EVALUATION_SECONDS, MAX_REQUESTS, Node, Workload


@dataclass(frozen=True)
class Costs:
    """Public development calibration, seconds/bytes at fixed CKKS parameters."""
    op_seconds: dict[str, float] = field(default_factory=lambda: {
        "input": .003, "add": .002, "sub": .002, "mul": .025,
        "scale": .003, "weights": .008, "rotate": .015, "mask": .008,
    })
    base_setup_seconds: float = .4
    rotation_setup_seconds: float = .08
    base_setup_bytes: int = 8_000_000
    rotation_key_bytes: int = 3_000_000
    ciphertext_bytes: int = 1_300_000
    live_ciphertext_bytes: int = 1_300_000
    request_base_seconds: float = 0.0
    rotation_load_seconds: float = 0.0
    encryption_seconds_per_ciphertext: float = 0.0
    decryption_seconds_per_ciphertext: float = 0.0
    measured: bool = False

    def validate(self):
        if type(self.measured) is not bool:
            raise ValueError("calibration measured flag must be boolean")
        required = {"input", "add", "sub", "mul", "scale", "weights", "rotate", "mask"}
        if not isinstance(self.op_seconds, dict) or set(self.op_seconds) != required:
            raise ValueError("calibration requires every supported operation")
        times = [*self.op_seconds.values(), self.base_setup_seconds, self.rotation_setup_seconds,
                 self.request_base_seconds, self.rotation_load_seconds,
                 self.encryption_seconds_per_ciphertext, self.decryption_seconds_per_ciphertext]
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < math.inf for v in times):
            raise ValueError("calibration times must be finite and nonnegative")
        sizes = [self.base_setup_bytes, self.rotation_key_bytes, self.ciphertext_bytes, self.live_ciphertext_bytes]
        if any(type(v) is not int or v <= 0 for v in sizes):
            raise ValueError("calibration byte counts must be positive integers")


@dataclass(frozen=True)
class Plan:
    version: int
    workload: str
    layout: str
    basis: tuple[int, ...]
    sharing: str
    retention: str
    instructions: tuple[str, ...]
    # Maps a ciphertext index to public input name and optional element index.
    inputs: tuple[tuple[str, int | None], ...]
    outputs: tuple[str, ...]
    stats: dict[str, Any]

    @property
    def program_id(self) -> str:
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()

    def text(self) -> str:
        return "\n".join(self.instructions) + "\n"


def compile_plan(w: Workload, layout: str = "packed", basis_kind: str = "direct",
                 sharing: str = "shared", retention: str = "last-use") -> Plan:
    w.validate()
    if layout not in {"packed", "scalar"} or basis_kind not in {"direct", "unit", "sparse"}:
        raise ValueError("unsupported layout/key basis")
    if sharing not in {"shared", "per-output"} or retention not in {"retain", "last-use"}:
        raise ValueError("unsupported sharing/schedule")
    return _lower(w, layout, _basis(w, layout, basis_kind), sharing, retention)


def _basis(w, layout, basis_kind):
    n = max(x.shape[0] for x in w.inputs)
    rotations = tuple(1 << i for i in range(n.bit_length() - 1)) if layout == "packed" else ()
    basis = rotations if basis_kind == "direct" else ((1,) if rotations else ())
    if basis_kind == "sparse" and len(rotations) > 1:
        basis = (1, rotations[-1])
    return basis


def _lower(w, layout, basis, sharing, retention):
    """Lower one already validated workload with its actual rotation steps."""
    lines: list[str] = []
    incoming: list[tuple[str, int | None]] = []
    incoming_index: dict[tuple[str, int | None], int] = {}
    memo: dict[Node, tuple[int, ...]] = {}
    next_id = 0

    def emit(op: str, *args: Any) -> int:
        nonlocal next_id
        i = next_id
        next_id += 1
        lines.append(" ".join(map(str, (op, i, *args))))
        return i

    def rotate(a: int, step: int) -> int:
        # Positive public steps; compose only keys actually exported.
        while step:
            k = max(x for x in basis if x <= step)
            a = emit("rotate", a, k)
            step -= k
        return a

    def lower(node: Node) -> tuple[int, ...]:
        if node in memo:
            return memo[node]
        op = node.op
        if op == "input":
            indices = range(node.shape[0]) if layout == "scalar" else (None,)
            result = []
            for elem in indices:
                binding = (str(node.value), elem)
                if binding not in incoming_index:
                    incoming_index[binding] = len(incoming)
                    incoming.append(binding)
                result.append(emit("input", incoming_index[binding]))
        elif op in {"add", "sub", "mul"}:
            a, b = (lower(x) for x in node.args)
            result = [emit(op, x, y) for x, y in zip(a, b, strict=True)]
        elif op == "scale":
            result = [emit("scale", x, repr(node.value)) for x in lower(node.args[0])]
        elif op == "weights":
            a = lower(node.args[0])
            if layout == "scalar":
                result = [emit("scale", x, repr(v)) for x, v in zip(a, node.value, strict=True)]
            else:
                result = [emit("weights", a[0], len(node.value), *map(repr, node.value))]
        elif op == "sum":
            a = list(lower(node.args[0]))
            if layout == "scalar":
                while len(a) > 1:
                    a = [emit("add", a[i], a[i+1]) for i in range(0, len(a), 2)]
                result = a
            else:
                x = a[0]
                size = node.args[0].shape[0]
                for step in (1 << i for i in range(size.bit_length() - 1)):
                    x = emit("add", x, rotate(x, step))
                result = [x]
        else:
            raise ValueError(f"unsupported op: {op}")
        memo[node] = tuple(result)
        return tuple(result)

    for index, (_, node) in enumerate(w.outputs):
        if sharing == "per-output":
            memo.clear()
        result = lower(node)
        if len(result) != 1:
            raise ValueError("only scalar endpoints supported")
        masked = emit("mask", result[0])
        lines.append(f"output {masked} {index}")

    def dependencies(line: str) -> list[int]:
        p = line.split()
        if p[0] in {"add", "sub", "mul"}:
            return [int(p[2]), int(p[3])]
        if p[0] in {"scale", "weights", "rotate", "mask"}:
            return [int(p[2])]
        if p[0] == "output":
            return [int(p[1])]
        return []

    uses = Counter(x for line in lines for x in dependencies(line))
    scheduled: list[str] = []
    live: set[int] = set()
    peak = 0
    counts: Counter[str] = Counter()
    for line in lines:
        p = line.split()
        op, i = p[0], int(p[1])
        scheduled.append(line)
        counts[op] += 1
        if op != "output":
            live.add(i)
        peak = max(peak, len(live))
        for dep in dependencies(line):
            uses[dep] -= 1
            if uses[dep] == 0 and retention == "last-use":
                scheduled.append(f"drop {dep}")
                live.remove(dep)
    return Plan(1, w.name, layout, basis, sharing, retention, tuple(scheduled),
                tuple(incoming), tuple(name for name, _ in w.outputs),
                {"counts": dict(counts), "peak_live_ciphertexts": peak,
                 "ciphertext_inputs": len(incoming), "rotation_keys": len(basis),
                 "rescale_policy": "OpenFHE FLEXIBLEAUTO; actual levels in native trace",
                 "relinearizations": counts["mul"], "output_masks": counts["mask"],
                 "layout_conversions": 0, "security": "HEStd_128_classic",
                 "depth": 4, "scale_bits": 45, "slots": "ring_dimension/2"})


def _snapshot(costs: Costs) -> Costs:
    # Use the same coefficients for every candidate and the report digest.
    if isinstance(costs.op_seconds, dict):
        costs = replace(costs, op_seconds=dict(costs.op_seconds))
    costs.validate()
    return costs


def estimate(plan: Plan, costs: Costs, requests: int = 10,
             bandwidth: float = 10_000_000) -> dict[str, float]:
    """Project one plan from rates finite across the complete supported horizon."""
    if (type(requests) is not int or not 1 <= requests <= MAX_REQUESTS or
            type(bandwidth) not in (int, float) or not 0 < bandwidth <= 1e12):
        raise ValueError("invalid deployment horizon/bandwidth")
    return _price(plan, _snapshot(costs), requests, bandwidth)[0]


def _price(plan, costs, requests, bandwidth):
    try:
        return _project(plan, costs, requests, bandwidth)
    except OverflowError as exc:
        raise ValueError("deployment cost projection exceeds finite range") from exc


def _project(plan, costs, requests, bandwidth):
    online = (sum(count * costs.op_seconds.get(op, 0) for op, count in plan.stats["counts"].items()) +
              costs.request_base_seconds + len(plan.basis) * costs.rotation_load_seconds)
    setup_bytes = costs.base_setup_bytes + len(plan.basis) * costs.rotation_key_bytes
    upload = len(plan.inputs) * costs.ciphertext_bytes
    output = len(plan.outputs) * costs.ciphertext_bytes
    setup = costs.base_setup_seconds + len(plan.basis) * costs.rotation_setup_seconds
    fixed = setup + setup_bytes / bandwidth
    per_request = (online + len(plan.inputs) * costs.encryption_seconds_per_ciphertext +
                   len(plan.outputs) * costs.decryption_seconds_per_ciphertext + (upload + output) / bandwidth)
    total = fixed + requests * per_request
    # All terms are nonnegative. Validate the largest volume before claiming
    # intervals that the same inputs could not evaluate at their endpoints.
    if not math.isfinite(fixed + MAX_REQUESTS * per_request):
        raise ValueError("deployment cost projection exceeds finite range for 1–1,000,000 requests")
    estimate = {
        "setup_bytes": setup_bytes,
        "request_bytes": upload,
        "response_bytes": output,
        "online_seconds": online,
        "peak_live_bytes": plan.stats["peak_live_ciphertexts"] * costs.live_ciphertext_bytes,
        "total_seconds": total,
        "requests": requests,
        "calibrated": costs.measured,
    }
    return estimate, fixed, per_request


def _violations(plan, estimate, budget):
    checks = {
        "max_setup_bytes": (estimate["setup_bytes"], budget.max_setup_bytes),
        "max_upload_bytes": (estimate["request_bytes"], budget.max_upload_bytes),
        "max_payload_bytes": (max(estimate["request_bytes"], estimate["response_bytes"]), budget.max_payload_bytes),
        "max_live_bytes": (estimate["peak_live_bytes"], budget.max_live_bytes),
        "max_memory_bytes": (estimate["peak_live_bytes"] + estimate["setup_bytes"], budget.max_memory_bytes),
        "max_instructions": (len(plan.instructions), 4096),
        "max_inputs": (len(plan.inputs), 256),
        "max_online_seconds": (estimate["online_seconds"], budget.max_online_seconds),
        "max_seconds": (estimate["online_seconds"], budget.max_seconds),
        "max_native_seconds": (estimate["online_seconds"], MAX_EVALUATION_SECONDS),
    }
    return {key: {"required": value, "limit": limit}
            for key, (value, limit) in checks.items() if value > limit}


@dataclass
class _Option:
    plan: Plan
    program_id: str
    row: dict
    violations: dict
    fixed: Fraction
    per_request: Fraction

    def rank(self, requests):
        return (self.fixed + requests * self.per_request, self.row["peak_live_bytes"],
                self.row["setup_bytes"], self.program_id)

    def summary(self):
        return {**self.row, "program_id": self.program_id, "fixed_seconds": float(self.fixed),
                "per_request_seconds": float(self.per_request), "violations": self.violations}


def _search(w, costs, requests=None, bandwidth=None):
    budget = w.budget
    if requests is not None or bandwidth is not None:
        budget = replace(budget, requests=budget.requests if requests is None else requests,
                         upload_bytes_per_second=budget.upload_bytes_per_second if bandwidth is None else bandwidth)
        w = replace(w, budget=budget)
    w.validate()
    options = {}
    rows = []
    for layout, kind, share, retain in product(("packed", "scalar"), ("direct", "unit", "sparse"),
                                              ("shared", "per-output"), ("retain", "last-use")):
        key = layout, _basis(w, layout, kind), share, retain
        if key not in options:
            plan = _lower(w, *key)
            e, fixed, per_request = _price(plan, costs, budget.requests, budget.upload_bytes_per_second)
            violations = _violations(plan, e, budget)
            row = {"layout": layout, "basis": plan.basis, "sharing": share,
                   "retention": retain, "feasible": not violations, **e}
            options[key] = _Option(plan, plan.program_id, row, violations, Fraction(fixed), Fraction(per_request))
        # Keep all 24 configurations in the established choose() interface.
        rows.append(options[key].row.copy())
    return list(options.values()), rows, budget


def _winner(feasible, requests):
    return min(feasible, key=lambda item: item.rank(requests))


def choose(w: Workload, costs: Costs, requests: int | None = None,
           bandwidth: float | None = None) -> tuple[Plan, list[dict[str, Any]]]:
    options, rows, budget = _search(w, _snapshot(costs), requests, bandwidth)
    feasible = [option for option in options if not option.violations]
    if not feasible:
        raise ValueError("no supported plan meets deployment budget")
    return _winner(feasible, budget.requests).plan, rows


def _windows(feasible):
    # The exact affine cost of each plan wins on a single interval. Constant
    # tie-breaks make one endpoint inclusive. Find the last winning integer.
    start = 1
    while start <= MAX_REQUESTS:
        winner = _winner(feasible, start)
        last, high = start, MAX_REQUESTS
        while last < high:
            mid = (last + high + 1) // 2
            if _winner(feasible, mid) is winner:
                last = mid
            else:
                high = mid - 1
        yield {"from_requests": start, "through_requests": last, "program_id": winner.program_id,
               **{field: winner.row[field] for field in ("layout", "basis", "sharing", "retention")}}
        start = last + 1


def explain(w: Workload, costs: Costs, *, details=False) -> dict:
    """Estimate the requested deployment and explain choices without native setup."""
    costs = _snapshot(costs)
    options, rows, budget = _search(w, costs)
    feasible = [option for option in options if not option.violations]
    violations = Counter(key for option in options for key in option.violations)
    # A single-cap remedy is real only if every other public limit already fits.
    remedies = {}
    for option in options:
        if len(option.violations) == 1:
            key, info = next(iter(option.violations.items()))
            if not hasattr(budget, key):
                continue  # Fixed compiler bounds and native evaluation ceiling.
            try:
                replace(budget, **{key: info["required"]}).validate()
            except ValueError:
                continue
            if key not in remedies or info["required"] < remedies[key]["required"]:
                remedies[key] = info
    report = {
        "schema": "ciphershape-plan-v1",
        "status": "selected" if feasible else "infeasible",
        "workload": w.name,
        "cost_model": "declared-measured" if costs.measured else "provisional",
        "coefficients_sha256": hashlib.sha256(json.dumps(asdict(costs), sort_keys=True).encode()).hexdigest(),
        "budget": asdict(budget),
        "evaluation_timeout_seconds": budget.evaluation_timeout_seconds,
        "max_native_seconds": MAX_EVALUATION_SECONDS,
        "configurations": len(rows),
        "distinct_plans": len(options),
        "feasible_plans": len(feasible),
        "selected": _winner(feasible, budget.requests).summary() if feasible else None,
        "request_windows": list(_windows(feasible)) if feasible else [],
        "rejections": dict(violations),
        "single_limit_changes": {} if feasible else remedies,
        "scope": "Public cost projection only. No setup, input evaluation or measurement was performed.",
    }
    if details:
        report["plans"] = [option.summary() for option in options]
    return report
