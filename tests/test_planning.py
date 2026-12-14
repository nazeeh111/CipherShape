"""Reconcile the budget report with the archive and explicit enumeration."""
from collections import Counter
from dataclasses import asdict, replace
from itertools import product
import hashlib
import json
from pathlib import Path
import sys

import pytest

from ciphershape import cli, planner
from ciphershape.apps import analytics, trained_model
from ciphershape.graph import Workload
from ciphershape.planner import Costs, MAX_REQUESTS, choose, compile_plan, estimate, explain
from ciphershape.runtime import native, ProtocolError


ARCHIVE = Path(__file__).resolve().parents[1] / "benchmarks/results/development-costs.json"
CONFIGS = list(product(("packed", "scalar"), ("direct", "unit", "sparse"),
                       ("shared", "per-output"), ("retain", "last-use")))


@pytest.fixture(scope="module")
def costs():
    provenance = json.loads(ARCHIVE.with_name("calibration-provenance.json").read_text())
    assert hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() == provenance["costs_sha256"]
    return Costs(**json.loads(ARCHIVE.read_text()))


def with_limits(workload, **limits):
    return replace(workload, budget=replace(workload.budget, **limits))


@pytest.mark.parametrize("app,distinct", [(analytics, 16), (trained_model, 12)])
def test_one_validation_and_one_lowering_per_distinct_program(monkeypatch, app, distinct, costs):
    calls = Counter()

    def instrument(fn):
        def counted(*args):
            calls[fn.__name__] += 1
            return fn(*args)
        return counted

    w = app()
    monkeypatch.setattr(Workload, "validate", instrument(Workload.validate))
    monkeypatch.setattr(planner, "_lower", instrument(planner._lower))
    selected, rows = choose(w, costs)
    assert calls == {"validate": 1, "_lower": distinct}
    assert len(rows) == len(set(map(id, rows))) == 24
    report = explain(w, costs, details=True)
    assert report["distinct_plans"] == len({p["program_id"] for p in report["plans"]}) == distinct
    assert report["selected"]["program_id"] == selected.program_id


def exhaustive_costs(w, c):
    """Price instructions without calling estimate, choose or the interval solver."""
    for config in CONFIGS:
        plan = compile_plan(w, *config)
        instructions = Counter(line.split()[0] for line in plan.instructions)
        keys, uploads, outputs = len(plan.basis), len(plan.inputs), len(plan.outputs)
        rate = w.budget.upload_bytes_per_second
        size = c.base_setup_bytes + keys * c.rotation_key_bytes
        fixed = c.base_setup_seconds + keys * c.rotation_setup_seconds + size / rate
        each = (sum(instructions[op] * value for op, value in c.op_seconds.items())
                + c.request_base_seconds + keys * c.rotation_load_seconds
                + uploads * c.encryption_seconds_per_ciphertext
                + outputs * c.decryption_seconds_per_ciphertext
                + (uploads + outputs) * c.ciphertext_bytes / rate)
        yield fixed, each, plan.stats["peak_live_ciphertexts"] * c.live_ciphertext_bytes, size, plan.program_id


@pytest.mark.parametrize("app,rate,starts", [
    (analytics, 10_000_000, [1, 3]), (analytics, 10_000, [1, 703, 2109]),
    (trained_model, 10_000_000, [1, 19]), (trained_model, 10_000, [1, 2, 14763]),
])
def test_request_windows_match_all_configurations(app, rate, starts, costs):
    w = with_limits(app(), upload_bytes_per_second=rate)
    options = list(exhaustive_costs(w, costs))
    report = explain(w, costs)
    assert report["feasible_plans"] == report["distinct_plans"]
    windows = report["request_windows"]
    assert [x["from_requests"] for x in windows] == starts
    assert [x["through_requests"] for x in windows] == [i-1 for i in starts[1:]] + [MAX_REQUESTS]
    for window in windows:
        first, last = window["from_requests"], window["through_requests"]
        for horizon in {first, last, *range(first, min(last, first+99)+1)}:
            expected = min((f + horizon * each, live, size, key)
                           for f, each, live, size, key in options)
            assert window["program_id"] == expected[-1]
        assert choose(w, costs, first)[0].program_id == window["program_id"]
    chosen = report["selected"]
    projected = chosen["fixed_seconds"] + w.budget.requests * chosen["per_request_seconds"]
    assert chosen["total_seconds"] == projected


def test_exact_crossing_prefers_smaller_setup_when_live_storage_ties():
    # One extra rotation key costs exactly 3 seconds, saves one per request.
    costs = Costs(op_seconds={op: float(op == "rotate") for op in Costs().op_seconds},
                  rotation_setup_seconds=1, base_setup_seconds=0, rotation_key_bytes=2,
                  base_setup_bytes=1, ciphertext_bytes=1, live_ciphertext_bytes=1)
    w = with_limits(trained_model(), max_upload_bytes=1, upload_bytes_per_second=1)
    assert [(x["from_requests"], x["basis"]) for x in explain(w, costs)["request_windows"]] == [
        (1, (1,)), (4, (1, 2))]


def test_infeasible_cli_explains_smallest_valid_change_and_recovery(capsys, costs):
    args = ["plan", "analytics", "--costs", str(ARCHIVE), "--max-live-bytes"]
    assert cli.main([*args, "1", "--details"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["selected"] is None and not report["request_windows"]
    assert report["rejections"] == {"max_live_bytes": 16}
    assert all(not p["feasible"] for p in report["plans"])
    remedy = report["single_limit_changes"]["max_live_bytes"]
    assert remedy == {"limit": 1, "required": 6_561_535}
    assert cli.main([*args, "6561534"]) == 2
    capsys.readouterr()
    assert cli.main([*args, "6561535"]) == 0
    assert json.loads(capsys.readouterr().out)["selected"]["sharing"] == "per-output"
    blocked = with_limits(analytics(), max_upload_bytes=1, max_setup_bytes=1)
    assert not explain(blocked, costs)["single_limit_changes"]


def test_cli_projects_without_workers_or_writes_and_compile_selects_same_plan(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CIPHERSHAPE_NATIVE", str(tmp_path / "absent"))
    args = ["analytics", "--costs", str(ARCHIVE), "--max-live-bytes", "7873842", "--requests", "10"]
    assert cli.main(["plan", *args]) == 0
    report = json.loads(capsys.readouterr().out)
    assert not list(tmp_path.iterdir()) and "plans" not in report
    assert report["feasible_plans"] == 3
    assert report["cost_model"] == "declared-measured"
    assert report["selected"]["peak_live_bytes"] == 6_561_535

    def capture(w, plan, *args, **kwargs):
        assert asdict(w.budget) == report["budget"]
        return {"program_id": plan.program_id}

    monkeypatch.setattr(cli, "setup", capture)
    assert cli.main(["compile", *args, "--public", "public", "--private", "client"]) == 0
    assert json.loads(capsys.readouterr().out)["program_id"] == report["selected"]["program_id"]


@pytest.mark.parametrize("kwargs", [
    {"bandwidth": b} for b in [True, float("nan"), float("inf"), 1e-321, 10**400]
] + [{"requests": n} for n in [True, 0, 1.1, MAX_REQUESTS + 1]])
def test_invalid_overrides_agree_across_apis(kwargs, costs):
    w = trained_model()
    with pytest.raises(ValueError):
        estimate(compile_plan(w), costs, **kwargs)
    with pytest.raises(ValueError):
        choose(w, costs, **kwargs)


def test_public_report_uses_one_cost_snapshot(monkeypatch):
    costs = Costs()
    w = trained_model()
    expected = explain(w, costs, details=True)
    lower = planner._lower

    def during_search(*args):
        costs.op_seconds["rotate"] = 1
        return lower(*args)

    monkeypatch.setattr(planner, "_lower", during_search)
    assert explain(w, costs, details=True) == expected


def test_cli_does_not_discard_cost_declarations(tmp_path, capsys):
    incomplete = tmp_path / "partial.json"
    incomplete.write_text('{"measured": true}')
    assert cli.main(["plan", "model", "--costs", str(incomplete)]) == 2
    assert "all coefficients" in capsys.readouterr().err
    for flag, value in [("--requests", "10"), ("--costs", str(ARCHIVE))]:
        with pytest.raises(SystemExit) as error:
            cli.main(["plan", "model", flag, value, flag, value])
        assert error.value.code == 2 and "once" in capsys.readouterr().err


def test_native_meter_preserves_worker_result_and_exit_status():
    binary = Path(sys.executable)
    args = ["-I", "-c", "import sys, json; print(json.dumps({'value': 2*int(sys.stdin.read())}))"]
    result, elapsed = native(binary, args, stdin="21")
    assert result["value"] == 42 and result["peak_rss_bytes"] > 0 and elapsed > 0
    with pytest.raises(ProtocolError, match="operation failed"):
        native(binary, ["-I", "-c", "raise SystemExit(1)"])


@pytest.mark.parametrize("kw", [
    {"base_setup_seconds": 1.7e308, "rotation_setup_seconds": 1.7e308},
    {"op_seconds": {name: 1e307 for name in Costs().op_seconds}},
    {"ciphertext_bytes": 10**400},
])
def test_projection_overflow_is_a_refusal(kw):
    with pytest.raises(ValueError, match="finite range"):
        explain(analytics(), Costs(**kw))


def test_budget_limits_apply_in_both_transfer_directions(costs):
    w = analytics()
    limit = 2 * costs.ciphertext_bytes
    report = explain(with_limits(w, max_upload_bytes=limit, max_payload_bytes=limit), costs)
    assert report["status"] == "infeasible"
    assert report["single_limit_changes"] == {
        "max_payload_bytes": {"required": 7 * costs.ciphertext_bytes, "limit": limit}}
    assert explain(with_limits(w, max_upload_bytes=limit), costs)["status"] == "selected"


def test_time_remedy_round_trips_to_the_effective_evaluation_limit(tmp_path, capsys):
    path = tmp_path / "costs.json"
    path.write_text('{"request_base_seconds": 35}')
    args = ["plan", "analytics", "--costs", str(path), "--max-online-seconds", "200"]
    assert cli.main(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["evaluation_timeout_seconds"] == 30
    assert report["single_limit_changes"] == {"max_seconds": {"limit": 30, "required": 35.606}}
    key, change = next(iter(report["single_limit_changes"].items()))
    assert cli.main([*args, "--" + key.replace("_", "-"), str(change["required"])]) == 0
    recovered = json.loads(capsys.readouterr().out)
    assert recovered["selected"]["online_seconds"] == recovered["evaluation_timeout_seconds"] == 35.606


def test_fixed_native_ceiling_cannot_be_relaxed(tmp_path, capsys):
    path = tmp_path / "costs.json"
    path.write_text('{"request_base_seconds": 95}')
    for timeout in [30, 200]:
        args = ["plan", "analytics", "--costs", str(path), "--max-online-seconds", "200",
                "--max-seconds", str(timeout), "--details"]
        assert cli.main(args) == 2
        report = json.loads(capsys.readouterr().out)
        assert report["evaluation_timeout_seconds"] == min(timeout, 60)
        assert report["rejections"]["max_native_seconds"] == report["distinct_plans"]
        assert report["single_limit_changes"] == {}
        assert all(p["violations"]["max_native_seconds"]["limit"] == 60 for p in report["plans"])
        w = with_limits(analytics(), max_seconds=timeout, max_online_seconds=200)
        with pytest.raises(ValueError, match="budget"):
            choose(w, Costs(request_base_seconds=95))


@pytest.mark.parametrize("volume", [1, 7, MAX_REQUESTS])
def test_overflow_refuses_the_entire_volume_range(volume, capsys):
    args = ["plan", "analytics", "--upload-bytes-per-second", "1e-300", "--requests", str(volume)]
    assert cli.main(args) == 2
    output = capsys.readouterr()
    assert "finite range" in output.err and not output.out
    with pytest.raises(ValueError, match="finite range"):
        estimate(compile_plan(analytics()), Costs(), requests=volume, bandwidth=1e-300)
