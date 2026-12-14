"""Task-centered command line: declare, compile, encrypt, evaluate, decrypt."""
from __future__ import annotations
import argparse
from contextlib import nullcontext
from dataclasses import asdict, replace
import json
from pathlib import Path
import sys
import time

from . import __version__
from .apps import analytics, analytics_reference, trained_model, model_reference, model_task_accuracy
from .graph import Workload, evaluate
from .planner import Costs, Plan, choose, compile_plan, explain
from .runtime import (ProtocolError, setup, encrypt, evaluate_server, decrypt,
                      read_json, write_json, binary_dir, folder_bytes)
from .api import local_endpoint, evaluate_http
from .artifacts import CleanupPending, recover_artifacts


_LIMITS = {
    "requests": (int, "Expected request count used for planning (1 to 1,000,000)"),
    "upload_bytes_per_second": (float, "Transfer rate in bytes/s for setup, requests and responses"),
    "max_live_bytes": (int, "Peak live ciphertext storage limit in bytes"),
    "max_setup_bytes": (int, "Public setup size limit in bytes"),
    "max_upload_bytes": (int, "Estimated request upload limit in bytes"),
    "max_payload_bytes": (int, "Size limit in bytes for either request or response"),
    "max_memory_bytes": (int, "Memory limit in bytes, including public setup in the estimate"),
    "max_online_seconds": (float, "Estimated online evaluation limit per request in seconds"),
    "max_seconds": (float, "Evaluator timeout in seconds (default 30, capped at 60)"),
}


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} may only be supplied once")
        setattr(namespace, self.dest, values)


def _deployment_options(parser):
    parser.add_argument("--costs", type=Path, action=_Once,
                        help="Public cost coefficients in JSON. Defaults are provisional.")
    for name, (kind, description) in _LIMITS.items():
        parser.add_argument("--" + name.replace("_", "-"), type=kind, action=_Once, help=description)


def application(name: str, limits=None) -> Workload:
    workload = analytics() if name == "analytics" else trained_model()
    if limits:
        return replace(workload, budget=replace(workload.budget, **limits))
    return workload


def default_inputs(name: str, changed: bool = False) -> dict:
    if name == "analytics":
        return {"x": [-.8, -.5, -.1, .2, .3, .5, .7, .9] if not changed else [.9, .7, .5, .3, .2, -.1, -.5, -.8],
                "y": [.1, -.2, .3, -.4, .5, -.6, .7, -.8]}
    return {"features": [.2, -.4, .6, -.8] if not changed else [-.7, .3, .1, .9]}


def load_plan(public: Path) -> Plan:
    p = read_json(public / "plan.json")
    p["basis"] = tuple(p["basis"])
    p["instructions"] = tuple(p["instructions"])
    p["inputs"] = tuple(tuple(x) for x in p["inputs"])
    p["outputs"] = tuple(p["outputs"])
    return Plan(**p)


def run_demo(app: str, destination: Path, costs: Costs | None = None,
             variant: str = "planner", changed: bool = False, transport: str = "http",
             *, on_prepared=None, limits=None) -> dict:
    if limits and variant != "planner":
        raise ValueError("deployment options require the planner variant")
    w = application(app, limits)
    start = time.perf_counter()
    if variant == "planner":
        plan, candidates = choose(w, costs or Costs())
    else:
        plan = compile_plan(w, sharing="per-output" if variant == "independent" else "shared",
                            retention="retain" if variant == "naive" else "last-use")
        candidates = []
    compilation = time.perf_counter() - start
    if destination.exists():
        raise ProtocolError("demo destination must be new")
    destination.mkdir(mode=0o700, parents=True)
    pub, priv = destination / "server", destination / "client/private"
    manifest = setup(w, plan, pub, priv, on_prepared=on_prepared)
    inp = default_inputs(app, changed)
    runs = []
    with local_endpoint(pub) if transport == "http" else nullcontext(None) as endpoint:
        for i in range(2):
            if i:
                inp = default_inputs(app, not changed)
            request, response = destination / f"request-{i}", destination / f"response-{i}"
            begin = time.perf_counter()
            enc = encrypt(w, plan, pub, priv, inp, request, on_prepared=on_prepared)
            server = (evaluate_http(endpoint[0], endpoint[1], request, response,
                                    public=pub, on_prepared=on_prepared) if endpoint else
                      evaluate_server(pub, request, response, on_prepared=on_prepared))
            answers, dec = decrypt(pub, priv, request, response)
            reference = (analytics_reference if app == "analytics" else model_reference)(inp)
            approximated = evaluate(w, inp)
            approximation_error = max(abs(reference[k] - approximated[k]) for k in reference)
            encryption_error = max(abs(approximated[k] - answers[k]) for k in reference)
            passed = approximation_error + encryption_error <= w.tolerance and dec["max_nonresult_slot"] <= w.tolerance
            runs.append({**enc, **server, **dec,
                         "request": i, "inputs_changed": bool(i), "original_float": reference,
                         "approximated_plaintext": approximated, "decrypted": answers,
                         "approximation_error": approximation_error, "encryption_error": encryption_error,
                         "accepted": passed, "end_to_end_seconds": time.perf_counter() - begin})
    result = {"application": app, "variant": variant, "program_id": plan.program_id,
              "parameters": manifest["parameters"], "plan": {"layout": plan.layout,
              "basis": plan.basis, "sharing": plan.sharing, "retention": plan.retention, "stats": plan.stats},
              "compilation_seconds": compilation, "setup_seconds": manifest["setup_seconds"],
              "setup_bytes": folder_bytes(pub), "runs": runs, "candidates": candidates,
              "calibrated": bool(costs and costs.measured), "accepted": all(x["accepted"] for x in runs)}
    result["transport"] = transport
    if app == "model":
        result["task_accuracy"] = model_task_accuracy()
    # This evidence contains answers and therefore stays on the client.
    write_json(destination / "client/report.json", result)
    if not result["accepted"]:
        raise ProtocolError("numerical contract failed; see client report")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ciphershape",
        description="Compile small numerical endpoints for encrypted OpenFHE evaluation.",
        epilog="Exit 0: success; 2: refusal/failure; 3: artifacts published, cleanup pending; 130: interrupted. Use a new destination for each run. Recover only the exact journal named by an interrupted attempt.")
    parser.add_argument("--version", action="version", version=f"CipherShape {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser(
        "plan", help="compare estimated costs and request ranges without native setup",
        description="Plan from public shapes and costs alone. No workers or private inputs are required. "
                    "Exit 0 for a selection, 2 for invalid input or an infeasible budget.")
    p.add_argument("application", choices=["analytics", "model"])
    p.add_argument("--details", action="store_true", help="Include each distinct plan and every exceeded limit")
    _deployment_options(p)
    p = sub.add_parser("demo", help="run both changed-input requests and verify three numerical paths locally",
        description="Run two synthetic requests through the native client/server workers. The client compares original float, compiled plaintext and decrypted results. No plaintext fallback.")
    p.add_argument("application", choices=["analytics", "model"])
    p.add_argument("--out", type=Path, required=True, help="New directory for this run; existing paths are refused")
    p.add_argument("--variant", choices=["planner", "independent", "naive", "tuned"], default="planner")
    p.add_argument("--transport", choices=["http", "file"], default="http",
        help="http: authenticated loopback demo (default); file: local file exchange")
    _deployment_options(p)
    p = sub.add_parser("compile", help="select a public plan and create separated client/server artifacts")
    p.add_argument("application", choices=["analytics", "model"])
    p.add_argument("--public", type=Path, required=True, help="New server-side public artifact directory")
    p.add_argument("--private", type=Path, required=True, help="New client-only key directory; keep this on the client")
    _deployment_options(p)
    p = sub.add_parser("encrypt", help="client: validate private JSON and create ciphertext request")
    p.add_argument("application", choices=["analytics", "model"])
    p.add_argument("--public", type=Path, required=True)
    p.add_argument("--private", type=Path, required=True)
    p.add_argument("--input", type=Path, required=True, help="Client-side input JSON; never send this file to the server")
    p.add_argument("--request", type=Path, required=True, help="New ciphertext request directory")
    p = sub.add_parser("evaluate", help="server: evaluate ciphertext request, without client files")
    p.add_argument("--public", type=Path, required=True)
    p.add_argument("--request", type=Path, required=True)
    p.add_argument("--response", type=Path, required=True)
    p = sub.add_parser("decrypt", help="client: decrypt returned endpoints locally")
    for name in ["public", "private", "request", "response"]:
        p.add_argument("--" + name, type=Path, required=True)
    p = sub.add_parser("recover", help="discard one inactive uncommitted attempt, preserving published artifacts",
        description="Recover one exact journal after its owning process exits. Active or changed journals are refused; ambiguous publication preserves artifacts for inspection.")
    p.add_argument("--journal", type=Path, required=True, help="Exact recovery journal printed by the interrupted attempt")
    args = parser.parse_args(argv)

    def prepared(journal):
        print(f"CipherShape recovery journal: {journal}", file=sys.stderr, flush=True)

    try:
        coefficients = read_json(args.costs) if getattr(args, "costs", None) else {}
        costs = Costs(**coefficients)
        if costs.measured and set(coefficients) != set(asdict(costs)):
            raise ValueError("a measured cost file must supply all coefficients")
        limits = {key: getattr(args, key) for key in _LIMITS if getattr(args, key, None) is not None}
        if args.command == "plan":
            report = explain(application(args.application, limits), costs, details=args.details)
            print(json.dumps(report, indent=2, allow_nan=False))
            return 0 if report["status"] == "selected" else 2
        if args.command == "demo":
            report = run_demo(args.application, args.out, costs, args.variant,
                              transport=args.transport, on_prepared=prepared, limits=limits)
            print(json.dumps({"accepted": report["accepted"], "client_report": str((args.out / "client/report.json").resolve()),
                              "program_id": report["program_id"], "calibrated": report["calibrated"]}, indent=2))
        elif args.command == "compile":
            w = application(args.application, limits)
            plan, candidates = choose(w, costs)
            manifest = setup(w, plan, args.public, args.private, on_prepared=prepared)
            print(json.dumps({"program_id": manifest["program_id"], "layout": plan.layout, "basis": plan.basis,
                              "candidate_count": len(candidates), "calibrated": costs.measured}, indent=2))
        elif args.command == "encrypt":
            report = encrypt(application(args.application), load_plan(args.public), args.public, args.private,
                             read_json(args.input), args.request, on_prepared=prepared)
            print(json.dumps(report, indent=2))
        elif args.command == "evaluate":
            report = evaluate_server(args.public, args.request, args.response, on_prepared=prepared)
            print(json.dumps(report, indent=2))
        elif args.command == "recover":
            print(json.dumps(recover_artifacts(args.journal), indent=2))
        else:
            answers, _ = decrypt(args.public, args.private, args.request, args.response)
            print(json.dumps(answers, indent=2))
    except CleanupPending as exc:
        print(f"CipherShape: {exc}. Do not repeat publication at the same destination.", file=sys.stderr)
        if exc.cleanup_error_type == "PermissionError":
            print("Cleanup was denied; resolve that permission boundary before recovery.", file=sys.stderr)
        return 3
    except KeyboardInterrupt as exc:
        state = getattr(exc, "artifact_state", "interrupted")
        print(f"CipherShape: interrupted; artifact state: {state}", file=sys.stderr)
        return 130
    except (ValueError, OSError, KeyError, TypeError, OverflowError) as exc:
        print(f"CipherShape: {exc}", file=sys.stderr)
        if getattr(exc, "artifact_failure_receipt", None):
            print(f"Artifact receipt: {exc.artifact_failure_receipt}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
