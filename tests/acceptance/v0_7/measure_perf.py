"""Stdlib-only local performance and fail-closed budget benchmark for VectoCheck v0.7.0."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import sys
import tempfile
import time
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
for _extra in (ROOT / "tools/vectocheck", ROOT / "verifiers/python", ROOT / "runtimes/python"):
    if str(_extra) not in sys.path:
        sys.path.insert(0, str(_extra))

from vectocheck import policy_verifier, proof_bundle  # noqa: E402
from vectocheck.gateway.config import load_config  # noqa: E402
from vectocheck.gateway.core import Gateway, Session  # noqa: E402
from vectocheck.policy_verifier import verify_policy_source  # noqa: E402
from vectocheck.proof_bundle import verify_proof_bundle  # noqa: E402

ACCEPTANCE = Path(__file__).resolve().parent


class _BenchPayClient:
    tools = [
        {"name": "refund_payment", "description": "Issue refund", "inputSchema": {"type": "object"}},
        {"name": "get_balance", "description": "Get balance", "inputSchema": {"type": "object"}},
    ]

    def list_tools(self):
        return self.tools

    def call_tool(self, name, args):
        return {"content": [{"type": "text", "text": f"{name}:ok"}], "isError": False}

    def close(self):
        pass


def _bench_stats(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    p95_idx = min(len(ordered) - 1, max(0, int(round(0.95 * (len(ordered) - 1)))))
    return {
        "n": len(ordered),
        "median_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[p95_idx], 2),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
    }


def _time_fn(fn, *, warmup: int = 2, iters: int = 10) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
    return _bench_stats(samples)


def main() -> None:
    env_info = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python": sys.version.split()[0],
    }

    verify_cases = [
        ("shipping_quote_ok.air", "quote", 15),
        ("shipping_quote_boundary.air", "quote", 15),
        ("optional_eq_early_return.air", "quote", 15),
        ("bounded_approval_state.air", "step_guard", 15),
        ("gateway_refund_policy_a.air", "decide", 10),
        ("gateway_refund_policy_b.air", "decide", 10),
        ("budget_exhausted.air", "quote", 10),
    ]
    verifier_results = {}
    bundles = {}
    for fname, entry, iters in verify_cases:
        src = (ACCEPTANCE / fname).read_text(encoding="utf-8")
        stats = _time_fn(lambda s=src, e=entry: verify_policy_source(s, e), warmup=2, iters=iters)
        res = verify_policy_source(src, entry)
        stats["verdict"] = res.verdict
        stats["reason_code"] = res.reason_code
        verifier_results[f"{fname}:{entry}"] = stats
        if res.proof_bundle is not None:
            bundles[f"{fname}:{entry}"] = (src, entry, res.proof_bundle)

    checker_results = {}
    for key in ("bounded_approval_state.air:step_guard", "gateway_refund_policy_a.air:decide"):
        src, entry, bundle = bundles[key]
        checker_results[key] = _time_fn(
            lambda b=bundle, s=src, e=entry: verify_proof_bundle(b, s, e, require_non_vacuous=True),
            warmup=2,
            iters=15,
        )

    tmp = Path(tempfile.mkdtemp(prefix="vc_perf_"))
    try:
        src_a, _, bundle_a = bundles["gateway_refund_policy_a.air:decide"]
        src_b, _, bundle_b = bundles["gateway_refund_policy_b.air:decide"]
        (tmp / "policy_a.air").write_text(src_a, encoding="utf-8", newline="\n")
        (tmp / "policy_a.proof.json").write_text(json.dumps(bundle_a, indent=2) + "\n", encoding="utf-8", newline="\n")
        (tmp / "policy_b.air").write_text(src_b, encoding="utf-8", newline="\n")
        (tmp / "policy_b.proof.json").write_text(json.dumps(bundle_b, indent=2) + "\n", encoding="utf-8", newline="\n")
        cfg_path = tmp / "vectocheck-gateway.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "name": "perf-gateway",
                    "policy": "policy_a.air",
                    "proof_required": True,
                    "proof": "policy_a.proof.json",
                    "approval": "deny",
                    "state_dir": ".state",
                    "servers": {"pay": {"command": ["python", "unused.py"]}},
                },
                indent=2,
            ) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        connect_fn = lambda _spec: _BenchPayClient()

        cold_samples = []
        for idx in range(5):
            st_dir = tmp / f".state_cold_{idx}"
            cold_cfg = load_config(cfg_path)
            cold_cfg.state_dir = st_dir
            t0 = time.perf_counter_ns()
            gw_cold = Gateway(cold_cfg, connect_fn=connect_fn)
            cold_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            gw_cold.close()
        cold_start = _bench_stats(cold_samples)

        gw = Gateway(load_config(cfg_path), connect_fn=connect_fn)
        try:
            reload_samples = []
            for idx in range(10):
                target = (
                    (tmp / "policy_b.air", tmp / "policy_b.proof.json")
                    if idx % 2 == 0
                    else (tmp / "policy_a.air", tmp / "policy_a.proof.json")
                )
                t0 = time.perf_counter_ns()
                rr = gw.reload_policy(*target, actor="perf")
                reload_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                if not rr.ok:
                    raise AssertionError(f"Unexpected reload failure: {rr}")
            reload_stats = _bench_stats(reload_samples)

            # Warm runtime path
            for _ in range(25):
                gw.call_tool(Session(), "pay__refund_payment", {"amount_cents": 100})

            def _forbid(*_args, **_kwargs):
                raise AssertionError("Offline prover/checker must never run during gw.call_tool")

            call_samples = []
            with mock.patch.object(policy_verifier, "verify_policy_source", _forbid), mock.patch.object(
                proof_bundle, "verify_proof_bundle", _forbid
            ):
                t_start = time.perf_counter_ns()
                for _ in range(1000):
                    t0 = time.perf_counter_ns()
                    out = gw.call_tool(Session(), "pay__refund_payment", {"amount_cents": 100})
                    call_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                    if out.get("isError"):
                        raise AssertionError(f"Expected allow during throughput run, got {out}")
                total_ms = (time.perf_counter_ns() - t_start) / 1_000_000.0
            runtime_stats = _bench_stats(call_samples)
            runtime_stats["total_ms_1000_calls"] = round(total_ms, 2)
            runtime_stats["calls_per_sec"] = round(1000.0 / (total_ms / 1000.0), 1)
        finally:
            gw.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    summary = {
        "environment": env_info,
        "offline_verify_policy_source": verifier_results,
        "offline_verify_proof_bundle": checker_results,
        "gateway_cold_start_proof_required": cold_start,
        "gateway_atomic_reload_proof_required": reload_stats,
        "gateway_runtime_call_tool_1000": runtime_stats,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
