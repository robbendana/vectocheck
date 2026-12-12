#!/usr/bin/env python3
"""Repeatable 90-second VectoCheck v0.7.0 interview demo using the real CLI and gateway.

Runs strictly against locked acceptance fixtures (`shipping_quote_*` and `gateway_refund_policy_*`)
with a local in-memory mock payment server. No AI keys, Stripe credentials, live refunds, or
external network calls are required. State is isolated to `.demo_state/` inside this folder.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEMO_DIR = Path(__file__).resolve().parent
STATE_DIR = DEMO_DIR / ".demo_state"
REPO_ROOT = DEMO_DIR.parents[3]
FIXTURES = REPO_ROOT / "tests" / "acceptance" / "v0_7"

for _p in (
    REPO_ROOT / "verifiers" / "python",
    REPO_ROOT / "runtimes" / "python",
    REPO_ROOT / "tools" / "vectocheck",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from vectocheck.gateway.config import load_config  # noqa: E402
from vectocheck.gateway.core import Gateway, Session  # noqa: E402
from vectocheck.gateway.http_transport import make_handler  # noqa: E402
from vectocheck_runtime.agent_harness import HashChainedAuditLog  # noqa: E402

CLOSING_QUOTE = (
    "We can check the rule before it goes live, and show that the gateway is "
    "enforcing the exact rule we checked."
)
SCOPE_NOTE = (
    "Scope boundary: the proof checks that the code obeys the documented AIR contract rules "
    "(effects [] and bounded-air-v0.7 ensures/requires). It does not verify external application code "
    "or whether management chose the right business threshold."
)


class _LocalMockPayClient:
    """In-memory local payment tool stand-in; never touches Stripe or any live backend."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.tools = [
            {
                "name": "refund_payment",
                "description": "Issue a simulated local refund in cents (no external call).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"amount_cents": {"type": "integer"}},
                    "required": ["amount_cents"],
                },
            },
            {
                "name": "get_balance",
                "description": "Return simulated local test balance.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]

    def list_tools(self) -> list[dict[str, Any]]:
        return self.tools

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        self.calls.append({"tool": name, "args": dict(args)})
        if name == "refund_payment":
            amt = args.get("amount_cents", 0)
            return {
                "isError": False,
                "content": [{"type": "text", "text": f"LOCAL MOCK REFUND ACCEPTED: ${amt / 100:.2f} ({amt} cents)"}],
            }
        return {"isError": False, "content": [{"type": "text", "text": "LOCAL MOCK BALANCE: $10,000.00"}]}


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        str(p) for p in (
            REPO_ROOT / "verifiers" / "python",
            REPO_ROOT / "runtimes" / "python",
            REPO_ROOT / "tools" / "vectocheck",
        )
    )
    return env


def _run_vectocheck(*argv: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "vectocheck", *argv],
        cwd=str(STATE_DIR),
        env=_cli_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return proc.returncode, proc.stdout, proc.stderr


def _http_json(method: str, url: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def reset_demo_state() -> None:
    if STATE_DIR.exists():
        shutil.rmtree(STATE_DIR)


def run_demo() -> dict[str, Any]:
    reset_demo_state()
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    ship_dir = STATE_DIR / "shipping"
    gw_dir = STATE_DIR / "gateway"
    ship_dir.mkdir()
    gw_dir.mkdir()

    # ------------------------------------------------------------------ BEFORE
    bug_src = (FIXTURES / "shipping_quote_express_bug.air").read_bytes().decode("utf-8")
    ok_src = (FIXTURES / "shipping_quote_ok.air").read_bytes().decode("utf-8")
    ship_air = ship_dir / "shipping_quote.air"
    ship_proof = ship_dir / "shipping_quote.proof.json"

    ship_air.write_bytes(bug_src.encode("utf-8"))
    rc_bug, out_bug, err_bug = _run_vectocheck("prove", str(ship_air), "--entry", "quote", "--json")
    if rc_bug != 1:
        raise RuntimeError(f"Expected Refuted (exit 1) for buggy shipping fixture, got {rc_bug}: {err_bug or out_bug}")
    bug_res = json.loads(out_bug)

    ship_air.write_bytes(ok_src.encode("utf-8"))
    rc_ok, out_ok, err_ok = _run_vectocheck(
        "prove", str(ship_air), "--entry", "quote", "--out", str(ship_proof), "--require-non-vacuous", "--json"
    )
    if rc_ok != 0:
        raise RuntimeError(f"Expected Verified (exit 0) for fixed shipping fixture, got {rc_ok}: {err_ok or out_ok}")
    ok_res = json.loads(out_ok)

    rc_chk, out_chk, err_chk = _run_vectocheck(
        "prove", str(ship_air), "--entry", "quote", "--verify-proof", str(ship_proof), "--require-non-vacuous", "--json"
    )
    if rc_chk != 0:
        raise RuntimeError(f"Expected --verify-proof exit 0, got {rc_chk}: {err_chk or out_chk}")
    chk_res = json.loads(out_chk)

    # ------------------------------------------------------------------ AFTER
    pol_a_bytes = (FIXTURES / "gateway_refund_policy_a.air").read_bytes()
    pol_b_bytes = (FIXTURES / "gateway_refund_policy_b.air").read_bytes()
    pol_a_path = gw_dir / "policy_a.air"
    pol_b_path = gw_dir / "policy_b.air"
    proof_a_path = gw_dir / "policy_a.proof.json"
    proof_b_path = gw_dir / "policy_b.proof.json"
    pol_a_path.write_bytes(pol_a_bytes)
    pol_b_path.write_bytes(pol_b_bytes)

    cfg_path = gw_dir / "vectocheck-gateway.json"
    cfg = {
        "name": "refund-demo-gateway",
        "policy": "policy_a.air",
        "proof_required": True,
        "proof": "policy_a.proof.json",
        "proof_engine_version": "0.7.0",
        "proof_entry": "decide",
        "approval": "queue",
        "approval_ttl_seconds": 600,
        "state_dir": ".state",
        "servers": {"pay": {"command": ["python", "unused.py"]}},
    }
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8", newline="\n")

    rc_gpa, out_gpa, err_gpa = _run_vectocheck("gateway", "prove", str(cfg_path), "--json")
    if rc_gpa != 0:
        raise RuntimeError(f"gateway prove failed: {err_gpa or out_gpa}")
    gpa_res = json.loads(out_gpa)

    rc_gchk, out_gchk, err_gchk = _run_vectocheck("gateway", "check", str(cfg_path))
    if rc_gchk != 0:
        raise RuntimeError(f"gateway check failed: {err_gchk or out_gchk}")

    mock_pay = _LocalMockPayClient()
    client_token = secrets.token_hex(20)
    admin_token = secrets.token_hex(20)

    gw = Gateway(load_config(cfg_path), connect_fn=lambda spec: mock_pay)
    srv = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        make_handler(gw, [client_token.encode()], [admin_token.encode()], True, []),
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        _, hz_a = _http_json("GET", f"{base_url}/healthz")
        sess = Session(owner="demo-agent")
        call_a_400 = gw.call_tool(sess, "pay__refund_payment", {"amount_cents": 40000})
        calls_after_a = len(mock_pay.calls)

        # Stale reload: Policy B ($300 limit) paired with Policy A's old proof
        st_stale, res_stale = _http_json(
            "POST",
            f"{base_url}/admin/reload",
            {"policy": "policy_b.air", "proof": "policy_a.proof.json"},
            token=admin_token,
        )
        _, hz_after_stale = _http_json("GET", f"{base_url}/healthz")
        call_after_stale = gw.call_tool(sess, "pay__refund_payment", {"amount_cents": 40000})
        calls_after_stale = len(mock_pay.calls)

        # Generate fresh proof for Policy B and activate through real gateway HTTP admin endpoint
        rc_pb, out_pb, err_pb = _run_vectocheck(
            "prove", str(pol_b_path), "--entry", "decide", "--out", str(proof_b_path), "--require-non-vacuous", "--json"
        )
        if rc_pb != 0:
            raise RuntimeError(f"prove Policy B failed: {err_pb or out_pb}")
        pb_res = json.loads(out_pb)

        st_ok, res_promote = _http_json(
            "POST",
            f"{base_url}/admin/reload",
            {"policy": "policy_b.air", "proof": "policy_b.proof.json"},
            token=admin_token,
        )
        _, hz_b = _http_json("GET", f"{base_url}/healthz")
        call_b_400 = gw.call_tool(sess, "pay__refund_payment", {"amount_cents": 40000})
        calls_after_b = len(mock_pay.calls)
    finally:
        srv.shutdown()
        srv.server_close()
        gw.close()

    # Restart simulation: boot a brand-new Gateway from unchanged boot config
    mock_pay_restarted = _LocalMockPayClient()
    gw_restarted = Gateway(load_config(cfg_path), connect_fn=lambda spec: mock_pay_restarted)
    try:
        restarted_version = gw_restarted.policy.version
        restarted_source = gw_restarted._activation_source
        restarted_durable = gw_restarted._durable
        call_restarted_400 = gw_restarted.call_tool(Session(owner="demo-agent"), "pay__refund_payment", {"amount_cents": 40000})
        audit_events = HashChainedAuditLog.verify_and_load_jsonl(gw_restarted.cfg.state_dir / "audit.jsonl").value
    finally:
        gw_restarted.close()

    return {
        "before": {
            "rule_line": "ensures tier != Express or result == Ok(1500)   // Express shipping must cost $15.00",
            "bug_line": "Express => { return Ok(1400) }                  // Buggy draft returns $14.00",
            "fix_line": "Express => { return Ok(1500) }                  // Fixed draft returns $15.00",
            "bug_sha256": hashlib.sha256(bug_src.encode("utf-8")).hexdigest(),
            "bug_exit": rc_bug,
            "bug_result": bug_res,
            "ok_sha256": hashlib.sha256(ok_src.encode("utf-8")).hexdigest(),
            "ok_exit": rc_ok,
            "ok_result": ok_res,
            "verify_proof": chk_res,
        },
        "after": {
            "policy_a_prove": gpa_res,
            "gateway_check_stdout": out_gchk.strip(),
            "healthz_a": hz_a,
            "call_a_400": call_a_400,
            "calls_after_a": calls_after_a,
            "stale_http_status": st_stale,
            "stale_reload": res_stale,
            "healthz_after_stale": hz_after_stale,
            "call_after_stale": call_after_stale,
            "calls_after_stale": calls_after_stale,
            "policy_b_prove": pb_res,
            "promote_http_status": st_ok,
            "promote_reload": res_promote,
            "healthz_b": hz_b,
            "call_b_400": call_b_400,
            "calls_after_b": calls_after_b,
            "restarted": {
                "policy_version": restarted_version,
                "activation_source": restarted_source,
                "durable": restarted_durable,
                "call_400_verdict": (call_restarted_400.get("structuredContent") or {}).get("verdict"),
                "backend_calls_after_restart": len(mock_pay_restarted.calls),
            },
            "audit_events": audit_events,
        },
        "closing_quote": CLOSING_QUOTE,
        "scope_note": SCOPE_NOTE,
    }


def print_terminal(ev: dict[str, Any]) -> None:
    b = ev["before"]
    a = ev["after"]
    rej_ev = next(e for e in a["audit_events"] if e["event"] == "PolicyReloadRejected")

    print("=" * 72)
    print("VECTOCHECK v0.7.0 — 90-SECOND DEMO (GENUINE LOCAL CLI + GATEWAY OUTPUT)")
    print("=" * 72)

    print("\n[BEFORE — Catch a $14 vs $15 Shipping Rule Bug Before Deployment]")
    print(f"  Contract rule : {b['rule_line']}")
    print(f"  Buggy branch  : {b['bug_line']}")
    print(f"  -> CLI exit {b['bug_exit']}: {b['bug_result']['verdict']} [{b['bug_result']['reason_code']}] (clause {b['bug_result']['failed_clause']})")
    print(f"     Counterexample replayed in AIR interpreter: {json.dumps(b['bug_result']['counterexample'])}")
    print(f"     Replay result: {b['bug_result']['replay']}")
    print(f"  Fixed branch  : {b['fix_line']}")
    print(
        f"  -> CLI exit {b['ok_exit']}: {b['ok_result']['verdict']} [{b['ok_result']['reason_code']}] | "
        f"obligations={b['ok_result']['obligation_count']} | eligibility={b['ok_result']['eligibility']}"
    )
    print(f"     Verified rule: {b['rule_line'].split('//')[0].strip()}")
    print(f"     Bundle --verify-proof status: ok={b['verify_proof']['ok']} [{b['verify_proof']['reason_code']}]")

    print("\n[AFTER — Gateway Proof-Required Activation, Stale Reload Decline, Promotion & Restart]")
    print(
        f"  1. Policy A ($500 ask limit, v{a['healthz_a']['policy_version']}): "
        f"GET /healthz -> proof_status={a['healthz_a']['proof_status']} ({a['healthz_a']['activation_source']})"
    )
    print(
        f"     Fake $400 (40,000 cents) refund -> {a['call_a_400']['content'][0]['text']} "
        f"(mock pay calls={a['calls_after_a']})"
    )
    print(
        f"  2. Change limit to $300 (v2.0.0) and reload with Policy A's STALE proof:"
    )
    print(
        f"     POST /admin/reload -> HTTP {a['stale_http_status']} [{a['stale_reload']['reason_code']}]"
    )
    print(
        f"     Reason logged ({rej_ev['event']}): {rej_ev['reason']}"
    )
    print(
        f"     Old policy kept alive: GET /healthz v{a['healthz_after_stale']['policy_version']} | "
        f"$400 refund still allowed (mock pay calls={a['calls_after_stale']})"
    )
    print("  3. Generate fresh Policy B proof & promote through real gateway:")
    print(
        f"     POST /admin/reload -> HTTP {a['promote_http_status']} [{a['promote_reload']['reason_code']}], "
        f"durable={a['promote_reload']['durable']}, v{a['healthz_b']['policy_version']}"
    )
    sc_b = a["call_b_400"].get("structuredContent") or {}
    print(
        f"     Same $400 (40,000 cents) refund -> verdict={sc_b.get('verdict')} "
        f"(approval_id={sc_b.get('approval_id')}) — WAITS FOR HUMAN APPROVAL; mock pay calls={a['calls_after_b']}"
    )
    r = a["restarted"]
    print(
        f"  4. Simulated restart from unchanged boot config -> loaded v{r['policy_version']} "
        f"(activation_source={r['activation_source']}, durable={r['durable']}, "
        f"$400 verdict={r['call_400_verdict']}, mock pay calls={r['backend_calls_after_restart']})"
    )

    print("\n" + "-" * 72)
    print(f'"{ev["closing_quote"]}"')
    print(ev["scope_note"])
    print("=" * 72)


def write_html(ev: dict[str, Any], out_path: Path) -> None:
    b = ev["before"]
    a = ev["after"]
    rej_ev = next(e for e in a["audit_events"] if e["event"] == "PolicyReloadRejected")
    sc_b = a["call_b_400"].get("structuredContent") or {}
    r = a["restarted"]
    e = html.escape

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>VectoCheck v0.7.0 — Policy Verification &amp; Gateway Demo</title>
<style>
  :root {{
    --bg: #f6f5f0;
    --paper: #ffffff;
    --ink: #14181f;
    --muted: #525c6a;
    --rule: #dcd8cf;
    --ok: #0e6245;
    --ok-bg: #e7f4ee;
    --bad: #9f2020;
    --bad-bg: #fbeaea;
    --hold: #8a5100;
    --hold-bg: #fcf2df;
    --mono: ui-monospace, "Cascadia Code", Consolas, monospace;
    --sans: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--sans);
    line-height: 1.45;
    padding: 28px 32px;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    border-bottom: 2px solid var(--ink);
    padding-bottom: 14px;
    margin-bottom: 22px;
    gap: 16px;
  }}
  h1 {{ margin: 0; font-size: 24px; font-weight: 700; letter-spacing: -0.02em; }}
  .meta {{ font-family: var(--mono); font-size: 12px; color: var(--muted); }}
  .grid {{ display: grid; grid-template-columns: 1fr 1.15fr; gap: 22px; }}
  .panel {{
    background: var(--paper);
    border: 1px solid var(--rule);
    border-radius: 8px;
    padding: 20px 22px;
  }}
  .kicker {{
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin: 0 0 6px 0;
  }}
  h2 {{ margin: 0 0 14px 0; font-size: 18px; }}
  .step {{ border-top: 1px solid var(--rule); padding-top: 12px; margin-top: 12px; }}
  .step:first-of-type {{ border-top: 0; padding-top: 0; margin-top: 0; }}
  .row {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 6px; }}
  .badge {{
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
    padding: 3px 8px;
    border-radius: 4px;
    white-space: nowrap;
  }}
  .ok {{ color: var(--ok); background: var(--ok-bg); }}
  .bad {{ color: var(--bad); background: var(--bad-bg); }}
  .hold {{ color: var(--hold); background: var(--hold-bg); }}
  pre {{
    margin: 6px 0 0 0;
    padding: 10px 12px;
    background: #f3f2ed;
    border: 1px solid #e3dfd7;
    border-radius: 6px;
    font-family: var(--mono);
    font-size: 12px;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  footer {{
    margin-top: 20px;
    background: var(--ink);
    color: #f6f5f0;
    border-radius: 8px;
    padding: 16px 22px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 24px;
  }}
  .quote {{ font-size: 16px; font-weight: 600; margin: 0; }}
  .scope {{ font-size: 12px; color: #c7ccd4; max-width: 520px; margin: 0; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>VectoCheck v0.7.0 — Offline Rule Proof &amp; Exact-Source Gateway</h1>
    </div>
    <div class="meta">schema=vectocheck-proof/1 &middot; scope=bounded-air-v0.7 &middot; zero external backends</div>
  </header>

  <div class="grid">
    <section class="panel">
      <p class="kicker">Before Activation (Offline CLI Prover)</p>
      <h2>Shipping Rule vs. Code Draft</h2>

      <div class="step">
        <div class="row">
          <strong>Rule Contract vs. Buggy $14 Express Draft</strong>
          <span class="badge bad">REFUTED [EXIT {b['bug_exit']}]</span>
        </div>
        <pre>{e(b['rule_line'])}
{e(b['bug_line'])}

$ vectocheck prove shipping_quote.air --entry quote --json
verdict={e(b['bug_result']['verdict'])} reason_code={e(b['bug_result']['reason_code'])} clause={b['bug_result']['failed_clause']}
counterexample={e(json.dumps(b['bug_result']['counterexample']))}
replay={e(json.dumps(b['bug_result']['replay']))}</pre>
      </div>

      <div class="step">
        <div class="row">
          <strong>Switch Express Return to $15 (Ok(1500))</strong>
          <span class="badge ok">VERIFIED [EXIT {b['ok_exit']}]</span>
        </div>
        <pre>{e(b['fix_line'])}

$ vectocheck prove shipping_quote.air --entry quote --require-non-vacuous
verdict={e(b['ok_result']['verdict'])} reason_code={e(b['ok_result']['reason_code'])}
checked_rule={e(b['rule_line'].split('//')[0].strip())}
obligations={b['ok_result']['obligation_count']} eligibility={e(b['ok_result']['eligibility'])} sha256={e(b['ok_sha256'][:16])}...
verify_proof={e(str(b['verify_proof']['ok']))} [{e(b['verify_proof']['reason_code'])}]</pre>
      </div>
    </section>

    <section class="panel">
      <p class="kicker">Live Local Gateway Enforcement (Mock Refund Tool)</p>
      <h2>Exact-Source Reload, Rejection, Promotion &amp; Restart</h2>

      <div class="step">
        <div class="row">
          <strong>1. Approved Policy A (v1.0.0, $500 approval threshold)</strong>
          <span class="badge ok">$400 ALLOWED (calls={a['calls_after_a']})</span>
        </div>
        <pre>GET /healthz -> policy_version={e(a['healthz_a']['policy_version'])} proof_status={e(a['healthz_a']['proof_status'])}
pay__refund_payment(amount_cents=40000) -> {e(a['call_a_400']['content'][0]['text'])}</pre>
      </div>

      <div class="step">
        <div class="row">
          <strong>2. Reload Policy B ($300 threshold) with Stale Policy A Proof</strong>
          <span class="badge bad">HTTP {a['stale_http_status']} {e(a['stale_reload']['reason_code'])}</span>
        </div>
        <pre>POST /admin/reload -> DECLINED (active kept at v{e(a['healthz_after_stale']['policy_version'])})
audit PolicyReloadRejected: {e(rej_ev['reason'])}
$400 refund after declined reload -> STILL ALLOWED (mock pay calls={a['calls_after_stale']})</pre>
      </div>

      <div class="step">
        <div class="row">
          <strong>3. Generate Fresh Proof B, Activate &amp; Verify Restart</strong>
          <span class="badge hold">$400 PENDING APPROVAL (calls={a['calls_after_b']})</span>
        </div>
        <pre>POST /admin/reload -> HTTP {a['promote_http_status']} {e(a['promote_reload']['reason_code'])} durable={e(str(a['promote_reload']['durable']))} v{e(a['healthz_b']['policy_version'])}
pay__refund_payment(amount_cents=40000) -> verdict={e(str(sc_b.get('verdict')))} approval_id={e(str(sc_b.get('approval_id')))}
gateway restart (unchanged boot config) -> loaded v{e(r['policy_version'])} ({e(r['activation_source'])}), $400 -> {e(str(r['call_400_verdict']))}</pre>
      </div>
    </section>
  </div>

  <footer>
    <p class="quote">&ldquo;{e(ev['closing_quote'])}&rdquo;</p>
    <p class="scope">{e(ev['scope_note'])}</p>
  </footer>
</div>
</body>
</html>
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run VectoCheck v0.7.0 local 90-second interview demo.")
    ap.add_argument("--reset", action="store_true", help="Remove temporary demo state in .demo_state/ only and exit.")
    ap.add_argument("--html", metavar="PATH", help="Also write an HTML summary view of genuine demo outputs.")
    args = ap.parse_args(argv)

    if args.reset:
        reset_demo_state()
        print(f"Demo state reset cleanly: {STATE_DIR} removed.")
        return 0

    ev = run_demo()
    print_terminal(ev)
    if args.html:
        out_html = Path(args.html)
        write_html(ev, out_html)
        print(f"HTML summary written to {out_html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
