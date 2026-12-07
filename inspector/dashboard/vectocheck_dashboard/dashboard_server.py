"""
VectoCheck Local Dashboard & Trace Inspector (`dashboard_server.py`), v0.3
Zero-dependency Python 3.10+ loopback HTTP inspector enforcing:
  1. Strict 127.0.0.1 Loopback Bind + DNS-Rebinding `Host` Header Whitelist
  2. Per-Boot 192-bit `X-VectoCheck-Token` CSRF Protection (`secrets.compare_digest`) + `Sec-Fetch-Site` check
  3. Per-Response Cryptographic CSP Nonce (`script-src 'nonce-...'`), `frame-ancestors 'none'`, & `textContent` DOM updates
  4. Slowloris Socket Timeout (10s), `MAX_POST_BYTES = 65_536` ceiling, & NaN/Infinity JSON rejection
  5. The `.air` contract is verified and then EXECUTED: each step interprets the contract's
     `execute_step`. A contract that does not verify, or does not fit this host, runs nothing.
  6. Write gate: `kb.write` needs approval. This demo UI has no per-write prompt, so the operator
     pre-authorizes (or denies) all writes for a run; that choice is recorded in the audit log.
"""
from __future__ import annotations
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
from typing import Any
import urllib.parse

from vectocheck_py.air_verifier import VerificationError, parse_and_verify_air
from vectocheck_runtime.agent_harness import (
    Capabilities,
    Err,
    FinalAnswer,
    HarnessState,
    HashChainedAuditLog,
    InvokeTool,
    LocalKnowledgeBase,
    Ok,
    ToolCall,
)
from vectocheck_runtime.lang import ContractHarness

MAX_POST_BYTES = 65_536
SOCKET_TIMEOUT_SEC = 10.0
ALLOWED_CAP_NAMES = frozenset({"kb.list", "kb.search", "kb.write"})

INDEX_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>VectoCheck Local Harness &amp; Trace Inspector</title>
  <style nonce="__CSP_NONCE__">
    :root { --bg: #0f172a; --panel: #1e293b; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; }
    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: var(--bg); color: var(--text); margin: 0; padding: 24px; }
    h1 { font-size: 1.2rem; margin-top: 0; color: var(--accent); }
    .banner { background: #0b1220; border: 1px solid #334155; padding: 10px 14px; border-radius: 6px; margin-bottom: 18px; font-size: 0.82rem; color: var(--muted); }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
    .card { background: var(--panel); padding: 16px; border-radius: 8px; border: 1px solid #334155; }
    label { display: block; font-size: 0.8rem; color: var(--muted); margin: 10px 0 4px; }
    input[type="text"], input[type="number"] { width: 100%; box-sizing: border-box; background: #0f172a; color: var(--text); border: 1px solid #475569; border-radius: 4px; padding: 8px; font-family: inherit; }
    button { margin-top: 14px; background: var(--accent); color: #0f172a; border: none; padding: 10px 16px; border-radius: 4px; font-weight: 700; cursor: pointer; }
    pre { background: #0b1220; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 0.78rem; white-space: pre-wrap; }
    .row { display: flex; gap: 12px; flex-wrap: wrap; margin-top: 8px; font-size: 0.82rem; }
  </style>
</head>
<body>
  <h1>VectoCheck Capability-Sandboxed Trace Inspector (v0.3)</h1>
  <div class="banner">
    Active Defenses: DNS-Rebinding Host Lock | 192-bit CSRF Token | Nonce CSP | DAG .air Pre-Flight | SHA-256 Audit Chain
  </div>
  <div class="grid">
    <div class="card">
      <h3>Execute Verified Harness Episode</h3>
      <label for="goal">Agent Goal</label>
      <input id="goal" type="text" value="Search roadmap notes and write a Q3 summary brief." />
      <label for="max_steps">StepBudget (1..20)</label>
      <input id="max_steps" type="number" min="1" max="20" value="5" />
      <div class="row">
        <label><input type="checkbox" class="cap" value="kb.list" checked /> cap:kb.list</label>
        <label><input type="checkbox" class="cap" value="kb.search" checked /> cap:kb.search</label>
        <label><input type="checkbox" class="cap" value="kb.write" checked /> cap:kb.write</label>
      </div>
      <div class="row">
        <label><input type="checkbox" id="approve_writes" /> Pre-authorize every kb.write in this run (no per-write review)</label>
      </div>
      <button id="runBtn" type="button">Run Verified Episode</button>
      <h4>Episode Summary</h4>
      <pre id="outcome">Idle.</pre>
    </div>
    <div class="card">
      <h3>SHA-256 Hash-Chained Audit Trace</h3>
      <pre id="trace">[]</pre>
      <h3>Vault Notes</h3>
      <pre id="notes">Loading...</pre>
    </div>
  </div>
  <script nonce="__CSP_NONCE__">
    const TOKEN = "__CSRF_TOKEN__";
    async function refreshNotes() {
      const res = await fetch("/api/notes", { headers: { "X-VectoCheck-Token": TOKEN } });
      const data = await res.json();
      document.getElementById("notes").textContent = JSON.stringify(data, null, 2);
    }
    document.getElementById("runBtn").addEventListener("click", async () => {
      const caps = Array.from(document.querySelectorAll(".cap:checked")).map(el => el.value);
      const payload = {
        goal: document.getElementById("goal").value,
        max_steps: Number(document.getElementById("max_steps").value),
        allowed_tools: caps,
        approve_writes: document.getElementById("approve_writes").checked
      };
      const res = await fetch("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-VectoCheck-Token": TOKEN },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      document.getElementById("outcome").textContent = JSON.stringify(data.summary || data, null, 2);
      document.getElementById("trace").textContent = JSON.stringify(data.audit_trace || [], null, 2);
      await refreshNotes();
    });
    refreshNotes();
  </script>
</body>
</html>
"""

def validate_host_header(host_header: str | None, expected_port: int = 8765) -> bool:
    """Blocks DNS-rebinding attacks (e.g., Host: attacker-rebind.com:8765 reading `/` or hitting `/api/*`)."""
    if not isinstance(host_header, str) or not host_header:
        return False
    allowed = {
        "127.0.0.1",
        f"127.0.0.1:{expected_port}",
        "localhost",
        f"localhost:{expected_port}",
    }
    return host_header.strip().lower() in allowed

def validate_sec_fetch_site(sec_fetch_site: str | None) -> bool:
    """Blocks cross-site browser requests when Sec-Fetch-Site is present."""
    if not sec_fetch_site:
        return True
    return sec_fetch_site.strip().lower() in ("same-origin", "none")

def deterministic_demo_reasoner(prompt: str, allowed_tools: list[str]):
    if "kb.search ->" not in prompt:
        return Ok(InvokeTool(ToolCall("kb.search", {"query": "roadmap"})))
    if "kb.write ->" not in prompt:
        return Ok(InvokeTool(ToolCall("kb.write", {
            "title": "q3_summary_brief",
            "body": "Verified Brief: Ship VectoCheck static verifier + Rust CLI + hash-chained audit harness.",
        })))
    return Ok(FinalAnswer("Completed Q3 summary brief under deterministic VectoCheck capability sandbox."))

def _reject_non_finite_constant(val: str) -> Any:
    raise ValueError(f"NonFiniteJsonConstantForbidden: {val}")

def render_index_html(session_token: str, csp_nonce: str) -> tuple[bytes, dict[str, str]]:
    html_bytes = (
        INDEX_HTML_TEMPLATE
        .replace("__CSRF_TOKEN__", session_token)
        .replace("__CSP_NONCE__", csp_nonce)
        .encode("utf-8")
    )
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": str(len(html_bytes)),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": (
            f"default-src 'none'; script-src 'nonce-{csp_nonce}'; style-src 'nonce-{csp_nonce}'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        ),
    }
    return html_bytes, headers

def token_matches(presented: Any, expected: str) -> bool:
    """Constant-time token check that cannot raise on non-ASCII header bytes."""
    if not isinstance(presented, str) or not expected:
        return False
    return secrets.compare_digest(presented.encode("utf-8", "replace"), expected.encode("utf-8"))

def execute_harness_request(
    kb: LocalKnowledgeBase,
    air_spec_source: str,
    body_bytes: bytes,
    header_token: str | None,
    expected_token: str,
    host_header: str | None = "127.0.0.1:8765",
    expected_port: int = 8765,
    sec_fetch_site: str | None = "same-origin",
    audit: HashChainedAuditLog | None = None,
) -> tuple[int, dict[str, Any]]:
    """Runs one episode of the given contract. `audit` is the persistent log, if the server has one."""
    if not validate_host_header(host_header, expected_port):
        return 421, {"error": "DnsRebindingHostRejected"}
    if not validate_sec_fetch_site(sec_fetch_site):
        return 403, {"error": "CrossSiteFetchBlocked"}
    if not token_matches(header_token, expected_token):
        return 403, {"error": "InvalidOrMissingCsrfToken"}
    if len(body_bytes) > MAX_POST_BYTES:
        return 413, {"error": "PayloadTooLarge"}

    # Pre-flight static verification of active .air contract before running a single step
    try:
        verified_mod = parse_and_verify_air(air_spec_source)
    except VerificationError as verr:
        return 500, {"error": f"AirContractVerificationFailed: {verr.code}"}

    try:
        req = json.loads(body_bytes.decode("utf-8"), parse_constant=_reject_non_finite_constant)
    except Exception:
        return 400, {"error": "MalformedOrNonFiniteJson"}
    if not isinstance(req, dict):
        return 400, {"error": "JsonBodyMustBeObject"}

    raw_goal = req.get("goal", "")
    if not isinstance(raw_goal, str) or "\x00" in raw_goal or not raw_goal.strip():
        return 400, {"error": "InvalidOrEmptyGoal"}
    goal = raw_goal.strip()[:1024]

    max_steps = req.get("max_steps", 5)
    if not (isinstance(max_steps, int) and not isinstance(max_steps, bool) and 1 <= max_steps <= 20):
        return 400, {"error": "StepBudgetViolation (must be strict integer 1..20)"}

    raw_tools = req.get("allowed_tools", [])
    if not isinstance(raw_tools, list) or not all(isinstance(t, str) and t in ALLOWED_CAP_NAMES for t in raw_tools):
        return 400, {"error": "InvalidAllowedTools"}

    raw_approve = req.get("approve_writes", False)
    if not isinstance(raw_approve, bool):
        return 400, {"error": "InvalidApproveWritesFlag"}

    if audit is None:
        audit = HashChainedAuditLog()
    first_event = len(audit.events())
    caps = Capabilities(
        llm_reason=deterministic_demo_reasoner,
        kb_list=kb.list_notes,
        kb_search=kb.search,
        kb_write=kb.write_note,
        approve_mutation=lambda title, body: Ok(raw_approve),
        audit_log=audit.append,
    )

    state = HarnessState(
        goal=goal,
        step=0,
        max_steps=max_steps,
        allowed_tools=tuple(dict.fromkeys(raw_tools)),
    )

    # The verified contract is the program: the harness below interprets it step by step.
    try:
        harness = ContractHarness(verified_mod, caps)
    except ValueError as exc:
        return 500, {"error": f"AirContractIncompatibleWithHost: {exc}"}

    started = audit.append({
        "event": "EpisodeStarted",
        "contract_sha256": hashlib.sha256(air_spec_source.encode("utf-8")).hexdigest(),
        "goal": goal,
        "max_steps": max_steps,
        "allowed_tools": list(state.allowed_tools),
        "writes_preauthorized": raw_approve,
    })
    if isinstance(started, Err):
        return 500, {"error": f"AuditFailure: {started.error}"}

    halted_error = None
    for _ in range(20):
        if state.done or state.step >= state.max_steps:
            break
        step_res = harness.step(state)
        if isinstance(step_res, Err):
            halted_error = step_res.error
            break
        state = step_res.value

    return 200, {
        "summary": {
            "verified_module": verified_mod.name,
            "executed_contract": True,
            "topological_order": list(verified_mod.topological_order),
            "done": state.done,
            "steps_used": state.step,
            "max_steps": state.max_steps,
            "halted_error": halted_error,
            "audit_chain_valid": audit.verify_integrity(),
            "last_chunk": state.context_chunks[-1] if state.context_chunks else None,
        },
        "audit_trace": audit.events()[first_event:],
    }

def make_dashboard_handler(
    kb: LocalKnowledgeBase,
    air_spec_source: str,
    session_token: str,
    port: int = 8765,
    audit: HashChainedAuditLog | None = None,
):
    class DashboardHandler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            self.request.settimeout(SOCKET_TIMEOUT_SEC)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not validate_host_header(self.headers.get("Host"), port):
                self._send_json(421, {"error": "DnsRebindingHostRejected"})
                return
            if not validate_sec_fetch_site(self.headers.get("Sec-Fetch-Site")):
                self._send_json(403, {"error": "CrossSiteFetchBlocked"})
                return

            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                nonce = secrets.token_urlsafe(18)
                html_bytes, hdrs = render_index_html(session_token, nonce)
                self.send_response(200)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(html_bytes)
                return

            if parsed.path == "/api/notes":
                if not token_matches(self.headers.get("X-VectoCheck-Token"), session_token):
                    self._send_json(403, {"error": "InvalidOrMissingCsrfToken"})
                    return
                notes_res = kb.list_notes()
                notes = notes_res.value if isinstance(notes_res, Ok) else []
                contents = {}
                for slug in notes:
                    r = kb.read_note(slug)
                    if isinstance(r, Ok):
                        contents[slug] = r.value
                self._send_json(200, {"notes": contents})
                return

            self._send_json(404, {"error": "NotFound"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/api/run":
                self._send_json(404, {"error": "NotFound"})
                return
            try:
                length = int(self.headers.get("Content-Length", "-1"))
            except ValueError:
                self._send_json(400, {"error": "InvalidContentLength"})
                return
            if length < 0 or length > MAX_POST_BYTES:
                self._send_json(413, {"error": "PayloadTooLarge"})
                return
            body = self.rfile.read(length)
            status, resp = execute_harness_request(
                kb=kb,
                air_spec_source=air_spec_source,
                body_bytes=body,
                header_token=self.headers.get("X-VectoCheck-Token"),
                expected_token=session_token,
                host_header=self.headers.get("Host"),
                expected_port=port,
                sec_fetch_site=self.headers.get("Sec-Fetch-Site"),
                audit=audit,
            )
            self._send_json(status, resp)

    return DashboardHandler

AUDIT_KEY_ENV = "VECTOCHECK_AUDIT_KEY"

def open_audit_log(audit_path: Path | str) -> HashChainedAuditLog:
    """Persistent audit log. If VECTOCHECK_AUDIT_KEY (hex, >= 32 hex chars) is set, the chain is
    HMAC-keyed, so someone who can write the file but cannot read the key cannot forge it."""
    key_hex = os.environ.get(AUDIT_KEY_ENV, "").strip()
    key = bytes.fromhex(key_hex) if key_hex else None
    return HashChainedAuditLog(jsonl_path=audit_path, hmac_key=key)

def run_server(
    vault_dir: Path | str,
    air_spec_path: Path | str,
    host: str = "127.0.0.1",
    port: int = 8765,
    audit_path: Path | str | None = None,
) -> None:
    if host != "127.0.0.1":
        raise ValueError("Dashboard server must bind strictly to 127.0.0.1")
    air_src = Path(air_spec_path).read_text(encoding="utf-8")
    parse_and_verify_air(air_src)
    kb = LocalKnowledgeBase(vault_dir)
    if "q3_roadmap" not in (kb.list_notes().value if isinstance(kb.list_notes(), Ok) else []):
        kb.write_note("q3_roadmap", "Q3 Priority: Ship VectoCheck verifier + Rust validator + offline vault.")
    # The audit log outlives the process. It sits next to the vault, not inside it, so no
    # vault capability can name it.
    if audit_path is None:
        audit_path = kb.vault_dir.parent / (kb.vault_dir.name + ".audit.jsonl")
    audit = open_audit_log(audit_path)
    token = secrets.token_hex(24)
    handler_cls = make_dashboard_handler(kb, air_src, token, port=port, audit=audit)
    server = HTTPServer((host, port), handler_cls)
    print(f"VectoCheck Inspector listening strictly on http://{host}:{port}")
    server.serve_forever()
