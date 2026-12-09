"""
VectoCheck Local Dashboard & Trace Inspector (`dashboard_server.py`), v0.6
Zero-dependency Python 3.10+ loopback HTTP inspector enforcing:
  1. Strict 127.0.0.1 Loopback Bind + DNS-Rebinding `Host` Header Whitelist
  2. Per-Boot 192-bit `X-VectoCheck-Token` CSRF Protection (`secrets.compare_digest`) + `Sec-Fetch-Site` check
  3. Per-Response Cryptographic CSP Nonce (`script-src 'nonce-...'`), `frame-ancestors 'none'`, & `textContent` DOM updates
  4. Slowloris Socket Timeout (10s), `MAX_POST_BYTES = 65_536` ceiling, `411 LengthRequired`, & NaN/Infinity JSON rejection
  5. The `.air` contract is verified and executed via `ContractHarness.run`: a contract that does not
     verify, or does not fit this host, runs nothing.
  6. Per-write human approval gate: interactive runs pause inside `approve.mutation`, show the exact
     `title`, `body`, and `body_sha256` to the operator, and resume only after `POST /api/approve`.
"""
from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time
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
MAX_PENDING_APPROVALS = 16
APPROVAL_TIMEOUT_SECONDS = 300.0
RUN_WAIT_SECONDS = 30.0
AUDIT_KEY_ENV = "VECTOCHECK_AUDIT_KEY"
MIN_AUDIT_HEX_CHARS = 32
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

INDEX_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>VectoCheck Local Harness &amp; Trace Inspector</title>
  <style nonce="__CSP_NONCE__">
    :root {
      --bg: #09090b;
      --bg-elev: #111114;
      --panel: #141417;
      --code: #0c0c0f;
      --ink: #fafafa;
      --muted: #a1a1aa;
      --line: rgba(255, 255, 255, 0.11);
      --line-strong: rgba(255, 255, 255, 0.22);
      --allow: #34d399;
      --ask: #fbbf24;
      --block: #f87171;
      --btn-bg: #fafafa;
      --btn-ink: #09090b;
      --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      -webkit-font-smoothing: antialiased;
      line-height: 1.5;
    }
    .wrap {
      max-width: 1220px;
      margin: 0 auto;
      padding: 24px 28px 40px;
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--line);
      margin-bottom: 24px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.15rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }
    .brand-sub {
      font-size: 0.8rem;
      color: var(--muted);
    }
    .defenses {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    .pill {
      font-family: var(--mono);
      font-size: 0.72rem;
      color: var(--muted);
      background: var(--bg-elev);
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 4px 10px;
    }
    .grid {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
      gap: 20px;
      align-items: start;
    }
    .stack {
      display: flex;
      flex-direction: column;
      gap: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 20px;
    }
    .card h2, .card h3 {
      margin: 0 0 12px;
      font-size: 0.98rem;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .section-label {
      display: block;
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--muted);
      margin: 14px 0 6px;
    }
    input[type="text"], input[type="number"] {
      width: 100%;
      background: var(--code);
      color: var(--ink);
      border: 1px solid var(--line-strong);
      border-radius: 8px;
      padding: 9px 11px;
      font-family: var(--mono);
      font-size: 0.84rem;
    }
    input[type="text"]:focus, input[type="number"]:focus {
      outline: 2px solid var(--ink);
      outline-offset: 1px;
    }
    .check-row {
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      margin-top: 10px;
    }
    .check-item {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      font-size: 0.83rem;
      color: var(--ink);
      cursor: pointer;
    }
    .gate-box {
      margin-top: 14px;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid var(--line);
      background: var(--bg-elev);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .gate-hint {
      font-size: 0.78rem;
      color: var(--muted);
      margin: 0;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border: 1px solid transparent;
      border-radius: 8px;
      padding: 10px 16px;
      font-family: var(--sans);
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      transition: transform 0.12s ease, opacity 0.12s ease;
    }
    .btn:hover:not(:disabled) { transform: translateY(-1px); }
    .btn:active:not(:disabled) { transform: translateY(1px); }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .btn-primary {
      margin-top: 16px;
      background: var(--btn-bg);
      color: var(--btn-ink);
      width: 100%;
    }
    .btn-approve {
      background: var(--allow);
      color: #052e16;
    }
    .btn-deny {
      background: transparent;
      color: var(--block);
      border-color: rgba(248, 113, 113, 0.45);
    }
    .btn-row {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 14px;
    }
    .approval-card {
      border-color: rgba(251, 191, 36, 0.55);
      background: #17140d;
    }
    .status-tag {
      display: inline-block;
      font-family: var(--mono);
      font-size: 0.72rem;
      font-weight: 700;
      color: var(--ask);
      border: 1px solid rgba(251, 191, 36, 0.45);
      border-radius: 6px;
      padding: 2px 8px;
      margin-bottom: 10px;
    }
    .meta-grid {
      display: grid;
      grid-template-columns: auto minmax(0, 1fr);
      gap: 6px 12px;
      font-size: 0.8rem;
      margin-bottom: 10px;
    }
    .meta-k {
      color: var(--muted);
      font-weight: 600;
    }
    .meta-v {
      font-family: var(--mono);
      color: var(--ink);
      overflow-wrap: anywhere;
    }
    pre {
      margin: 0;
      background: var(--code);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 12px;
      font-family: var(--mono);
      font-size: 0.78rem;
      line-height: 1.5;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      max-height: 360px;
      overflow-y: auto;
    }
    .error-banner {
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid rgba(248, 113, 113, 0.5);
      background: rgba(127, 29, 29, 0.35);
      color: #fecaca;
      font-family: var(--mono);
      font-size: 0.8rem;
    }
    .hidden { display: none; }
    .subhead {
      margin: 16px 0 8px;
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--muted);
    }
    @media (max-width: 900px) {
      .grid { grid-template-columns: 1fr; }
      .wrap { padding: 18px 16px 32px; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <svg viewBox="0 0 512 512" width="36" height="36" aria-hidden="true">
          <defs>
            <linearGradient id="dbRim" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="#F59E0B"/><stop offset="50%" stop-color="#FCD34D"/><stop offset="100%" stop-color="#F59E0B"/></linearGradient>
            <linearGradient id="dbTL" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#F8FAFC"/><stop offset="100%" stop-color="#94A3B8"/></linearGradient>
            <linearGradient id="dbTR" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#E2E8F0"/><stop offset="100%" stop-color="#64748B"/></linearGradient>
            <linearGradient id="dbSL" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#CBD5E1"/><stop offset="100%" stop-color="#475569"/></linearGradient>
            <linearGradient id="dbSR" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#64748B"/><stop offset="100%" stop-color="#1E293B"/></linearGradient>
            <linearGradient id="dbBL" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#94A3B8"/><stop offset="100%" stop-color="#334155"/></linearGradient>
            <linearGradient id="dbBR" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#CBD5E1"/><stop offset="100%" stop-color="#475569"/></linearGradient>
          </defs>
          <rect width="512" height="512" rx="104" fill="#0B0F17" stroke="#334155" stroke-width="14"/>
          <g transform="translate(30,30) scale(0.88)">
            <polygon points="256,40 443,148 356,288 256,144" fill="url(#dbTR)"/>
            <polygon points="256,40 256,144 156,288 69,148" fill="url(#dbTL)"/>
            <polygon points="69,148 156,288 156,314 69,364" fill="url(#dbSL)"/>
            <polygon points="443,148 443,364 356,314 356,288" fill="url(#dbSR)"/>
            <polygon points="69,364 156,314 256,314 256,472" fill="url(#dbBL)"/>
            <polygon points="443,364 256,472 256,314 356,314" fill="url(#dbBR)"/>
            <polygon points="256,40 443,148 443,364 256,472 69,364 69,148" fill="none" stroke="#94A3B8" stroke-width="4" stroke-linejoin="round"/>
            <polyline points="69,148 256,40 443,148" fill="none" stroke="url(#dbRim)" stroke-width="14" stroke-linecap="round" stroke-linejoin="round"/>
            <polygon points="256,140 362,318 150,318" fill="#0B0F17" stroke="#94A3B8" stroke-width="4" stroke-linejoin="round"/>
            <line x1="256" y1="256" x2="256" y2="188" stroke="#10B981" stroke-width="10" stroke-linecap="round"/>
            <circle cx="256" cy="176" r="13" fill="#0B0F17" stroke="#10B981" stroke-width="7"/>
            <line x1="256" y1="256" x2="198" y2="290" stroke="#F59E0B" stroke-width="10" stroke-linecap="round"/>
            <circle cx="187" cy="296" r="13" fill="#0B0F17" stroke="#F59E0B" stroke-width="7"/>
            <line x1="256" y1="256" x2="314" y2="290" stroke="#EF4444" stroke-width="10" stroke-linecap="round"/>
            <circle cx="325" cy="296" r="13" fill="#0B0F17" stroke="#EF4444" stroke-width="7"/>
          </g>
        </svg>
        <div>
          <h1>VectoCheck Local Harness &amp; Trace Inspector</h1>
          <div class="brand-sub">Loopback contract runner with per-write human approval</div>
        </div>
      </div>
      <div class="defenses">
        <span class="pill">127.0.0.1 Lock</span>
        <span class="pill">192-bit CSRF</span>
        <span class="pill">Nonce CSP</span>
        <span class="pill">DAG .air</span>
        <span class="pill">SHA-256 Chain</span>
      </div>
    </header>

    <main class="grid">
      <div class="stack">
        <section class="card">
          <h2>Execute Verified Harness Episode</h2>
          <label class="section-label" for="goal">Agent Goal</label>
          <input id="goal" type="text" value="Search roadmap notes and write a Q3 summary brief." />

          <label class="section-label" for="max_steps">StepBudget (1..20)</label>
          <input id="max_steps" type="number" min="1" max="20" value="5" />

          <span class="section-label">Allowed Capabilities</span>
          <div class="check-row">
            <label class="check-item"><input type="checkbox" class="cap" value="kb.list" checked /> cap:kb.list</label>
            <label class="check-item"><input type="checkbox" class="cap" value="kb.search" checked /> cap:kb.search</label>
            <label class="check-item"><input type="checkbox" class="cap" value="kb.write" checked /> cap:kb.write</label>
          </div>

          <span class="section-label">Human Write Gate</span>
          <div class="gate-box">
            <label class="check-item"><input type="checkbox" id="review_writes" checked /> Pause and review each kb.write (recommended)</label>
            <label class="check-item"><input type="checkbox" id="approve_writes" /> Pre-authorize every kb.write in this run (no per-write review)</label>
            <p class="gate-hint">Unchecking both denies every kb.write immediately (fail closed).</p>
          </div>

          <button id="runBtn" class="btn btn-primary" type="button">Run Verified Episode</button>
          <div id="errorBanner" class="error-banner hidden" role="alert"></div>

          <h3 class="subhead">Episode Summary</h3>
          <pre id="outcome">Idle.</pre>
        </section>

        <section id="approvalCard" class="card approval-card hidden" aria-live="polite">
          <span class="status-tag">HUMAN APPROVAL REQUIRED</span>
          <h3>Review Proposed Vault Write</h3>
          <div class="meta-grid">
            <span class="meta-k">Goal</span><span id="pendingGoal" class="meta-v"></span>
            <span class="meta-k">Title</span><code id="pendingTitle" class="meta-v"></code>
            <span class="meta-k">SHA-256</span><code id="pendingSha" class="meta-v"></code>
          </div>
          <span class="section-label">Proposed Note Body</span>
          <pre id="pendingBody"></pre>
          <div class="btn-row">
            <button id="approveBtn" class="btn btn-approve" type="button">Approve Write</button>
            <button id="denyBtn" class="btn btn-deny" type="button">Deny Write</button>
          </div>
        </section>
      </div>

      <div class="stack">
        <section class="card">
          <h2>SHA-256 Hash-Chained Audit Trace</h2>
          <pre id="trace">[]</pre>
          <h3 class="subhead">Vault Notes</h3>
          <pre id="notes">Loading...</pre>
        </section>
      </div>
    </main>
  </div>

  <script nonce="__CSP_NONCE__">
    const TOKEN = "__CSRF_TOKEN__";
    let activeApprovalId = null;

    const runBtn = document.getElementById("runBtn");
    const approveBtn = document.getElementById("approveBtn");
    const denyBtn = document.getElementById("denyBtn");
    const reviewEl = document.getElementById("review_writes");
    const approveAllEl = document.getElementById("approve_writes");
    const approvalCard = document.getElementById("approvalCard");
    const errorBanner = document.getElementById("errorBanner");

    function showError(msg) {
      errorBanner.textContent = msg;
      errorBanner.classList.remove("hidden");
    }

    function clearError() {
      errorBanner.textContent = "";
      errorBanner.classList.add("hidden");
    }

    function hideApprovalCard() {
      activeApprovalId = null;
      approvalCard.classList.add("hidden");
      document.getElementById("pendingGoal").textContent = "";
      document.getElementById("pendingTitle").textContent = "";
      document.getElementById("pendingSha").textContent = "";
      document.getElementById("pendingBody").textContent = "";
      runBtn.disabled = false;
      runBtn.textContent = "Run Verified Episode";
    }

    function showApprovalCard(pending) {
      activeApprovalId = pending.approval_id;
      document.getElementById("pendingGoal").textContent = pending.goal || "";
      document.getElementById("pendingTitle").textContent = pending.title || "";
      document.getElementById("pendingSha").textContent = pending.body_sha256 || "";
      document.getElementById("pendingBody").textContent = pending.body || "";
      approveBtn.disabled = false;
      denyBtn.disabled = false;
      approvalCard.classList.remove("hidden");
      runBtn.disabled = true;
      runBtn.textContent = "Awaiting Write Approval...";
    }

    function renderRunState(data) {
      document.getElementById("outcome").textContent = JSON.stringify(data.summary || data, null, 2);
      document.getElementById("trace").textContent = JSON.stringify(data.audit_trace || [], null, 2);
      if (data.status === "pending_approval" && data.pending_approval) {
        showApprovalCard(data.pending_approval);
      } else {
        hideApprovalCard();
      }
    }

    async function fetchJson(url, options) {
      const res = await fetch(url, options);
      const raw = await res.text();
      let data = null;
      try {
        data = raw ? JSON.parse(raw) : {};
      } catch (_err) {
        throw new Error("Invalid JSON response (HTTP " + res.status + ")");
      }
      if (!res.ok) {
        throw new Error((data && data.error) ? data.error : ("Request failed (HTTP " + res.status + ")"));
      }
      return data;
    }

    async function refreshNotes() {
      try {
        const data = await fetchJson("/api/notes", {
          headers: { "X-VectoCheck-Token": TOKEN }
        });
        document.getElementById("notes").textContent = JSON.stringify(data.notes || data, null, 2);
      } catch (err) {
        showError("Notes refresh failed: " + err.message);
      }
    }

    approveAllEl.addEventListener("change", () => {
      if (approveAllEl.checked) {
        reviewEl.checked = false;
      }
    });

    reviewEl.addEventListener("change", () => {
      if (reviewEl.checked) {
        approveAllEl.checked = false;
      }
    });

    runBtn.addEventListener("click", async () => {
      clearError();
      hideApprovalCard();
      runBtn.disabled = true;
      runBtn.textContent = "Running...";
      try {
        const caps = Array.from(document.querySelectorAll(".cap:checked")).map(el => el.value);
        const approveWrites = approveAllEl.checked;
        const payload = {
          goal: document.getElementById("goal").value,
          max_steps: Number(document.getElementById("max_steps").value),
          allowed_tools: caps,
          approve_writes: approveWrites,
          review_writes: !approveWrites && reviewEl.checked
        };
        const data = await fetchJson("/api/run", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-VectoCheck-Token": TOKEN },
          body: JSON.stringify(payload)
        });
        renderRunState(data);
        await refreshNotes();
      } catch (err) {
        hideApprovalCard();
        showError("Run failed: " + err.message);
      }
    });

    async function sendDecision(approved) {
      if (!activeApprovalId) {
        return;
      }
      clearError();
      approveBtn.disabled = true;
      denyBtn.disabled = true;
      try {
        const data = await fetchJson("/api/approve", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-VectoCheck-Token": TOKEN },
          body: JSON.stringify({ approval_id: activeApprovalId, approved: approved })
        });
        renderRunState(data);
        await refreshNotes();
      } catch (err) {
        hideApprovalCard();
        showError("Approval decision failed: " + err.message);
      }
    }

    approveBtn.addEventListener("click", () => sendDecision(true));
    denyBtn.addEventListener("click", () => sendDecision(false));

    refreshNotes();
  </script>
</body>
</html>
"""


def validate_host_header(host_header: str | None, expected_port: int = 8765) -> bool:
    """Blocks DNS-rebinding attacks; requires explicit port unless expected_port == 80."""
    if not isinstance(host_header, str) or not host_header:
        return False
    allowed = {
        f"127.0.0.1:{expected_port}",
        f"localhost:{expected_port}",
        f"[::1]:{expected_port}",
    }
    if expected_port == 80:
        allowed.update({"127.0.0.1", "localhost", "[::1]"})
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


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"DuplicateJsonKeyForbidden: {k}")
        out[k] = v
    return out


def _parse_json_object(body_bytes: bytes) -> tuple[dict[str, Any] | None, str | None]:
    try:
        req = json.loads(
            body_bytes.decode("utf-8"),
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_no_duplicate_keys,
        )
    except Exception:
        return None, "MalformedOrNonFiniteJson"
    if not isinstance(req, dict):
        return None, "JsonBodyMustBeObject"
    return req, None


def render_index_html(session_token: str, csp_nonce: str) -> tuple[bytes, dict[str, str]]:
    if not isinstance(session_token, str) or not _SAFE_TOKEN_RE.fullmatch(session_token):
        raise ValueError("session_token must contain only [A-Za-z0-9_-]")
    if not isinstance(csp_nonce, str) or not _SAFE_TOKEN_RE.fullmatch(csp_nonce):
        raise ValueError("csp_nonce must contain only [A-Za-z0-9_-]")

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


def _check_request_guards(
    host_header: str | None,
    expected_port: int,
    sec_fetch_site: str | None,
    header_token: str | None = None,
    expected_token: str | None = None,
    require_token: bool = True,
) -> tuple[int, dict[str, Any]] | None:
    if not validate_host_header(host_header, expected_port):
        return 421, {"error": "DnsRebindingHostRejected"}
    if not validate_sec_fetch_site(sec_fetch_site):
        return 403, {"error": "CrossSiteFetchBlocked"}
    if require_token and not token_matches(header_token, expected_token or ""):
        return 403, {"error": "InvalidOrMissingCsrfToken"}
    return None


def _steps_from_trace(trace: list[dict[str, Any]]) -> int:
    for ev in reversed(trace):
        if ev.get("event") == "StepFailed" and type(ev.get("step")) is int:
            return ev["step"]
    done_steps = [
        ev["step"] + 1
        for ev in trace
        if ev.get("event") in ("ToolExecuted", "Completed", "Thought") and type(ev.get("step")) is int
    ]
    return max(done_steps) if done_steps else 0


def _build_summary(
    verified_mod: Any,
    done: bool,
    steps_used: int,
    max_steps: int,
    halted_error: str | None,
    audit: HashChainedAuditLog,
    last_chunk: str | None,
) -> dict[str, Any]:
    return {
        "verified_module": verified_mod.name,
        "executed_contract": True,
        "topological_order": list(verified_mod.topological_order),
        "done": done,
        "steps_used": steps_used,
        "max_steps": max_steps,
        "halted_error": halted_error,
        "audit_chain_valid": audit.verify_integrity(),
        "last_chunk": last_chunk,
    }


class _EpisodeSession:
    """Thread-safe coordinator between a paused ContractHarness worker and HTTP handlers."""

    def __init__(
        self,
        verified_mod: Any,
        max_steps: int,
        audit: HashChainedAuditLog,
        first_event: int,
    ) -> None:
        self.cond = threading.Condition()
        self.verified_mod = verified_mod
        self.max_steps = max_steps
        self.audit = audit
        self.first_event = first_event
        self.state = "running"
        self.seq_epoch = 0
        self.pending: dict[str, str] | None = None
        self.decision_ready = False
        self.approved_choice = False
        self.result_status = 200
        self.result_payload: dict[str, Any] = {}

    def pause_for_approval(self, pending_info: dict[str, str]) -> None:
        with self.cond:
            self.pending = pending_info
            self.state = "pending_approval"
            self.decision_ready = False
            self.approved_choice = False
            self.seq_epoch += 1
            self.cond.notify_all()

    def wait_for_decision(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        with self.cond:
            while not self.decision_ready:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.pending = None
                    self.state = "running"
                    return False
                self.cond.wait(timeout=remaining)
            choice = bool(self.approved_choice)
            self.pending = None
            self.state = "running"
            return choice

    def deliver_decision(self, approved: bool) -> int:
        with self.cond:
            epoch = self.seq_epoch
            self.approved_choice = bool(approved)
            self.decision_ready = True
            self.cond.notify_all()
            return epoch

    def finish(self, status: int, payload: dict[str, Any]) -> None:
        with self.cond:
            self.pending = None
            self.state = "completed"
            self.result_status = status
            self.result_payload = payload
            self.seq_epoch += 1
            self.cond.notify_all()

    def current_response(self) -> tuple[int, dict[str, Any]]:
        with self.cond:
            if self.state == "completed":
                return self.result_status, self.result_payload
            if self.state == "pending_approval" and self.pending is not None:
                trace = self.audit.events()[self.first_event:]
                return 200, {
                    "status": "pending_approval",
                    "approval_id": self.pending["approval_id"],
                    "pending_approval": dict(self.pending),
                    "summary": _build_summary(
                        self.verified_mod,
                        done=False,
                        steps_used=_steps_from_trace(trace),
                        max_steps=self.max_steps,
                        halted_error=None,
                        audit=self.audit,
                        last_chunk=None,
                    ),
                    "audit_trace": trace,
                }
            return 504, {"error": "EpisodeWaitTimeout"}

    def wait_for_next_pause_or_done(self, after_epoch: int, timeout: float) -> tuple[int, dict[str, Any]]:
        deadline = time.monotonic() + timeout
        with self.cond:
            while self.state == "running" or self.seq_epoch <= after_epoch:
                if self.state == "completed":
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return 504, {"error": "EpisodeWaitTimeout"}
                self.cond.wait(timeout=remaining)
        return self.current_response()


class _PendingApprovalItem:
    def __init__(self, approval_id: str, session: _EpisodeSession, info: dict[str, str], created_at: float) -> None:
        self.approval_id = approval_id
        self.session = session
        self.info = info
        self.created_at = created_at
        self.in_progress = False


class PendingApprovalStore:
    """Bounded, TTL-enforced, single-use store for paused write approvals."""

    def __init__(
        self,
        max_pending: int = MAX_PENDING_APPROVALS,
        ttl_seconds: float = APPROVAL_TIMEOUT_SECONDS,
        clock: Any = time.monotonic,
    ) -> None:
        self.max_pending = max_pending
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._items: dict[str, _PendingApprovalItem] = {}

    def _prune_locked(self) -> None:
        now = self.clock()
        expired = [
            item
            for item in self._items.values()
            if not item.in_progress and (now - item.created_at) > self.ttl_seconds
        ]
        for item in expired:
            self._items.pop(item.approval_id, None)
            item.session.deliver_decision(False)

    def is_full(self) -> bool:
        with self._lock:
            self._prune_locked()
            return len(self._items) >= self.max_pending

    def register(
        self,
        session: _EpisodeSession,
        title: str,
        body: str,
        body_sha256: str,
        goal: str,
    ) -> dict[str, str] | None:
        with self._lock:
            self._prune_locked()
            if len(self._items) >= self.max_pending:
                return None
            approval_id = secrets.token_hex(24)
            info = {
                "approval_id": approval_id,
                "title": title,
                "body": body,
                "body_sha256": body_sha256,
                "goal": goal,
            }
            self._items[approval_id] = _PendingApprovalItem(approval_id, session, info, self.clock())
            return info

    def claim(self, approval_id: str) -> tuple[_PendingApprovalItem | None, str | None]:
        with self._lock:
            self._prune_locked()
            item = self._items.get(approval_id)
            if item is None:
                return None, "not_found"
            if item.in_progress:
                return None, "in_progress"
            item.in_progress = True
            return item, None

    def remove(self, approval_id: str) -> None:
        with self._lock:
            self._items.pop(approval_id, None)

    def cancel_all(self) -> None:
        with self._lock:
            items = list(self._items.values())
            self._items.clear()
        for item in items:
            item.session.deliver_decision(False)


def _finalize_run_result(
    verified_mod: Any,
    max_steps: int,
    audit: HashChainedAuditLog,
    first_event: int,
    run_res: Any,
) -> dict[str, Any]:
    trace = audit.events()[first_event:]
    if isinstance(run_res, Ok):
        final_state = run_res.value
        summary = _build_summary(
            verified_mod,
            done=final_state.done,
            steps_used=final_state.step,
            max_steps=final_state.max_steps,
            halted_error=None,
            audit=audit,
            last_chunk=final_state.context_chunks[-1] if final_state.context_chunks else None,
        )
    else:
        summary = _build_summary(
            verified_mod,
            done=False,
            steps_used=_steps_from_trace(trace),
            max_steps=max_steps,
            halted_error=run_res.error,
            audit=audit,
            last_chunk=None,
        )
    return {
        "status": "completed",
        "summary": summary,
        "audit_trace": trace,
    }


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
    approval_store: PendingApprovalStore | None = None,
) -> tuple[int, dict[str, Any]]:
    """Runs one episode of the given contract. `audit` is the persistent log, if the server has one."""
    rejected = _check_request_guards(host_header, expected_port, sec_fetch_site, header_token, expected_token, True)
    if rejected is not None:
        return rejected
    if len(body_bytes) > MAX_POST_BYTES:
        return 413, {"error": "PayloadTooLarge"}

    # Pre-flight static verification of active .air contract before running a single step
    try:
        verified_mod = parse_and_verify_air(air_spec_source)
    except VerificationError as verr:
        return 500, {"error": f"AirContractVerificationFailed: {verr.code}"}

    req, json_err = _parse_json_object(body_bytes)
    if json_err is not None or req is None:
        return 400, {"error": json_err or "MalformedOrNonFiniteJson"}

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
    if type(raw_approve) is not bool:
        return 400, {"error": "InvalidApproveWritesFlag"}

    raw_review = req.get("review_writes", False)
    if type(raw_review) is not bool:
        return 400, {"error": "InvalidReviewWritesFlag"}

    interactive_review = (not raw_approve) and raw_review
    if interactive_review and approval_store is None:
        return 400, {"error": "InteractiveApprovalUnavailable"}
    if interactive_review and approval_store is not None and approval_store.is_full():
        return 429, {"error": "TooManyPendingApprovals"}

    if audit is None:
        audit = HashChainedAuditLog()
    first_event = len(audit.events())

    state = HarnessState(
        goal=goal,
        step=0,
        max_steps=max_steps,
        allowed_tools=tuple(dict.fromkeys(raw_tools)),
    )

    if not interactive_review:
        caps = Capabilities(
            llm_reason=deterministic_demo_reasoner,
            kb_list=kb.list_notes,
            kb_search=kb.search,
            kb_write=kb.write_note,
            approve_mutation=lambda title, body: Ok(raw_approve),
            audit_log=audit.append,
        )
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

        run_res = harness.run(state)
        return 200, _finalize_run_result(verified_mod, max_steps, audit, first_event, run_res)

    assert approval_store is not None
    session = _EpisodeSession(verified_mod, max_steps, audit, first_event)

    def interactive_approver(title: str, body: str):
        body_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
        req_logged = audit.append({
            "event": "ApprovalRequested",
            "title": title[:128],
            "body_sha256": body_sha256,
        })
        if isinstance(req_logged, Err):
            return Err(f"AuditFailure: {req_logged.error}")
        info = approval_store.register(session, title, body, body_sha256, goal)
        if info is None:
            return Err("TooManyPendingApprovals")
        session.pause_for_approval(info)
        approved = session.wait_for_decision(approval_store.ttl_seconds)
        approval_store.remove(info["approval_id"])
        return Ok(bool(approved))

    caps = Capabilities(
        llm_reason=deterministic_demo_reasoner,
        kb_list=kb.list_notes,
        kb_search=kb.search,
        kb_write=kb.write_note,
        approve_mutation=interactive_approver,
        audit_log=audit.append,
    )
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
        "writes_preauthorized": False,
        "interactive_review": True,
    })
    if isinstance(started, Err):
        return 500, {"error": f"AuditFailure: {started.error}"}

    def worker() -> None:
        res = harness.run(state)
        session.finish(200, _finalize_run_result(verified_mod, max_steps, audit, first_event, res))

    threading.Thread(target=worker, daemon=True).start()
    return session.wait_for_next_pause_or_done(after_epoch=0, timeout=RUN_WAIT_SECONDS)


def execute_approval_request(
    approval_store: PendingApprovalStore,
    body_bytes: bytes,
    header_token: str | None,
    expected_token: str,
    host_header: str | None = "127.0.0.1:8765",
    expected_port: int = 8765,
    sec_fetch_site: str | None = "same-origin",
) -> tuple[int, dict[str, Any]]:
    """Resolves one pending write approval and waits for the paused episode to pause again or finish."""
    rejected = _check_request_guards(host_header, expected_port, sec_fetch_site, header_token, expected_token, True)
    if rejected is not None:
        return rejected
    if len(body_bytes) > MAX_POST_BYTES:
        return 413, {"error": "PayloadTooLarge"}

    req, json_err = _parse_json_object(body_bytes)
    if json_err is not None or req is None:
        return 400, {"error": json_err or "MalformedOrNonFiniteJson"}

    approval_id = req.get("approval_id")
    if not isinstance(approval_id, str) or not approval_id or not _SAFE_TOKEN_RE.fullmatch(approval_id):
        return 400, {"error": "InvalidApprovalId"}

    approved = req.get("approved")
    if type(approved) is not bool:
        return 400, {"error": "InvalidApprovedFlag"}

    item, err_kind = approval_store.claim(approval_id)
    if item is None:
        if err_kind == "in_progress":
            return 409, {"error": "ApprovalAlreadyInProgress"}
        return 404, {"error": "ApprovalNotFoundOrExpired"}

    session = item.session
    decided = session.audit.append({
        "event": "ApprovalDecided",
        "approval_id": approval_id,
        "approved": approved,
        "title": item.info["title"][:128],
        "body_sha256": item.info["body_sha256"],
    })
    if isinstance(decided, Err):
        approval_store.remove(approval_id)
        session.deliver_decision(False)
        return 500, {"error": f"AuditFailure: {decided.error}"}

    approval_store.remove(approval_id)
    epoch = session.deliver_decision(approved)
    return session.wait_for_next_pause_or_done(after_epoch=epoch, timeout=RUN_WAIT_SECONDS)


def make_dashboard_handler(
    kb: LocalKnowledgeBase,
    air_spec_source: str,
    session_token: str,
    port: int = 8765,
    audit: HashChainedAuditLog | None = None,
    approval_store: PendingApprovalStore | None = None,
):
    store = approval_store if approval_store is not None else PendingApprovalStore()

    class DashboardHandler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "VectoCheck"

        def setup(self) -> None:
            super().setup()
            self.request.settimeout(SOCKET_TIMEOUT_SEC)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _write_security_headers(self, extra_headers: dict[str, str] | None = None) -> None:
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
            head_only: bool = False,
        ) -> None:
            raw = b"" if head_only else json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._write_security_headers(extra_headers)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            is_head = getattr(self, "command", "") == "HEAD"
            if code == 501:
                self._send_json(405, {"error": "MethodNotAllowed"}, {"Allow": "GET, POST"}, head_only=is_head)
                return
            self._send_json(code, {"error": message or "RequestError"}, head_only=is_head)

        def _reject_unsupported_method(self, head_only: bool = False) -> None:
            rejected = _check_request_guards(
                self.headers.get("Host"),
                port,
                self.headers.get("Sec-Fetch-Site"),
                require_token=False,
            )
            if rejected is not None:
                self._send_json(rejected[0], rejected[1], head_only=head_only)
                return
            self._send_json(405, {"error": "MethodNotAllowed"}, {"Allow": "GET, POST"}, head_only=head_only)

        def do_HEAD(self) -> None:
            self._reject_unsupported_method(head_only=True)

        def do_OPTIONS(self) -> None:
            self._reject_unsupported_method()

        def do_PUT(self) -> None:
            self._reject_unsupported_method()

        def do_DELETE(self) -> None:
            self._reject_unsupported_method()

        def do_PATCH(self) -> None:
            self._reject_unsupported_method()

        def do_GET(self) -> None:
            rejected = _check_request_guards(
                self.headers.get("Host"),
                port,
                self.headers.get("Sec-Fetch-Site"),
                require_token=False,
            )
            if rejected is not None:
                self._send_json(rejected[0], rejected[1])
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
                if isinstance(notes_res, Err):
                    self._send_json(500, {"error": f"VaultListError: {notes_res.error}"})
                    return
                contents: dict[str, str] = {}
                for slug in notes_res.value:
                    r = kb.read_note(slug)
                    if isinstance(r, Err):
                        self._send_json(500, {"error": f"VaultReadError: {r.error}"})
                        return
                    contents[slug] = r.value
                self._send_json(200, {"notes": contents})
                return

            self._send_json(404, {"error": "NotFound"})

        def do_POST(self) -> None:
            rejected = _check_request_guards(
                self.headers.get("Host"),
                port,
                self.headers.get("Sec-Fetch-Site"),
                require_token=False,
            )
            if rejected is not None:
                self._send_json(rejected[0], rejected[1])
                return

            parsed = urllib.parse.urlparse(self.path)
            if parsed.path not in ("/api/run", "/api/approve"):
                self._send_json(404, {"error": "NotFound"})
                return

            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._send_json(411, {"error": "LengthRequired"})
                return
            cleaned_len = raw_len.strip()
            if not cleaned_len.isdigit():
                self._send_json(400, {"error": "InvalidContentLength"})
                return
            length = int(cleaned_len)
            if length > MAX_POST_BYTES:
                self._send_json(413, {"error": "PayloadTooLarge"})
                return

            if not token_matches(self.headers.get("X-VectoCheck-Token"), session_token):
                self._send_json(403, {"error": "InvalidOrMissingCsrfToken"})
                return

            try:
                body = self.rfile.read(length)
            except OSError:
                self._send_json(400, {"error": "RequestReadFailed"})
                return
            if len(body) != length:
                self._send_json(400, {"error": "TruncatedRequestBody"})
                return

            if parsed.path == "/api/approve":
                status, resp = execute_approval_request(
                    approval_store=store,
                    body_bytes=body,
                    header_token=self.headers.get("X-VectoCheck-Token"),
                    expected_token=session_token,
                    host_header=self.headers.get("Host"),
                    expected_port=port,
                    sec_fetch_site=self.headers.get("Sec-Fetch-Site"),
                )
                self._send_json(status, resp)
                return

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
                approval_store=store,
            )
            self._send_json(status, resp)

    return DashboardHandler


def open_audit_log(audit_path: Path | str) -> HashChainedAuditLog:
    """Persistent audit log. If VECTOCHECK_AUDIT_KEY (hex, >= 32 hex chars) is set, the chain is
    HMAC-keyed, so someone who can write the file but cannot read the key cannot forge it."""
    key_hex = os.environ.get(AUDIT_KEY_ENV, "").strip()
    key: bytes | None = None
    if key_hex:
        if len(key_hex) < MIN_AUDIT_HEX_CHARS or len(key_hex) % 2 != 0 or not _HEX_RE.fullmatch(key_hex):
            raise ValueError(f"{AUDIT_KEY_ENV} must be even-length hexadecimal of at least {MIN_AUDIT_HEX_CHARS} chars")
        key = bytes.fromhex(key_hex)
    return HashChainedAuditLog(jsonl_path=audit_path, hmac_key=key)


class _LoopbackThreadingServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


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
    listed = kb.list_notes()
    if isinstance(listed, Err):
        raise RuntimeError(f"Could not list vault notes: {listed.error}")
    if "q3_roadmap" not in listed.value:
        seeded = kb.write_note("q3_roadmap", "Q3 Priority: Ship VectoCheck verifier + Rust validator + offline vault.")
        if isinstance(seeded, Err):
            raise RuntimeError(f"Could not seed initial vault note: {seeded.error}")
    # The audit log outlives the process. It sits next to the vault, not inside it, so no
    # vault capability can name it.
    if audit_path is None:
        audit_path = kb.vault_dir.parent / (kb.vault_dir.name + ".audit.jsonl")
    audit = open_audit_log(audit_path)
    token = secrets.token_hex(24)
    store = PendingApprovalStore()
    handler_cls = make_dashboard_handler(kb, air_src, token, port=port, audit=audit, approval_store=store)
    server = _LoopbackThreadingServer((host, port), handler_cls)
    print(f"VectoCheck Inspector listening strictly on http://{host}:{port}")
    try:
        server.serve_forever()
    finally:
        store.cancel_all()
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    default_spec = Path(__file__).resolve().parents[3] / "specs" / "contracts" / "agent_harness.air"
    parser = argparse.ArgumentParser(description="Run the VectoCheck loopback trace inspector.")
    parser.add_argument("--vault", default=".vectocheck-vault", help="Vault directory (default: .vectocheck-vault)")
    parser.add_argument("--spec", default=str(default_spec), help="Path to .air contract")
    parser.add_argument("--port", type=int, default=8765, help="Loopback TCP port (default: 8765)")
    parser.add_argument("--audit", default=None, help="Audit log JSONL path (default: next to vault)")
    args = parser.parse_args(argv)
    run_server(args.vault, args.spec, host="127.0.0.1", port=args.port, audit_path=args.audit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
