import hashlib
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from vectocheck_runtime.agent_harness import Err, HashChainedAuditLog, LocalKnowledgeBase, Ok
from vectocheck_dashboard.dashboard_server import (
    AUDIT_KEY_ENV,
    PendingApprovalStore,
    execute_approval_request,
    execute_harness_request,
    make_dashboard_handler,
    open_audit_log,
    render_index_html,
    token_matches,
    validate_host_header,
)

ROOT = Path(__file__).resolve().parents[3]
CANONICAL_AIR = (ROOT / "specs" / "contracts" / "agent_harness.air").read_text(encoding="utf-8")

# A contract that verifies but never dispatches a tool: the dashboard must run THIS, not a
# built-in harness, so an episode under it can neither search nor write.
REASON_ONLY_AIR = """module agent.reason.only version "0.3.0"
cap llm.reason : (String, List[String], List[String]) -> Result[AgentAction, String]
cap audit.log  : (TraceEvent) -> Result[Unit, String]
type ToolCall = Record { tool_name: String, arguments: Map[String, String] }
type AgentAction = Union { InvokeTool(ToolCall), FinalAnswer(String) }
type TraceEvent = Union { Thought(Int32) }
type HarnessState = Record {
  goal: String, step: Int32, max_steps: Int32,
  context_chunks: List[String], allowed_tools: List[String], done: Bool
}
fn execute_step(state: HarnessState) -> Result[HarnessState, String]
  effects [llm.reason, audit.log]
{
  let a = llm.reason(state.goal, state.allowed_tools, state.context_chunks) ?
  audit.log(Thought(state.step)) ?
  return Ok(state with { step: state.step + 1 })
}
"""


def run_body(approve, tools=("kb.search", "kb.write"), max_steps=5):
    return json.dumps({
        "goal": "Summarize roadmap", "max_steps": max_steps, "allowed_tools": list(tools), "approve_writes": approve,
    }).encode()


class TestDashboardSecurity(unittest.TestCase):
    def test_01_blocks_dns_rebinding_host_header(self):
        self.assertTrue(validate_host_header("127.0.0.1:8765", 8765))
        self.assertTrue(validate_host_header("localhost:8765", 8765))
        self.assertFalse(validate_host_header("evil-rebind.attacker.com:8765", 8765))
        self.assertFalse(validate_host_header("", 8765))
        self.assertFalse(validate_host_header("127.0.0.1:9999", 8765))
        self.assertFalse(validate_host_header("127.0.0.1.evil.com", 8765))
        self.assertFalse(validate_host_header(None, 8765))

        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            code, body = execute_harness_request(
                kb, CANONICAL_AIR, b'{"goal":"hi"}', "tok", "tok", host_header="rebind.evil.com:8765"
            )
            self.assertEqual(code, 421)
            self.assertEqual(body["error"], "DnsRebindingHostRejected")

    def test_02_blocks_csrf_and_cross_site_fetch_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            c1, _ = execute_harness_request(kb, CANONICAL_AIR, b'{"goal":"hi"}', "wrong", "secret")
            self.assertEqual(c1, 403)
            c2, b2 = execute_harness_request(
                kb, CANONICAL_AIR, b'{"goal":"hi"}', "secret", "secret", sec_fetch_site="cross-site"
            )
            self.assertEqual(c2, 403)
            self.assertEqual(b2["error"], "CrossSiteFetchBlocked")
            for missing in (None, "", 7):
                c3, _ = execute_harness_request(kb, CANONICAL_AIR, b'{"goal":"hi"}', missing, "secret")
                self.assertEqual(c3, 403, repr(missing))
            c4, _ = execute_harness_request(kb, CANONICAL_AIR, b'{"goal":"hi"}', "", "")
            self.assertEqual(c4, 403)

    def test_03_csp_nonce_and_no_unsafe_inline_or_innerhtml(self):
        html_bytes, hdrs = render_index_html("tok123", "nonceXYZ")
        html = html_bytes.decode("utf-8")
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("unsafe-inline", hdrs["Content-Security-Policy"])
        self.assertIn("'nonce-nonceXYZ'", hdrs["Content-Security-Policy"])
        self.assertEqual(hdrs["X-Frame-Options"], "DENY")
        # Writes are never pre-authorized by default.
        self.assertIn('<input type="checkbox" id="approve_writes" />', html)

    def test_04_blocks_nan_bool_budget_unknown_caps_and_tampered_air_spec(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            # NaN smuggling
            c_nan, _ = execute_harness_request(kb, CANONICAL_AIR, b'{"goal":"x","max_steps":NaN}', "t", "t")
            self.assertEqual(c_nan, 400)
            # Bool as int
            c_bool, _ = execute_harness_request(kb, CANONICAL_AIR, b'{"goal":"x","max_steps":true}', "t", "t")
            self.assertEqual(c_bool, 400)
            # Unknown capability injection
            c_cap, _ = execute_harness_request(
                kb, CANONICAL_AIR, b'{"goal":"x","max_steps":3,"allowed_tools":["shell.exec"]}', "t", "t"
            )
            self.assertEqual(c_cap, 400)
            for bad in (b'{"goal":"x","approve_writes":1}', b'{"goal":"x","approve_writes":"true"}', b'{"goal":""}',
                        b'[1]', b'{"goal":"x","max_steps":21}', b'{"goal":"x","max_steps":0}', b'\xff\xfe', b'{'):
                code, _ = execute_harness_request(kb, CANONICAL_AIR, bad, "t", "t")
                self.assertEqual(code, 400, bad)
            c_big, _ = execute_harness_request(kb, CANONICAL_AIR, b" " * 70_000, "t", "t")
            self.assertEqual(c_big, 413)
            # Corrupted / loop-injected .air contract blocked pre-flight
            bad_air = CANONICAL_AIR.replace("let title = get_or", "while true { }\n      let title = get_or")
            c_air, b_air = execute_harness_request(kb, bad_air, b'{"goal":"x","max_steps":3}', "t", "t")
            self.assertEqual(c_air, 500)
            self.assertIn("E_TURING_LOOP_FORBIDDEN", b_air["error"])

    def test_05_enforces_human_gate_and_full_verified_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            kb.write_note("q3_roadmap", "Deterministic VectoCheck roadmap.")

            c_deny, r_deny = execute_harness_request(kb, CANONICAL_AIR, run_body(False), "tok", "tok")
            self.assertEqual(c_deny, 200)
            self.assertIn("DeniedByHuman", r_deny["summary"]["halted_error"])
            self.assertTrue(r_deny["summary"]["audit_chain_valid"])
            self.assertIsInstance(kb.read_note("q3_summary_brief"), type(kb.read_note("nope")))   # Err: not written
            self.assertIn("DeniedByHuman", [e["event"] for e in r_deny["audit_trace"]])

            # Omitting the flag is a denial too.
            body = json.dumps({"goal": "Summarize roadmap", "allowed_tools": ["kb.search", "kb.write"]}).encode()
            _, r_default = execute_harness_request(kb, CANONICAL_AIR, body, "tok", "tok")
            self.assertIn("DeniedByHuman", r_default["summary"]["halted_error"])

            c_ok, r_ok = execute_harness_request(kb, CANONICAL_AIR, run_body(True), "tok", "tok")
            self.assertEqual(c_ok, 200)
            self.assertTrue(r_ok["summary"]["done"])
            self.assertTrue(r_ok["summary"]["audit_chain_valid"])
            self.assertTrue(r_ok["summary"]["executed_contract"])
            self.assertEqual(r_ok["summary"]["topological_order"], ["advance", "dispatch_verified", "execute_step"])
            self.assertIsInstance(kb.read_note("q3_summary_brief"), Ok)
            events = [e["event"] for e in r_ok["audit_trace"]]
            self.assertEqual(events, ["EpisodeStarted", "ToolExecuted", "WriteApproved", "ToolExecuted", "Completed"])
            self.assertTrue(r_ok["audit_trace"][0]["writes_preauthorized"])

    def test_06_the_dashboard_runs_the_contract_it_was_given(self):
        """Under a contract that only reasons, nothing is searched or written, whatever the UI asks."""
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            kb.write_note("q3_roadmap", "Deterministic VectoCheck roadmap.")
            code, res = execute_harness_request(kb, REASON_ONLY_AIR, run_body(True, max_steps=3), "tok", "tok")
            self.assertEqual(code, 200)
            self.assertEqual(res["summary"]["verified_module"], "agent.reason.only")
            self.assertEqual((res["summary"]["steps_used"], res["summary"]["done"]), (3, False))
            self.assertEqual(kb.list_notes().value, ["q3_roadmap"])
            self.assertEqual([e["event"] for e in res["audit_trace"]], ["EpisodeStarted", "Thought", "Thought", "Thought", "BudgetExhausted"])

    def test_07_contract_needing_a_capability_the_host_lacks_runs_nothing(self):
        needs_net = REASON_ONLY_AIR.replace(
            "cap audit.log ", "cap net.fetch : (String) -> Result[String, String]\ncap audit.log ")
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            code, res = execute_harness_request(kb, needs_net, run_body(True), "tok", "tok")
            self.assertEqual(code, 500)
            self.assertIn("AirContractIncompatibleWithHost", res["error"])
            self.assertIn("net.fetch", res["error"])

    def test_08_audit_log_persists_across_requests_and_restarts(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(Path(tmp) / "vault")
            kb.write_note("q3_roadmap", "Deterministic VectoCheck roadmap.")
            log_path = Path(tmp) / "vault.audit.jsonl"
            key = b"dashboard-test-key-0123456789"
            audit = HashChainedAuditLog(log_path, hmac_key=key)
            _, first = execute_harness_request(kb, CANONICAL_AIR, run_body(False), "tok", "tok", audit=audit)
            _, second = execute_harness_request(kb, CANONICAL_AIR, run_body(True), "tok", "tok", audit=audit)
            # Each response shows only its own episode; the file keeps both, in one chain.
            self.assertEqual(first["audit_trace"][0]["seq"], 0)
            self.assertEqual(second["audit_trace"][0]["event"], "EpisodeStarted")
            self.assertEqual(second["audit_trace"][0]["seq"], len(first["audit_trace"]))
            on_disk = HashChainedAuditLog.verify_and_load_jsonl(log_path, hmac_key=key)
            self.assertIsInstance(on_disk, Ok)
            self.assertEqual(len(on_disk.value), len(first["audit_trace"]) + len(second["audit_trace"]))
            reopened = HashChainedAuditLog(log_path, hmac_key=key)     # "restart"
            _, third = execute_harness_request(kb, CANONICAL_AIR, run_body(False), "tok", "tok", audit=reopened)
            self.assertEqual(third["audit_trace"][0]["seq"], len(on_disk.value))
            # The log is not a note: no vault capability can list or read it.
            self.assertNotIn("vault.audit", " ".join(kb.list_notes().value))

    def test_09_token_check_cannot_be_crashed_by_non_ascii_headers(self):
        self.assertTrue(token_matches("abc", "abc"))
        for presented in ("café", "\udcff", "abc\u0000", "", None, 7, b"abc"):
            self.assertFalse(token_matches(presented, "abc"), repr(presented))
        self.assertFalse(token_matches("", ""))


class TestDashboardOverHttp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.kb = LocalKnowledgeBase(Path(self.tmp.name) / "vault")
        self.kb.write_note("q3_roadmap", "Deterministic VectoCheck roadmap.")
        self.audit = HashChainedAuditLog(Path(self.tmp.name) / "vault.audit.jsonl")
        self.store = PendingApprovalStore()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), None)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.server.RequestHandlerClass = make_dashboard_handler(
            self.kb,
            CANONICAL_AIR,
            "sekret-token",
            port=self.port,
            audit=self.audit,
            approval_store=self.store,
        )
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.store.cancel_all()
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, resp.read(), dict(resp.getheaders())
        finally:
            conn.close()

    def test_index_notes_and_run_end_to_end(self):
        status, html, hdrs = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"sekret-token", html)
        self.assertIn("frame-ancestors 'none'", hdrs["Content-Security-Policy"])

        status, _, _ = self.request("GET", "/api/notes")
        self.assertEqual(status, 403)
        status, raw, _ = self.request("GET", "/api/notes", headers={"X-VectoCheck-Token": "sekret-token"})
        self.assertEqual((status, list(json.loads(raw)["notes"])), (200, ["q3_roadmap"]))

        status, raw, _ = self.request("POST", "/api/run", body=run_body(True), headers={"X-VectoCheck-Token": "sekret-token"})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["summary"]["done"])

    def test_rebinding_cross_site_and_bad_tokens_over_the_wire(self):
        status, _, _ = self.request("GET", "/", headers={"Host": "evil.example:%d" % self.port})
        self.assertEqual(status, 421)
        status, _, _ = self.request("GET", "/", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("POST", "/api/run", body=run_body(True), headers={"X-VectoCheck-Token": "wrong"})
        self.assertEqual(status, 403)
        # Non-ASCII token bytes used to raise TypeError inside compare_digest.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("GET", "/api/notes")
            conn.putheader("X-VectoCheck-Token", b"caf\xc3\xa9\xff")
            conn.endheaders()
            self.assertEqual(conn.getresponse().status, 403)
        finally:
            conn.close()
        status, _, _ = self.request("POST", "/api/run", body=b"x", headers={"Content-Length": "999999"})
        self.assertEqual(status, 413)
        status, _, _ = self.request("POST", "/api/other", body=b"{}")
        self.assertEqual(status, 404)
        self.assertEqual(self.kb.list_notes().value, ["q3_roadmap"])

    def test_interactive_per_write_approval_over_http(self):
        body = json.dumps({
            "goal": "Summarize roadmap",
            "max_steps": 5,
            "allowed_tools": ["kb.search", "kb.write"],
            "approve_writes": False,
            "review_writes": True,
        }).encode("utf-8")
        status, raw, _ = self.request("POST", "/api/run", body=body, headers={"X-VectoCheck-Token": "sekret-token"})
        self.assertEqual(status, 200)
        paused = json.loads(raw)
        self.assertEqual(paused["status"], "pending_approval")
        pending = paused["pending_approval"]
        self.assertEqual(pending["title"], "q3_summary_brief")
        self.assertEqual(
            pending["body_sha256"],
            hashlib.sha256(pending["body"].encode("utf-8")).hexdigest(),
        )
        # While paused, the write must not have touched the vault yet.
        _, notes_raw, _ = self.request("GET", "/api/notes", headers={"X-VectoCheck-Token": "sekret-token"})
        self.assertEqual(sorted(json.loads(notes_raw)["notes"]), ["q3_roadmap"])

        # Bad token or unknown approval_id fails cleanly.
        bad_tok_status, _, _ = self.request(
            "POST",
            "/api/approve",
            body=json.dumps({"approval_id": pending["approval_id"], "approved": True}).encode(),
            headers={"X-VectoCheck-Token": "wrong"},
        )
        self.assertEqual(bad_tok_status, 403)
        missing_status, _, _ = self.request(
            "POST",
            "/api/approve",
            body=json.dumps({"approval_id": "0" * 48, "approved": True}).encode(),
            headers={"X-VectoCheck-Token": "sekret-token"},
        )
        self.assertEqual(missing_status, 404)

        # Approve exact pending write.
        app_status, app_raw, _ = self.request(
            "POST",
            "/api/approve",
            body=json.dumps({"approval_id": pending["approval_id"], "approved": True}).encode(),
            headers={"X-VectoCheck-Token": "sekret-token"},
        )
        self.assertEqual(app_status, 200)
        done = json.loads(app_raw)
        self.assertEqual(done["status"], "completed")
        self.assertTrue(done["summary"]["done"])
        self.assertTrue(done["summary"]["audit_chain_valid"])
        self.assertEqual(
            [e["event"] for e in done["audit_trace"]],
            ["EpisodeStarted", "ToolExecuted", "ApprovalRequested", "ApprovalDecided", "WriteApproved", "ToolExecuted", "Completed"],
        )
        _, notes_after, _ = self.request("GET", "/api/notes", headers={"X-VectoCheck-Token": "sekret-token"})
        self.assertIn("q3_summary_brief", json.loads(notes_after)["notes"])

        # Replay of consumed approval_id fails with 404.
        replay_status, _, _ = self.request(
            "POST",
            "/api/approve",
            body=json.dumps({"approval_id": pending["approval_id"], "approved": True}).encode(),
            headers={"X-VectoCheck-Token": "sekret-token"},
        )
        self.assertEqual(replay_status, 404)

    def test_wire_security_order_methods_server_header_and_vault_errors(self):
        # Host and Sec-Fetch-Site must run BEFORE 404 or reading body.
        s_host, _, hdrs = self.request("POST", "/api/other", body=b"{}", headers={"Host": "evil.example:%d" % self.port})
        self.assertEqual(s_host, 421)
        self.assertEqual(hdrs.get("Server"), "VectoCheck")
        self.assertNotIn("Python", hdrs.get("Server", ""))

        s_fetch, _, _ = self.request("POST", "/api/other", body=b"{}", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(s_fetch, 403)

        # Missing Content-Length on POST -> 411 LengthRequired (send raw HTTP without Content-Length).
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("POST", "/api/run")
            conn.putheader("X-VectoCheck-Token", "sekret-token")
            conn.endheaders()
            resp = conn.getresponse()
            self.assertEqual(resp.status, 411)
            self.assertEqual(json.loads(resp.read())["error"], "LengthRequired")
        finally:
            conn.close()

        # Invalid Content-Length -> 400.
        s_bad_len, b_bad_len, _ = self.request("POST", "/api/run", headers={"Content-Length": "abc", "X-VectoCheck-Token": "sekret-token"})
        self.assertEqual(s_bad_len, 400)
        self.assertEqual(json.loads(b_bad_len)["error"], "InvalidContentLength")

        # Unsupported HTTP methods return 405 JSON with full security headers.
        for method in ("PUT", "DELETE", "OPTIONS", "PATCH", "TRACE"):
            st, raw_m, m_hdrs = self.request(method, "/api/run")
            self.assertEqual(st, 405, method)
            self.assertEqual(m_hdrs.get("Allow"), "GET, POST")
            self.assertEqual(m_hdrs.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(m_hdrs.get("X-Frame-Options"), "DENY")
            self.assertEqual(m_hdrs.get("Cache-Control"), "no-store")
            self.assertEqual(json.loads(raw_m)["error"], "MethodNotAllowed")
        st_head, raw_head, head_hdrs = self.request("HEAD", "/")
        self.assertEqual(st_head, 405)
        self.assertEqual(raw_head, b"")
        self.assertEqual(head_hdrs.get("Allow"), "GET, POST")

        # Vault errors on GET /api/notes propagate as 500 JSON instead of empty data.
        orig_list = self.kb.list_notes
        self.kb.list_notes = lambda: Err("VaultCorrupted")
        try:
            st_err, raw_err, _ = self.request("GET", "/api/notes", headers={"X-VectoCheck-Token": "sekret-token"})
            self.assertEqual(st_err, 500)
            self.assertIn("VaultListError", json.loads(raw_err)["error"])
        finally:
            self.kb.list_notes = orig_list


class TestPhase4HardeningUnit(unittest.TestCase):
    def test_10_render_index_html_validates_token_and_nonce_and_has_approval_ui(self):
        html_bytes, _ = render_index_html("tok_ABC-123", "nonce_XYZ-9")
        html = html_bytes.decode("utf-8")
        for needle in ('id="review_writes"', 'id="approvalCard"', 'id="pendingTitle"', 'id="pendingBody"', 'id="pendingSha"', 'id="approveBtn"', 'id="denyBtn"', '/api/approve'):
            self.assertIn(needle, html)
        for bad in ("tok;alert(1)", "tok'x", "tok<x>", "tok\nx", "tok x", ""):
            with self.assertRaises(ValueError):
                render_index_html(bad, "nonce123")
            with self.assertRaises(ValueError):
                render_index_html("tok123", bad)

    def test_11_validate_host_header_requires_port_and_allows_ipv6(self):
        self.assertFalse(validate_host_header("127.0.0.1", 8765))
        self.assertFalse(validate_host_header("localhost", 8765))
        self.assertFalse(validate_host_header("[::1]", 8765))
        self.assertTrue(validate_host_header("[::1]:8765", 8765))
        self.assertTrue(validate_host_header("127.0.0.1", 80))
        self.assertTrue(validate_host_header("localhost", 80))
        self.assertTrue(validate_host_header("[::1]", 80))

    def test_12_open_audit_log_validates_hmac_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            old = os.environ.get(AUDIT_KEY_ENV)
            try:
                for bad in ("deadbeef", "z" * 32, "a" * 31, "a" * 30 + "  "):
                    os.environ[AUDIT_KEY_ENV] = bad
                    with self.assertRaises(ValueError):
                        open_audit_log(log_path)
                os.environ[AUDIT_KEY_ENV] = "ab" * 16
                log = open_audit_log(log_path)
                self.assertTrue(log.verify_integrity())
            finally:
                if old is None:
                    os.environ.pop(AUDIT_KEY_ENV, None)
                else:
                    os.environ[AUDIT_KEY_ENV] = old

    def test_13_interactive_denial_expiry_and_audit_failure_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(Path(tmp) / "vault")
            kb.write_note("q3_roadmap", "Deterministic VectoCheck roadmap.")
            store = PendingApprovalStore()
            audit = HashChainedAuditLog()
            run_payload = json.dumps({
                "goal": "Summarize roadmap",
                "max_steps": 5,
                "allowed_tools": ["kb.search", "kb.write"],
                "approve_writes": False,
                "review_writes": True,
            }).encode("utf-8")

            c1, r1 = execute_harness_request(kb, CANONICAL_AIR, run_payload, "tok", "tok", audit=audit, approval_store=store)
            self.assertEqual(c1, 200)
            self.assertEqual(r1["status"], "pending_approval")
            aid = r1["approval_id"]

            # Strict input checks on /api/approve
            for bad_approve in (
                json.dumps({"approval_id": aid, "approved": 1}).encode(),
                json.dumps({"approval_id": aid, "approved": "true"}).encode(),
                json.dumps({"approval_id": "", "approved": True}).encode(),
                b'{"approval_id":"x","approved":NaN}',
            ):
                bad_c, _ = execute_approval_request(store, bad_approve, "tok", "tok")
                self.assertEqual(bad_c, 400)

            # Denying the write halts cleanly without touching the vault.
            c2, r2 = execute_approval_request(store, json.dumps({"approval_id": aid, "approved": False}).encode(), "tok", "tok")
            self.assertEqual(c2, 200)
            self.assertEqual(r2["status"], "completed")
            self.assertIn("DeniedByHuman", r2["summary"]["halted_error"])
            self.assertNotIn("q3_summary_brief", kb.list_notes().value)
            self.assertEqual(
                [e["event"] for e in r2["audit_trace"]],
                ["EpisodeStarted", "ToolExecuted", "ApprovalRequested", "ApprovalDecided", "DeniedByHuman", "StepFailed"],
            )

            # Expired pending approvals fail closed and return 404.
            short_store = PendingApprovalStore(ttl_seconds=0.05)
            c3, r3 = execute_harness_request(kb, CANONICAL_AIR, run_payload, "tok", "tok", approval_store=short_store)
            self.assertEqual(c3, 200)
            time.sleep(0.12)
            c4, r4 = execute_approval_request(short_store, json.dumps({"approval_id": r3["approval_id"], "approved": True}).encode(), "tok", "tok")
            self.assertEqual(c4, 404)
            self.assertEqual(r4["error"], "ApprovalNotFoundOrExpired")
            self.assertNotIn("q3_summary_brief", kb.list_notes().value)

            # Audit failure during ApprovalDecided returns 500 and fails closed (note not written).
            fail_store = PendingApprovalStore()
            fail_audit = HashChainedAuditLog()
            c5, r5 = execute_harness_request(kb, CANONICAL_AIR, run_payload, "tok", "tok", audit=fail_audit, approval_store=fail_store)
            self.assertEqual(c5, 200)
            orig_append = fail_audit.append
            fail_audit.append = lambda ev: Err("DiskFull") if ev.get("event") == "ApprovalDecided" else orig_append(ev)
            c6, r6 = execute_approval_request(fail_store, json.dumps({"approval_id": r5["approval_id"], "approved": True}).encode(), "tok", "tok")
            self.assertEqual(c6, 500)
            self.assertIn("AuditFailure", r6["error"])
            time.sleep(0.05)
            self.assertNotIn("q3_summary_brief", kb.list_notes().value)

            # Bounded PendingApprovalStore returns 429 when capacity is exhausted.
            cap_store = PendingApprovalStore(max_pending=1)
            c7, r7 = execute_harness_request(kb, CANONICAL_AIR, run_payload, "tok", "tok", approval_store=cap_store)
            self.assertEqual(c7, 200)
            c8, r8 = execute_harness_request(kb, CANONICAL_AIR, run_payload, "tok", "tok", approval_store=cap_store)
            self.assertEqual(c8, 429)
            self.assertEqual(r8["error"], "TooManyPendingApprovals")
            cap_store.cancel_all()

            # review_writes=True with a contract that hits step budget finishes cleanly with BudgetExhausted.
            c9, r9 = execute_harness_request(
                kb,
                REASON_ONLY_AIR,
                json.dumps({"goal": "Summarize", "max_steps": 2, "allowed_tools": ["kb.search"], "review_writes": True}).encode(),
                "tok",
                "tok",
                approval_store=store,
            )
            self.assertEqual(c9, 200)
            self.assertEqual(r9["status"], "completed")
            self.assertEqual([e["event"] for e in r9["audit_trace"]], ["EpisodeStarted", "Thought", "Thought", "BudgetExhausted"])


if __name__ == "__main__":
    unittest.main()
