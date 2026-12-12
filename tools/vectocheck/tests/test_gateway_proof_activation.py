"""End-to-end local tests for Track 2 proof-required gateway activation, reload, rollback, and observability."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from vectocheck import cli
from vectocheck.gateway.config import ConfigError, load_config
from vectocheck.gateway.core import Gateway, Session
from vectocheck.gateway.http_transport import make_handler
from vectocheck.gateway.policy import PolicyActivationError, load_verified_policy
from vectocheck.policy_verifier import verify_policy_source
from vectocheck.proof_bundle import MAX_PROOF_BYTES, MAX_PROOF_FILE_BYTES, MAX_SOURCE_BYTES, PROOF_ENGINE_VERSION
from vectocheck_runtime.agent_harness import HashChainedAuditLog

HERE = Path(__file__).resolve().parents[1]
REPO_ROOT = HERE.parents[1]
ACCEPTANCE = REPO_ROOT / "tests" / "acceptance" / "v0_7"
DEMO = HERE / "examples" / "gateway_demo"
sys.path.insert(0, str(DEMO))
import mock_server  # noqa: E402

TOKEN = "c" * 40
ADMIN = "a" * 40


class FakePayClient:
    def __init__(self):
        self.tools = [dict(t) for t in mock_server.TOOLS["pay"]]
        self.calls = []

    def list_tools(self):
        return self.tools

    def call_tool(self, name, args):
        self.calls.append((name, args))
        return mock_server.call("pay", name, args)

    def close(self):
        pass


def _make_fake_connect(clients: dict[str, FakePayClient]):
    def _connect(spec):
        clients.setdefault(spec.name, FakePayClient())
        return clients[spec.name]
    return _connect


def _read_acc(name: str) -> str:
    return (ACCEPTANCE / name).read_bytes().decode("utf-8")


def _prove_to(src: str, proof_path: Path) -> dict:
    res = verify_policy_source(src, "decide")
    assert res.verdict == "Verified" and res.activation_eligible and res.proof_bundle is not None, res
    proof_path.write_text(json.dumps(res.proof_bundle, indent=2) + "\n", encoding="utf-8", newline="\n")
    return res.proof_bundle


def _run_cli(*argv: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class GatewayProofActivationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.clients: dict[str, FakePayClient] = {}
        self.connect_fn = _make_fake_connect(self.clients)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _setup_dir(self, name: str = "gw", *, proof_required: bool = True, approval: str = "queue", **extra) -> tuple[Path, Path]:
        d = self.tmp / name
        d.mkdir(parents=True, exist_ok=True)
        pol_a = d / "policy_a.air"
        pol_a.write_text(_read_acc("gateway_refund_policy_a.air"), encoding="utf-8", newline="\n")
        proof_a = d / "policy_a.proof.json"
        _prove_to(pol_a.read_text(encoding="utf-8"), proof_a)

        cfg = {
            "name": "refund-gateway",
            "policy": "policy_a.air",
            "proof_required": proof_required,
            "proof": "policy_a.proof.json",
            "approval": approval,
            "state_dir": ".state",
            "servers": {
                "pay": {"command": ["python", "unused.py"]},
            },
        }
        cfg.update(extra)
        cfg_path = d / "vectocheck-gateway.json"
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8", newline="\n")
        return d, cfg_path

    def test_locked_case_3_policy_a_activation_and_human_approval_flow(self):
        d, cfg_path = self._setup_dir()
        gw = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw.close)

        self.assertTrue(gw.policy.proof_info["proof_required"])
        self.assertEqual(gw.policy.proof_info["proof_status"], "verified")
        self.assertEqual(gw.policy.version, "1.0.0")

        s = Session()
        # 49,999 is allowed immediately
        r_low = gw.call_tool(s, "pay__refund_payment", {"amount_cents": 49999})
        self.assertFalse(r_low.get("isError"), r_low)
        self.assertEqual(len(self.clients["pay"].calls), 1)

        # 50,000 asks for human approval; verifier never executes the action itself
        r_high = gw.call_tool(s, "pay__refund_payment", {"amount_cents": 50000})
        self.assertTrue(r_high["isError"])
        self.assertEqual(r_high["structuredContent"]["verdict"], "pending")
        self.assertEqual(len(self.clients["pay"].calls), 1)
        aid = r_high["structuredContent"]["approval_id"]

        gw.decide_approval(aid, True, "operator")
        r_retry = gw.call_tool(s, "pay__refund_payment", {"amount_cents": 50000})
        self.assertFalse(r_retry.get("isError"), r_retry)
        self.assertEqual(len(self.clients["pay"].calls), 2)

        events = gw.audit_log.events()
        self.assertEqual(events[0]["event"], "GatewayStarted")
        self.assertTrue(events[0]["proof_required"])
        self.assertEqual(events[0]["proof_status"], "verified")
        self.assertEqual(events[0]["policy_version"], "1.0.0")
        res = HashChainedAuditLog.verify_and_load_jsonl(gw.cfg.state_dir / "audit.jsonl")
        self.assertTrue(hasattr(res, "value"), res)

    def test_locked_case_4_and_5_stale_reload_declined_then_fresh_proof_activates(self):
        d, cfg_path = self._setup_dir()
        gw = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw.close)
        s = Session()

        # Hold a pending approval at 50,000 before reload tests
        held = gw.call_tool(s, "pay__refund_payment", {"amount_cents": 50000})
        aid = held["structuredContent"]["approval_id"]

        # Candidate B with Policy A's stale proof must fail reload and leave Policy A active
        pol_b = d / "policy_b.air"
        pol_b.write_text(_read_acc("gateway_refund_policy_b.air"), encoding="utf-8", newline="\n")
        stale_res = gw.reload_policy(pol_b, d / "policy_a.proof.json", actor="op-1")
        self.assertFalse(stale_res.ok)
        self.assertEqual(stale_res.reason_code, "SOURCE_MISMATCH")
        self.assertEqual(gw.policy.version, "1.0.0")
        self.assertEqual(stale_res.active_policy_version, "1.0.0")

        # 40,000 still gets Policy A's Allow outcome; pending approval for 50,000 still intact
        r_40k = gw.call_tool(s, "pay__refund_payment", {"amount_cents": 40000})
        self.assertFalse(r_40k.get("isError"), r_40k)
        self.assertEqual(len(self.clients["pay"].calls), 1)
        self.assertEqual(gw.approvals.all()[0]["id"], aid)

        # Cold start with Policy B + A's proof (no prior active policy) must activate nothing
        cold_dir = self.tmp / "cold_stale"
        cold_dir.mkdir()
        (cold_dir / "policy.air").write_text(pol_b.read_bytes().decode("utf-8"), encoding="utf-8", newline="\n")
        (cold_dir / "proof.json").write_text((d / "policy_a.proof.json").read_bytes().decode("utf-8"), encoding="utf-8", newline="\n")
        cold_cfg = cold_dir / "vectocheck-gateway.json"
        cold_cfg.write_text(json.dumps({
            "name": "cold-stale",
            "policy": "policy.air",
            "proof_required": True,
            "proof": "proof.json",
            "state_dir": ".state",
            "servers": {"pay": {"command": ["python", "unused.py"]}},
        }), encoding="utf-8")
        with self.assertRaises(PolicyActivationError) as cm:
            Gateway(load_config(cold_cfg), connect_fn=self.connect_fn)
        self.assertEqual(cm.exception.reason_code, "SOURCE_MISMATCH")
        cold_events = HashChainedAuditLog.verify_and_load_jsonl(cold_dir / ".state" / "audit.jsonl").value
        self.assertEqual(cold_events[0]["event"], "PolicyActivationRejected")
        self.assertEqual(cold_events[0]["reason_code"], "SOURCE_MISMATCH")

        # Locked Case 5: fresh proof for Candidate B activates v2.0.0; 40,000 now asks
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b.read_bytes().decode("utf-8"), proof_b)
        ok_res = gw.reload_policy(pol_b, proof_b, actor="op-1")
        self.assertTrue(ok_res.ok, ok_res)
        self.assertEqual(ok_res.reason_code, "POLICY_ACTIVATED")
        self.assertEqual(ok_res.previous_policy_version, "1.0.0")
        self.assertEqual(ok_res.active_policy_version, "2.0.0")
        self.assertNotEqual(ok_res.previous_policy_sha256, ok_res.active_policy_sha256)

        # 29,999 still allowed; 40,000 now asks for human approval
        self.assertFalse(gw.call_tool(s, "pay__refund_payment", {"amount_cents": 29999}).get("isError"))
        r_40k_b = gw.call_tool(s, "pay__refund_payment", {"amount_cents": 40000})
        self.assertTrue(r_40k_b["isError"])
        self.assertEqual(r_40k_b["structuredContent"]["verdict"], "pending")
        aid_b = r_40k_b["structuredContent"]["approval_id"]
        gw.decide_approval(aid_b, True, "operator")
        self.assertFalse(gw.call_tool(s, "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

        # Audit log records PolicyReloadRejected and PolicyReloaded cleanly
        events = HashChainedAuditLog.verify_and_load_jsonl(gw.cfg.state_dir / "audit.jsonl").value
        names = [e["event"] for e in events]
        self.assertIn("PolicyReloadRejected", names)
        self.assertIn("PolicyReloaded", names)
        reloaded = next(e for e in events if e["event"] == "PolicyReloaded")
        self.assertEqual(reloaded["previous_policy_version"], "1.0.0")
        self.assertEqual(reloaded["policy_version"], "2.0.0")

    def test_immutable_snapshot_and_restart_failure_modes(self):
        d, cfg_path = self._setup_dir()
        gw = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw.close)

        # Editing the file on disk AFTER startup does NOT mutate the active runtime policy
        (d / "policy_a.air").write_text(_read_acc("gateway_refund_policy_b.air"), encoding="utf-8", newline="\n")
        r_40k = gw.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
        self.assertFalse(r_40k.get("isError"), r_40k)

        # Restarting with the modified disk file + old proof refuses to start
        with self.assertRaises(PolicyActivationError) as cm:
            Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(cm.exception.reason_code, "SOURCE_MISMATCH")

    def test_refuses_missing_malformed_vacuous_unsupported_refuted_and_version_mismatch(self):
        d = self.tmp / "bad_cases"
        d.mkdir()
        pol_a_src = _read_acc("gateway_refund_policy_a.air")
        pol_a = d / "pol.air"
        pol_a.write_text(pol_a_src, encoding="utf-8", newline="\n")
        proof_a = d / "pol.proof.json"
        _prove_to(pol_a_src, proof_a)

        # 1. Missing proof path in config
        with self.assertRaises(PolicyActivationError) as cm:
            load_verified_policy(pol_a, proof_required=True, proof_path=None)
        self.assertEqual(cm.exception.reason_code, "PROOF_MISSING")

        # 2. Missing proof file on disk
        with self.assertRaises(PolicyActivationError) as cm:
            load_verified_policy(pol_a, proof_required=True, proof_path=d / "missing.json")
        self.assertEqual(cm.exception.reason_code, "PROOF_MISSING")

        # 3. Malformed JSON proof
        mal = d / "malformed.json"
        mal.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(PolicyActivationError) as cm:
            load_verified_policy(pol_a, proof_required=True, proof_path=mal)
        self.assertEqual(cm.exception.reason_code, "PROOF_MALFORMED")

        # 4. Version mismatch
        with self.assertRaises(PolicyActivationError) as cm:
            load_verified_policy(pol_a, proof_required=True, proof_path=proof_a, expected_engine_version="0.8.0")
        self.assertEqual(cm.exception.reason_code, "VERSION_MISMATCH")

        # 5. Vacuous gateway policy (proved_empty) must be rejected by proof-required activation
        vac_pol = d / "vac.air"
        vac_src = """module demo.vac_gw version "1.0.0"
type GatewayCall = Record { server: String, tool: String, args: Map[String, String], calls_so_far: Int32 }
type Verdict = Union { Allow, Block(String), Ask(String) }
fn decide(call: GatewayCall) -> Result[Verdict, String] effects []
  requires call.calls_so_far > 10
  requires call.calls_so_far < 5
  ensures result == Ok(Allow)
{ return Ok(Block("never")) }
"""
        vac_pol.write_text(vac_src, encoding="utf-8", newline="\n")
        vac_res = verify_policy_source(vac_src, "decide")
        self.assertEqual(vac_res.verdict, "Verified")
        self.assertFalse(vac_res.activation_eligible)
        vac_proof = d / "vac.proof.json"
        vac_proof.write_text(json.dumps(vac_res.proof_bundle), encoding="utf-8", newline="\n")
        with self.assertRaises(PolicyActivationError) as cm:
            load_verified_policy(vac_pol, proof_required=True, proof_path=vac_proof)
        self.assertEqual(cm.exception.reason_code, "VACUOUS_POLICY")

        # 6. Refuted frontier policy has no proof and cannot activate
        frontier = REPO_ROOT / "benchmark" / "tasks" / "gateway-mail-and-payments" / "frontier_policy_ensures_broken.air"
        self.assertEqual(verify_policy_source(frontier.read_text(encoding="utf-8"), "decide").verdict, "Refuted")
        with self.assertRaises(PolicyActivationError) as cm:
            load_verified_policy(frontier, proof_required=True, proof_path=proof_a)
        self.assertEqual(cm.exception.reason_code, "SOURCE_MISMATCH")

    def test_concurrent_calls_during_reload_and_operator_rollback(self):
        d, cfg_path = self._setup_dir()
        gw = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw.close)
        gw.list_tools()

        pol_b = d / "policy_b.air"
        pol_b.write_text(_read_acc("gateway_refund_policy_b.air"), encoding="utf-8", newline="\n")
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b.read_bytes().decode("utf-8"), proof_b)

        errors: list[Exception] = []
        outcomes: list[tuple[str, bool]] = []
        stop = threading.Event()

        def worker():
            while not stop.is_set():
                try:
                    res = gw.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
                    is_err = bool(res.get("isError"))
                    verdict = (res.get("structuredContent") or {}).get("verdict", "allow" if not is_err else "err")
                    outcomes.append((verdict, is_err))
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()

        # Interleave a failed reload (stale proof) and valid reload A -> B -> rollback A
        bad = gw.reload_policy(pol_b, d / "policy_a.proof.json", actor="op")
        self.assertFalse(bad.ok)
        ok_b = gw.reload_policy(pol_b, proof_b, actor="op")
        self.assertTrue(ok_b.ok)

        # Operator rollback back to A
        rb = gw.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op-rollback")
        self.assertTrue(rb.ok)
        self.assertEqual(gw.policy.version, "1.0.0")

        stop.set()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertTrue(outcomes)
        for verdict, _ in outcomes:
            self.assertIn(verdict, ("allow", "pending"))

        # Simulate audit failure on reload (fail closed, keeps active policy unchanged)
        ok_b2 = gw.reload_policy(pol_b, proof_b, actor="op")
        self.assertTrue(ok_b2.ok)
        orig_audit = gw.audit
        gw.audit = lambda ev: False
        fail_audit = gw.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op")
        self.assertFalse(fail_audit.ok)
        self.assertEqual(fail_audit.reason_code, "AUDIT_WRITE_FAILED")
        self.assertEqual(gw.policy.version, "2.0.0")
        gw.audit = orig_audit

        # Operator rollback back to A restores 40,000 -> allow
        rb2 = gw.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op-rollback")
        self.assertTrue(rb2.ok)
        self.assertFalse(gw.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

    def test_http_admin_reload_healthz_and_auth_guards(self):
        d, cfg_path = self._setup_dir()
        gw = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw.close)
        pol_b = d / "policy_b.air"
        pol_b.write_text(_read_acc("gateway_refund_policy_b.air"), encoding="utf-8", newline="\n")
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b.read_bytes().decode("utf-8"), proof_b)

        handler = make_handler(gw, [TOKEN.encode()], [ADMIN.encode()], True, [])
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        def req(method, path, body=None, token=ADMIN):
            hdrs = {"Content-Type": "application/json"}
            if token:
                hdrs["Authorization"] = f"Bearer {token}"
            data = json.dumps(body).encode() if body is not None else None
            r = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return resp.status, json.loads(resp.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read())

        st, hz = req("GET", "/healthz", token=None)
        self.assertEqual(st, 200)
        self.assertEqual(hz["policy_version"], "1.0.0")
        self.assertTrue(hz["proof_required"])
        self.assertEqual(hz["proof_status"], "verified")

        # Client token cannot reload admin endpoint
        st, _ = req("POST", "/admin/reload", {}, token=TOKEN)
        self.assertEqual(st, 401)

        # Path traversal rejected with 400
        st, _ = req("POST", "/admin/reload", {"policy": "../escape.air"}, token=ADMIN)
        self.assertEqual(st, 400)

        # Stale proof reload fails with 409 and keeps Policy A active
        st, body = req("POST", "/admin/reload", {"policy": "policy_b.air", "proof": "policy_a.proof.json"}, token=ADMIN)
        self.assertEqual(st, 409)
        self.assertEqual(body["reason_code"], "SOURCE_MISMATCH")
        self.assertEqual(req("GET", "/healthz", token=None)[1]["policy_version"], "1.0.0")

        # Fresh proof reload succeeds with 200 and updates /healthz
        st, body = req("POST", "/admin/reload", {"policy": "policy_b.air", "proof": "policy_b.proof.json"}, token=ADMIN)
        self.assertEqual(st, 200)
        self.assertEqual(body["active_policy_version"], "2.0.0")
        self.assertEqual(req("GET", "/healthz", token=None)[1]["policy_version"], "2.0.0")

    def test_zero_solving_on_ordinary_calls_and_backward_compat_mode(self):
        d, cfg_path = self._setup_dir()
        gw = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw.close)
        gw.list_tools()

        with mock.patch("vectocheck.policy_verifier.verify_policy_source", side_effect=AssertionError("must not solve")), \
             mock.patch("vectocheck.proof_bundle.verify_proof_bundle", side_effect=AssertionError("must not verify")):
            sess = Session()
            for i in range(100):
                res = gw.call_tool(sess, "pay__get_balance", {"i": i})
                self.assertFalse(res.get("isError"))

        # proof_required=False continues to work without a proof file (existing demo compatibility)
        d2, cfg_off = self._setup_dir("compat", proof_required=False, proof=None)
        gw_off = Gateway(load_config(cfg_off), connect_fn=self.connect_fn)
        self.addCleanup(gw_off.close)
        self.assertFalse(gw_off.policy.proof_info["proof_required"])
        self.assertEqual(gw_off.policy.proof_info["proof_status"], "not_required")
        self.assertFalse(gw_off.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

    def test_gateway_cli_prove_and_check_and_config_validation(self):
        d = self.tmp / "cli_gw"
        d.mkdir()
        (d / "policy.air").write_text(_read_acc("gateway_refund_policy_a.air"), encoding="utf-8")
        cfg_path = d / "vectocheck-gateway.json"
        cfg_path.write_text(json.dumps({
            "name": "cli-gw",
            "policy": "policy.air",
            "proof_required": True,
            "proof": "policy.proof.json",
            "servers": {"pay": {"command": ["python", "unused.py"]}},
        }), encoding="utf-8")

        # Check fails before proof is generated
        rc_fail, _, err_fail = _run_cli("gateway", "check", str(cfg_path))
        self.assertEqual(rc_fail, 2)
        self.assertIn("not found", err_fail)

        # gateway prove writes proof bundle
        rc_p, out_p, err_p = _run_cli("gateway", "prove", str(cfg_path), "--json")
        self.assertEqual(rc_p, 0, err_p)
        pdata = json.loads(out_p)
        self.assertTrue(pdata["ok"])
        self.assertTrue((d / "policy.proof.json").is_file())

        # Now gateway check passes
        rc_ok, out_ok, _ = _run_cli("gateway", "check", str(cfg_path))
        self.assertEqual(rc_ok, 0)
        self.assertIn("proof verified:", out_ok)

        # Invalid proof_required / proof_entry values fail config validation
        for bad in ({"proof_required": "yes"}, {"proof_entry": "other"}, {"proof": 123}):
            bad_cfg = d / f"bad_{next(iter(bad))}.json"
            bad_cfg.write_text(json.dumps({
                "policy": "policy.air",
                "servers": {"pay": {"command": ["python", "unused.py"]}},
                **bad,
            }), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad_cfg)

    def test_swarm_regressions_queue_concurrency_http_nul_reload_paths_and_cli_iface(self):
        # 1. Concurrent queue-mode ask calls must not fail with Windows _FileLock PermissionError.
        d, cfg_path = self._setup_dir("queue_conc", approval="queue")
        pol_b = d / "policy_b.air"
        pol_b.write_text(_read_acc("gateway_refund_policy_b.air"), encoding="utf-8", newline="\n")
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b.read_text(encoding="utf-8"), proof_b)
        cfg = load_config(cfg_path)
        gw = Gateway(cfg, connect_fn=self.connect_fn)
        self.addCleanup(gw.close)
        # Switch to B so 40_000 triggers `ask` (queue approval file writes on every thread).
        self.assertTrue(gw.reload_policy(pol_b, proof_b, actor="op").ok)

        errors = []
        verdicts = []
        v_lock = threading.Lock()

        def worker():
            for _ in range(15):
                r = gw.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
                with v_lock:
                    v = (r.get("structuredContent") or {}).get("verdict")
                    if v is None:
                        errors.append(r)
                    else:
                        verdicts.append(v)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
        self.assertFalse(errors, errors[:3])
        self.assertEqual(len(verdicts), 60)
        self.assertEqual(set(verdicts), {"pending"})

        # 2. Empty reload preserves active Policy B path instead of reverting to cfg Policy A.
        rr_empty = gw.reload_policy(actor="op")
        self.assertTrue(rr_empty.ok)
        self.assertEqual(rr_empty.active_policy_version, "2.0.0")

        # 3. HTTP /admin/reload rejects NUL byte with 400 and NUL device path with 400/409 (no crash).
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(gw, [TOKEN.encode()], [ADMIN.encode()], True, []),
        )
        port = server.server_address[1]
        st = threading.Thread(target=server.serve_forever, daemon=True)
        st.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))

        req_nul = urllib.request.Request(
            f"http://127.0.0.1:{port}/admin/reload",
            data=json.dumps({"policy": "a\x00b.air"}).encode("utf-8"),
            method="POST",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {ADMIN}",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_nul:
            urllib.request.urlopen(req_nul, timeout=5)
        self.assertEqual(ctx_nul.exception.code, 400)

        # 4. vectocheck gateway prove refuses non-gateway decide signatures before writing proof bundles.
        d2 = self.tmp / "non_gw"
        d2.mkdir()
        (d2 / "bad_iface.air").write_text(
            'module bad.iface version "1.0.0"\n'
            "fn decide(x: Int32) -> Result[Int32, String] effects []\n"
            "  ensures result == Ok(x)\n"
            "{ return Ok(x) }\n",
            encoding="utf-8",
        )
        bad_cfg = d2 / "vectocheck-gateway.json"
        bad_cfg.write_text(json.dumps({
            "policy": "bad_iface.air",
            "proof_required": True,
            "proof": "bad_iface.proof.json",
            "servers": {"pay": {"command": ["python", "unused.py"]}},
        }), encoding="utf-8")
        rc_bad, out_bad, _ = _run_cli("gateway", "prove", str(bad_cfg), "--json")
        self.assertEqual(rc_bad, 1)
        self.assertEqual(json.loads(out_bad)["reason_code"], "POLICY_INVALID")
        self.assertFalse((d2 / "bad_iface.proof.json").exists())

    def test_crlf_file_identity_and_predecode_limits_in_gateway(self):
        d = self.tmp / "bounds"
        d.mkdir()
        lf_bytes = _read_acc("gateway_refund_policy_a.air").replace("\r\n", "\n").encode("utf-8")
        crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
        crlf_sha = hashlib.sha256(crlf_bytes).hexdigest()
        crlf_pol = d / "policy_crlf.air"
        lf_pol = d / "policy_lf.air"
        crlf_pol.write_bytes(crlf_bytes)
        lf_pol.write_bytes(lf_bytes)

        proof_path = d / "policy_crlf.proof.json"
        cfg_path = d / "vectocheck-gateway.json"
        cfg_path.write_text(json.dumps({
            "policy": "policy_crlf.air",
            "policy_sha256": crlf_sha,
            "proof_required": True,
            "proof": "policy_crlf.proof.json",
            "servers": {"pay": {"command": ["python", "unused.py"]}},
        }), encoding="utf-8")

        rc_gp, out_gp, err_gp = _run_cli("gateway", "prove", str(cfg_path), "--json")
        self.assertEqual(rc_gp, 0, err_gp)
        self.assertEqual(json.loads(out_gp)["source_sha256"], crlf_sha)

        pol = load_verified_policy(
            crlf_pol, proof_required=True, proof_path=proof_path, policy_sha256=crlf_sha
        )
        self.assertEqual(pol.sha256, crlf_sha)

        # Line-ending change breaks identity.
        with self.assertRaises(PolicyActivationError) as ctx_lf:
            load_verified_policy(lf_pol, proof_required=True, proof_path=proof_path)
        self.assertEqual(ctx_lf.exception.reason_code, "SOURCE_MISMATCH")

        # Invalid UTF-8 & oversize files fail before decode / parse.
        bad_pol = d / "bad_utf8.air"
        bad_pol.write_bytes(b"\xff\xfe\x00")
        with self.assertRaises(PolicyActivationError) as ctx_u:
            load_verified_policy(bad_pol, proof_required=True, proof_path=proof_path)
        self.assertEqual(ctx_u.exception.reason_code, "POLICY_UNREADABLE")

        big_pol = d / "big.air"
        big_pol.write_bytes(b"\xff" * (MAX_SOURCE_BYTES + 1))
        with self.assertRaises(PolicyActivationError) as ctx_bs:
            load_verified_policy(big_pol, proof_required=True, proof_path=proof_path)
        self.assertEqual(ctx_bs.exception.reason_code, "BUDGET_EXHAUSTED")

        # Gateway prove refuses oversized policy pre-decode.
        big_cfg = d / "big_cfg.json"
        big_cfg.write_text(json.dumps({
            "policy": "big.air",
            "proof_required": True,
            "servers": {"pay": {"command": ["python", "unused.py"]}},
        }), encoding="utf-8")
        rc_bg, out_bg, _ = _run_cli("gateway", "prove", str(big_cfg), "--json")
        self.assertEqual(rc_bg, 2)
        self.assertEqual(json.loads(out_bg)["reason_code"], "BUDGET_EXHAUSTED")

        # Oversized raw proof (> MAX_PROOF_FILE_BYTES) and invalid UTF-8 proof fail cleanly.
        bad_utf8_proof = d / "bad_utf8.proof.json"
        bad_utf8_proof.write_bytes(b"\xff\xfe{")
        with self.assertRaises(PolicyActivationError) as ctx_pu:
            load_verified_policy(crlf_pol, proof_required=True, proof_path=bad_utf8_proof)
        self.assertEqual(ctx_pu.exception.reason_code, "PROOF_MALFORMED")

        big_proof = d / "big.proof.json"
        big_proof.write_bytes(b"{" * (MAX_PROOF_FILE_BYTES + 1))
        with self.assertRaises(PolicyActivationError) as ctx_bp:
            load_verified_policy(crlf_pol, proof_required=True, proof_path=big_proof)
        self.assertEqual(ctx_bp.exception.reason_code, "BUDGET_EXHAUSTED")

        # Valid JSON within MAX_PROOF_FILE_BYTES but exceeding logical MAX_PROOF_BYTES is also rejected.
        bundle = json.loads(proof_path.read_text(encoding="utf-8"))
        bundle["extra_pad"] = "a" * (MAX_PROOF_BYTES + 1024)
        logical_big = d / "logical_big.proof.json"
        logical_big.write_text(json.dumps(bundle), encoding="utf-8")
        self.assertLess(logical_big.stat().st_size, MAX_PROOF_FILE_BYTES)
        with self.assertRaises(PolicyActivationError) as ctx_lb:
            load_verified_policy(crlf_pol, proof_required=True, proof_path=logical_big)
        self.assertEqual(ctx_lb.exception.reason_code, "BUDGET_EXHAUSTED")

    def test_durable_policy_promotion_survives_restart_and_explicit_rollback(self):
        d, cfg_path = self._setup_dir()
        gw1 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw1._activation_source, "boot_config")
        self.assertFalse(gw1._durable)
        self.assertFalse(gw1.active_state_path.exists())
        self.assertFalse(gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

        pol_b = d / "policy_b.air"
        pol_b_src = _read_acc("gateway_refund_policy_b.air")
        pol_b.write_text(pol_b_src, encoding="utf-8", newline="\n")
        pol_b_sha = hashlib.sha256(pol_b.read_bytes()).hexdigest()
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b)

        rr = gw1.reload_policy(pol_b, proof_b, actor="op-promote")
        self.assertTrue(rr.ok, rr)
        self.assertEqual(rr.activation_source, "promoted_state")
        self.assertTrue(rr.durable)
        self.assertTrue(gw1.active_state_path.is_file())
        saved = json.loads(gw1.active_state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["schema"], "vectocheck-gateway-active/1")
        self.assertEqual(saved["policy_sha256"], pol_b_sha)
        self.assertEqual(saved["policy_version"], "2.0.0")

        # Subsequent rejected reload must leave durable active_policy.json pointing at B.
        bad_pol = d / "bad_c.air"
        bad_pol.write_text(pol_b_src.replace("30000", "25000"), encoding="utf-8", newline="\n")
        bad_rr = gw1.reload_policy(bad_pol, proof_b, actor="op-bad")
        self.assertFalse(bad_rr.ok)
        self.assertEqual(bad_rr.reason_code, "SOURCE_MISMATCH")
        self.assertEqual(json.loads(gw1.active_state_path.read_text(encoding="utf-8"))["policy_sha256"], pol_b_sha)
        gw1.close()

        # Simulate process restart with unchanged vectocheck-gateway.json: must load Policy B.
        gw2 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw2.close)
        self.assertEqual(gw2.policy.version, "2.0.0")
        self.assertEqual(gw2.policy.sha256, pol_b_sha)
        self.assertEqual(gw2._activation_source, "promoted_state")
        self.assertTrue(gw2._durable)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gw2, [TOKEN.encode()], [ADMIN.encode()], True, []))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/healthz", timeout=10) as resp:
            hz = json.loads(resp.read())
        self.assertEqual(hz["policy_version"], "2.0.0")
        self.assertEqual(hz["activation_source"], "promoted_state")
        self.assertTrue(hz["durable"])

        r_40k = gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
        self.assertTrue(r_40k["isError"])
        self.assertEqual(r_40k["structuredContent"]["verdict"], "pending")
        started_ev = [e for e in gw2.audit_log.events() if e["event"] == "GatewayStarted"][-1]
        self.assertEqual(started_ev["activation_source"], "promoted_state")
        self.assertTrue(started_ev["durable"])

        state_path = gw2.active_state_path
        audit_path = gw2.cfg.state_dir / "audit.jsonl"
        valid_raw = state_path.read_bytes()
        gw2.close()

        # Tampered active_policy.json must fail closed on restart and never silently fall back to A.
        try:
            for label, mut, expected_code in (
                ("bad json", b"{bad", "ACTIVE_STATE_CORRUPT"),
                ("escape", json.dumps({**saved, "policy_path": "../escape.air"}).encode(), "ACTIVE_STATE_CORRUPT"),
                ("null proof", json.dumps({**saved, "proof_path": None}).encode(), "ACTIVE_STATE_CORRUPT"),
                ("bad sha", json.dumps({**saved, "policy_sha256": "0" * 64}).encode(), "POLICY_HASH_MISMATCH"),
            ):
                state_path.write_bytes(mut)
                with self.subTest(case=label), self.assertRaises(PolicyActivationError) as ctx_t:
                    Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
                self.assertEqual(ctx_t.exception.reason_code, expected_code)
            disk_events = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
            rej_ev = disk_events[-1]
            self.assertEqual(rej_ev["event"], "PolicyActivationRejected")
        finally:
            state_path.write_bytes(valid_raw)

        # Explicit rollback to Policy A updates durable state; next restart loads Policy A cleanly.
        gw2b = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw2b.policy.version, "2.0.0")
        rb = gw2b.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op-rollback")
        self.assertTrue(rb.ok, rb)
        self.assertEqual(rb.active_policy_version, "1.0.0")
        gw2b.close()

        gw3 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw3.close)
        self.assertEqual(gw3.policy.version, "1.0.0")
        self.assertTrue(gw3._durable)
        self.assertFalse(gw3.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

    def test_disk_write_failure_during_promotion_preserves_previous_policy_now_and_after_restart(self):
        import os

        d, cfg_path = self._setup_dir("disk_fail")
        pol_b = d / "policy_b.air"
        pol_b_src = _read_acc("gateway_refund_policy_b.air")
        pol_b.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b)

        gw1 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        audit_path = gw1.cfg.state_dir / "audit.jsonl"
        state_path = gw1.active_state_path
        tmp_path = state_path.with_suffix(".tmp")

        real_replace = os.replace

        def fail_state_replace(src, dst):
            if Path(dst) == state_path:
                raise OSError("simulated disk write failure")
            return real_replace(src, dst)

        # 1. Simulate os.replace disk-write failure during initial A -> B promotion via HTTP /admin/reload.
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gw1, [TOKEN.encode()], [ADMIN.encode()], True, []))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        with mock.patch("vectocheck.gateway.core.os.replace", side_effect=fail_state_replace):
            req = urllib.request.Request(
                f"{base}/admin/reload",
                data=json.dumps({"policy": "policy_b.air", "proof": "policy_b.proof.json"}).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {ADMIN}"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_http:
                urllib.request.urlopen(req, timeout=10)
        self.assertEqual(ctx_http.exception.code, 409)
        body = json.loads(ctx_http.exception.read().decode("utf-8"))
        self.assertFalse(body["ok"])
        self.assertEqual(body["reason_code"], "ACTIVE_STATE_WRITE_FAILED")
        self.assertIn("simulated disk write failure", body["reason"])
        self.assertEqual(body["active_policy_version"], "1.0.0")
        self.assertFalse(body["durable"])

        # Policy A remains active now, no temp/durable files leaked, zero PolicyReloaded written, and A still allows $400.
        self.assertEqual(gw1.policy.version, "1.0.0")
        self.assertFalse(state_path.exists())
        self.assertFalse(tmp_path.exists())
        self.assertFalse(gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

        # Audit failure on initial A -> B must also leave no active_policy.json and keep A active.
        real_open = os.open

        def fail_audit_open(path, flags, mode=0o777, *args, **kwargs):
            if Path(path) == audit_path:
                raise OSError("simulated audit write failure")
            return real_open(path, flags, mode, *args, **kwargs)

        with mock.patch("vectocheck_runtime.agent_harness.os.open", side_effect=fail_audit_open):
            af_init = gw1.reload_policy(pol_b, proof_b, actor="op-audit-fail-init")
        self.assertFalse(af_init.ok)
        self.assertEqual(af_init.reason_code, "AUDIT_WRITE_FAILED")
        self.assertEqual(gw1.policy.version, "1.0.0")
        self.assertFalse(state_path.exists())
        self.assertFalse(gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))
        srv.shutdown()
        srv.server_close()
        gw1.close()

        events_1 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        self.assertEqual([e for e in events_1 if e["event"] == "PolicyReloaded"], [])
        rej_events = [e for e in events_1 if e["event"] == "PolicyReloadRejected"]
        self.assertEqual(len(rej_events), 1)
        self.assertEqual(rej_events[0]["reason_code"], "ACTIVE_STATE_WRITE_FAILED")

        # Restart after failed initial promotions boots Policy A and allows $400.
        gw2 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw2.policy.version, "1.0.0")
        self.assertFalse(gw2._durable)
        self.assertFalse(gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

        # Follow-up promotion A -> B on fresh gateway succeeds cleanly (loader is not stuck).
        ok_b = gw2.reload_policy(pol_b, proof_b, actor="op-promote")
        self.assertTrue(ok_b.ok, ok_b)
        self.assertEqual(ok_b.active_policy_version, "2.0.0")
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "committed")
        saved_b = state_path.read_bytes()

        # 2. Simulate disk failure (os.replace, os.fsync) and lock PermissionError when moving durable B -> A.
        real_fsync = os.fsync
        fsync_calls = {"n": 0}

        def fail_first_fsync(fd):
            fsync_calls["n"] += 1
            if fsync_calls["n"] == 1:
                raise OSError("I/O error during fsync")
            return real_fsync(fd)

        for label, patch_ctx in (
            ("replace", mock.patch("vectocheck.gateway.core.os.replace", side_effect=fail_state_replace)),
            ("fsync", mock.patch("vectocheck.gateway.core.os.fsync", side_effect=fail_first_fsync)),
            ("lock", mock.patch.object(type(gw2._active_state_lock), "__enter__", side_effect=PermissionError("Read-only state directory"))),
        ):
            with self.subTest(failure=label), patch_ctx:
                res = gw2.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor=f"op-{label}")
            self.assertFalse(res.ok)
            self.assertEqual(res.reason_code, "ACTIVE_STATE_WRITE_FAILED")
            self.assertEqual(res.active_policy_version, "2.0.0")
            self.assertTrue(res.durable)
            self.assertEqual(gw2.policy.version, "2.0.0")
            self.assertEqual(state_path.read_bytes(), saved_b)
            self.assertFalse(tmp_path.exists())
            r_40k = gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
            self.assertTrue(r_40k["isError"])
            self.assertEqual(r_40k["structuredContent"]["verdict"], "pending")

        # 3. Simulate real audit write failure on durable B -> A: state rolls back cleanly to B.
        with mock.patch("vectocheck_runtime.agent_harness.os.open", side_effect=fail_audit_open):
            audit_fail = gw2.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op-audit-fail")
        self.assertFalse(audit_fail.ok)
        self.assertEqual(audit_fail.reason_code, "AUDIT_WRITE_FAILED")
        self.assertEqual(gw2.policy.version, "2.0.0")
        saved_after_audit = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_after_audit["policy_version"], "2.0.0")
        self.assertEqual(saved_after_audit["commit_state"], "committed")
        gw2.close()

        # Verify audit log integrity: only B had a PolicyReloaded event, zero PolicyReloaded to 1.0.0.
        events_2 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        self.assertEqual([e["policy_version"] for e in events_2 if e["event"] == "PolicyReloaded"], ["2.0.0"])

        # Restart after failed promotions/audit failure boots Policy B (2.0.0) and holds $400 for approval.
        gw3 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw3.close)
        self.assertEqual(gw3.policy.version, "2.0.0")
        self.assertTrue(gw3._durable)
        self.assertEqual(gw3._activation_source, "promoted_state")
        r_40k_after = gw3.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
        self.assertTrue(r_40k_after["isError"])
        self.assertEqual(r_40k_after["structuredContent"]["verdict"], "pending")

        # Subsequent valid rollback A succeeds on gw3 and persists across restart (recovery leaves nothing wedged).
        rb_ok = gw3.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op-followup")
        self.assertTrue(rb_ok.ok, rb_ok)
        self.assertEqual(rb_ok.active_policy_version, "1.0.0")
        gw3.close()
        gw4 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw4.close)
        self.assertEqual(gw4.policy.version, "1.0.0")
        self.assertFalse(gw4.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

    def test_crash_between_state_write_and_audit_recovers_deterministically(self):
        import os

        d, cfg_path = self._setup_dir("crash_recover")
        pol_b = d / "policy_b.air"
        pol_b_src = _read_acc("gateway_refund_policy_b.air")
        pol_b.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b)

        # Case 1: Double fault (process stops after Phase 1 pending_audit write A -> B and before PolicyReloaded,
        # and immediate restore also fails). Live gateway enters recovery_required; next startup reconciles to boot config A.
        gw1 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        state_path = gw1.active_state_path
        audit_path = gw1.cfg.state_dir / "audit.jsonl"
        orig_audit = gw1.audit
        gw1.audit = lambda ev: False
        try:
            with mock.patch.object(gw1, "_restore_active_state", side_effect=OSError("crash during rollback")):
                res_crash1 = gw1.reload_policy(pol_b, proof_b, actor="op-crash1")
        finally:
            gw1.audit = orig_audit
        self.assertFalse(res_crash1.ok)
        self.assertEqual(res_crash1.reason_code, "RECOVERY_REQUIRED")
        self.assertTrue(res_crash1.recovery_required)
        self.assertIn("recovery required", res_crash1.reason.lower())
        self.assertEqual(gw1.policy.version, "1.0.0")
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "pending_audit")
        self.assertEqual(
            gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})["structuredContent"]["reason_code"],
            "RECOVERY_REQUIRED",
        )
        self.assertEqual(gw1.reload_policy(pol_b, proof_b, actor="op-blocked").reason_code, "RECOVERY_REQUIRED")
        gw1.close()

        gw2 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw2.policy.version, "1.0.0")
        self.assertFalse(gw2._durable)
        self.assertFalse(state_path.exists())
        self.assertFalse(gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))
        evs2 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        rec_back = [e for e in evs2 if e["event"] == "PolicyPromotionRecovered"]
        self.assertEqual(len(rec_back), 1)
        self.assertEqual(rec_back[0]["outcome"], "rolled_back")
        self.assertEqual(rec_back[0]["reverted_to"], "boot_config")

        # Case 2: Process stops AFTER Phase 1 pending_audit AND Phase 2 PolicyReloaded(promotion_id), BEFORE Phase 3 clear.
        real_replace = os.replace
        state_replaces = {"n": 0}

        def fail_second_state_replace(src, dst):
            if Path(dst) == state_path:
                state_replaces["n"] += 1
                if state_replaces["n"] == 2:
                    raise OSError("crash before clearing pending_audit marker")
            return real_replace(src, dst)

        with mock.patch("vectocheck.gateway.core.os.replace", side_effect=fail_second_state_replace):
            res_rf = gw2.reload_policy(pol_b, proof_b, actor="op-phase3-crash")
        self.assertTrue(res_rf.ok, res_rf)
        self.assertEqual(gw2.policy.version, "2.0.0")
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "pending_audit")
        gw2.close()

        # Startup finds PolicyReloaded(promotion_id) in audit log -> rolls forward and finalizes committed state.
        gw3 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw3.policy.version, "2.0.0")
        self.assertTrue(gw3._durable)
        self.assertEqual(gw3._activation_source, "promoted_state")
        committed_disk = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(committed_disk["commit_state"], "committed")
        self.assertNotIn("previous_state", committed_disk)
        self.assertEqual(gw3.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})["structuredContent"]["verdict"], "pending")
        evs3 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        rec_fwd = next(e for e in reversed(evs3) if e["event"] == "PolicyPromotionRecovered")
        self.assertEqual(rec_fwd["outcome"], "rolled_forward")

        # Case 3: Double fault during durable B -> A swap after Phase 1 pending_audit when audit and restore both fail.
        gw3.audit = lambda ev: False
        try:
            with mock.patch.object(gw3, "_restore_active_state", side_effect=OSError("crash during durable rollback")):
                res_crash3 = gw3.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op-crash3")
        finally:
            pass
        self.assertFalse(res_crash3.ok)
        self.assertEqual(res_crash3.reason_code, "RECOVERY_REQUIRED")
        self.assertTrue(res_crash3.recovery_required)
        self.assertEqual(gw3.policy.version, "2.0.0")
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["policy_version"], "1.0.0")
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "pending_audit")
        self.assertEqual(
            gw3.call_tool(Session(), "pay__refund_payment", {"amount_cents": 29999})["structuredContent"]["reason_code"],
            "RECOVERY_REQUIRED",
        )
        gw3.close()

        gw4 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw4.policy.version, "2.0.0")
        self.assertTrue(gw4._durable)
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["policy_version"], "2.0.0")
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "committed")
        self.assertEqual(gw4.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})["structuredContent"]["verdict"], "pending")

        # Follow-up explicit rollback to A succeeds cleanly after recovery.
        rb = gw4.reload_policy(d / "policy_a.air", d / "policy_a.proof.json", actor="op-after-recovery")
        self.assertTrue(rb.ok, rb)
        self.assertEqual(rb.active_policy_version, "1.0.0")
        gw4.close()

        # Case 4: Tampered pending_audit state (missing promotion_id or invalid previous_state) fails closed with ACTIVE_STATE_CORRUPT.
        valid_committed = state_path.read_text(encoding="utf-8")
        try:
            missing_pid = json.loads(valid_committed)
            missing_pid.pop("promotion_id", None)
            missing_pid["commit_state"] = "pending_audit"
            bad_prev = json.loads(valid_committed)
            bad_prev["commit_state"] = "pending_audit"
            bad_prev["promotion_id"] = "deadbeef00000001"
            bad_prev["previous_state"] = {"schema": "bad"}
            for bad_label, bad_obj in (("missing_promotion_id", missing_pid), ("corrupt_previous_state", bad_prev)):
                state_path.write_text(json.dumps(bad_obj), encoding="utf-8", newline="\n")
                with self.subTest(bad_pending=bad_label), self.assertRaises(PolicyActivationError) as ctx_bad:
                    Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
                self.assertEqual(ctx_bad.exception.reason_code, "ACTIVE_STATE_CORRUPT")
        finally:
            state_path.write_text(valid_committed, encoding="utf-8", newline="\n")

    def test_audit_checkpoint_failure_requires_recovery_and_rolls_back_on_restart(self):
        import os

        d, cfg_path = self._setup_dir("checkpoint_fail")
        pol_a = d / "policy_a.air"
        proof_a = d / "policy_a.proof.json"
        pol_a_src = pol_a.read_bytes()
        pol_a_sha = hashlib.sha256(pol_a_src).hexdigest()
        pol_b = d / "policy_b.air"
        pol_b_src = _read_acc("gateway_refund_policy_b.air")
        pol_b.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b)
        pol_b_sha = hashlib.sha256(pol_b.read_bytes()).hexdigest()

        gw1 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        audit_path = gw1.cfg.state_dir / "audit.jsonl"
        anchor_path = audit_path.with_name("audit.jsonl.head")
        state_path = gw1.active_state_path

        # Hold a pending $500 approval under Policy A before triggering checkpoint failure.
        held = gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 50000})
        aid = held["structuredContent"]["approval_id"]
        calls_before = len(self.clients["pay"].calls)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gw1, [TOKEN.encode()], [ADMIN.encode()], True, []))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        def http_req(method: str, path: str, body=None, *, token: str | None = ADMIN, sid: str | None = None):
            hdrs = {}
            if token:
                hdrs["Authorization"] = f"Bearer {token}"
            if sid:
                hdrs["Mcp-Session-Id"] = sid
            raw = None
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
            r = urllib.request.Request(f"{base}{path}", data=raw, method=method, headers=hdrs)
            try:
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read().decode("utf-8")), dict(e.headers)

        st_init, _, hdrs_init = http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            token=TOKEN,
        )
        self.assertEqual(st_init, 200)
        sid = hdrs_init["Mcp-Session-Id"]

        # 1. Inject failure when saving the audit checkpoint (audit.jsonl.head) during HTTP POST /admin/reload (A -> B).
        real_replace = os.replace

        def fail_anchor_replace(src, dst):
            if Path(dst) == anchor_path:
                raise OSError("simulated disk error updating audit checkpoint")
            return real_replace(src, dst)

        with mock.patch("vectocheck_runtime.agent_harness.os.replace", side_effect=fail_anchor_replace):
            st, body, _ = http_req("POST", "/admin/reload", {"policy": "policy_b.air", "proof": "policy_b.proof.json"})
        self.assertEqual(st, 409)
        self.assertFalse(body["ok"])
        self.assertEqual(body["reason_code"], "RECOVERY_REQUIRED")
        self.assertTrue(body["recovery_required"])
        self.assertIn("recovery required", body["reason"].lower())
        self.assertNotIn("active policy unchanged", body["reason"].lower())

        # /healthz reports 503 recovery_required; MCP actions, approval decisions, and further reloads are ALL blocked.
        hz_st, hz_body, _ = http_req("GET", "/healthz", token=None)
        self.assertEqual(hz_st, 503)
        self.assertFalse(hz_body["ok"])
        self.assertTrue(hz_body["recovery_required"])

        mcp_st, mcp_res, _ = http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "pay__refund_payment", "arguments": {"amount_cents": 40000}}},
            token=TOKEN,
            sid=sid,
        )
        self.assertEqual(mcp_st, 200)
        self.assertTrue(mcp_res["result"]["isError"])
        self.assertEqual(mcp_res["result"]["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertEqual(len(self.clients["pay"].calls), calls_before)

        with self.assertRaises(ValueError):
            gw1.decide_approval(aid, True, "op")
        app_st, app_body, _ = http_req("POST", f"/admin/approvals/{aid}", {"approve": True})
        self.assertEqual(app_st, 409)
        self.assertIn("recovery required", app_body["error"].lower())

        st2, body2, _ = http_req("POST", "/admin/reload", {"policy": "policy_a.air", "proof": "policy_a.proof.json"})
        self.assertEqual(st2, 409)
        self.assertEqual(body2["reason_code"], "RECOVERY_REQUIRED")
        self.assertTrue(body2["recovery_required"])

        disk_rec = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(disk_rec["commit_state"], "recovery_required")
        self.assertEqual(disk_rec["recovery_cause"], "audit_checkpoint_failed")

        # Audit log on disk actually contains the unanchored PolicyReloaded for 2.0.0 (1 ahead of .head).
        raw_evs = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        reloaded_ev = next(e for e in raw_evs if e["event"] == "PolicyReloaded")
        self.assertEqual(reloaded_ev["policy_version"], "2.0.0")
        unanchored_seq = reloaded_ev["seq"]

        srv.shutdown()
        srv.server_close()
        gw1.close()

        # Startup MUST verify exact Policy A & proof before resuming; tampered Policy A refuses fail closed.
        pol_a.write_bytes(pol_b_src.encode("utf-8"))
        with self.assertRaises(PolicyActivationError) as ctx_tamper:
            Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(ctx_tamper.exception.reason_code, "SOURCE_MISMATCH")
        pol_a.write_bytes(pol_a_src)

        # Fresh process reconciles cleanly to Policy A (NOT silently promoting Policy B!) and resumes operations.
        gw2 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw2.policy.version, "1.0.0")
        self.assertEqual(gw2.policy.sha256, pol_a_sha)
        self.assertFalse(gw2._durable)
        self.assertFalse(gw2._recovery_required)
        self.assertFalse(state_path.exists())
        self.assertFalse(gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

        evs2 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        rec1 = next(e for e in evs2 if e["event"] == "PolicyPromotionRecovered")
        self.assertEqual(rec1["outcome"], "rolled_back")
        self.assertEqual(rec1["cause"], "audit_checkpoint_failed")
        self.assertEqual(rec1["reverted_to"], "boot_config")
        self.assertEqual(rec1["active_policy_version"], "1.0.0")
        self.assertEqual(rec1["active_policy_sha256"], pol_a_sha)
        self.assertEqual(rec1["superseded_audit_seq"], unanchored_seq)
        started_after = next(e for e in evs2 if e["event"] == "GatewayStarted" and e["seq"] > rec1["seq"])
        self.assertEqual(started_after["policy_version"], "1.0.0")

        # Follow-up reload to Policy B succeeds cleanly now that state and audit are reconciled.
        ok_b = gw2.reload_policy(pol_b, proof_b, actor="op-promote-b")
        self.assertTrue(ok_b.ok, ok_b)
        self.assertEqual(ok_b.active_policy_version, "2.0.0")

        # 2. Subcase: On durable Policy B (2.0.0) -> A, fail BOTH .head checkpoint AND marking recovery_required
        # (state file stays pending_audit on disk); startup MUST still detect unanchored seq and roll back to B!
        state_replaces = {"n": 0}

        def fail_anchor_and_second_state_replace(src, dst):
            if Path(dst) == anchor_path:
                raise OSError("simulated disk error updating audit checkpoint")
            if Path(dst) == state_path:
                state_replaces["n"] += 1
                if state_replaces["n"] == 2:
                    raise OSError("simulated second disk error marking recovery_required")
            return real_replace(src, dst)

        with mock.patch("vectocheck_runtime.agent_harness.os.replace", side_effect=fail_anchor_and_second_state_replace), \
             mock.patch("vectocheck.gateway.core.os.replace", side_effect=fail_anchor_and_second_state_replace):
            res_sub = gw2.reload_policy(pol_a, proof_a, actor="op-subcase-b-to-a")
        self.assertFalse(res_sub.ok)
        self.assertEqual(res_sub.reason_code, "RECOVERY_REQUIRED")
        self.assertTrue(res_sub.recovery_required)
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "pending_audit")
        self.assertEqual(gw2.reload_policy(pol_a, proof_a, actor="op-blocked-2").reason_code, "RECOVERY_REQUIRED")
        self.assertEqual(
            gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 29999})["structuredContent"]["reason_code"],
            "RECOVERY_REQUIRED",
        )
        gw2.close()

        # Verify tampered previous Policy B fails closed during rollback recovery (pinned hash in previous_state).
        pol_b.write_bytes(pol_a_src)
        with self.assertRaises(PolicyActivationError) as ctx_tamper_b:
            Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(ctx_tamper_b.exception.reason_code, "POLICY_HASH_MISMATCH")
        pol_b.write_text(pol_b_src, encoding="utf-8", newline="\n")

        # Restart rolls back to durable Policy B (2.0.0) rather than silently promoting unanchored A!
        gw3 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw3.close)
        self.assertEqual(gw3.policy.version, "2.0.0")
        self.assertEqual(gw3.policy.sha256, pol_b_sha)
        self.assertTrue(gw3._durable)
        self.assertEqual(gw3._activation_source, "promoted_state")
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "committed")
        self.assertEqual(gw3.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})["structuredContent"]["verdict"], "pending")
        evs3 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        rec2 = next(e for e in reversed(evs3) if e["event"] == "PolicyPromotionRecovered")
        self.assertEqual(rec2["outcome"], "rolled_back")
        self.assertEqual(rec2["cause"], "audit_checkpoint_failed")
        self.assertEqual(rec2["reverted_to"], "2.0.0")
        self.assertEqual(rec2["active_policy_version"], "2.0.0")
        self.assertEqual(rec2["active_policy_sha256"], pol_b_sha)
        self.assertIn("superseded_audit_seq", rec2)

        # Follow-up reload after durable recovery succeeds and survives restart.
        rb_ok = gw3.reload_policy(pol_a, proof_a, actor="op-after-checkpoint-recovery")
        self.assertTrue(rb_ok.ok, rb_ok)
        self.assertEqual(rb_ok.active_policy_version, "1.0.0")
        gw3.close()
        gw4 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw4.close)
        self.assertEqual(gw4.policy.version, "1.0.0")

        # 3. Subcase (multi-restart safety): if Case 1 leaves active_policy.json in pending_audit AND Restart #1
        # also fails to persist recovery_required, audit.jsonl.head MUST NOT advance so Restart #2 still rolls back.
        d_m, cfg_m = self._setup_dir("checkpoint_multi_restart")
        pol_mb = d_m / "policy_b.air"
        pol_mb.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_mb = d_m / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_mb)

        gw_m1 = Gateway(load_config(cfg_m), connect_fn=self.connect_fn)
        state_m = gw_m1.active_state_path
        audit_m = gw_m1.cfg.state_dir / "audit.jsonl"
        anchor_m = audit_m.with_name("audit.jsonl.head")

        m_replaces = {"n": 0}

        def fail_m_anchor_and_second_state(src, dst):
            if Path(dst) == anchor_m:
                raise OSError("simulated .head failure")
            if Path(dst) == state_m:
                m_replaces["n"] += 1
                if m_replaces["n"] == 2:
                    raise OSError("simulated live recovery_required failure")
            return real_replace(src, dst)

        with mock.patch("vectocheck_runtime.agent_harness.os.replace", side_effect=fail_m_anchor_and_second_state), \
             mock.patch("vectocheck.gateway.core.os.replace", side_effect=fail_m_anchor_and_second_state):
            res_m = gw_m1.reload_policy(pol_mb, proof_mb, actor="op-multi-fail")
        self.assertFalse(res_m.ok)
        self.assertEqual(res_m.reason_code, "RECOVERY_REQUIRED")
        self.assertEqual(json.loads(state_m.read_text(encoding="utf-8"))["commit_state"], "pending_audit")
        saved_head = anchor_m.read_bytes()
        saved_audit = audit_m.read_bytes()
        gw_m1.close()

        # Restart #1 hits an active_policy.json write failure when trying to persist recovery_required:
        # must fail closed WITHOUT advancing audit.jsonl.head or appending past the unanchored tail.
        def fail_restart1_state(src, dst):
            if Path(dst) == state_m:
                raise OSError("simulated restart1 state write failure")
            return real_replace(src, dst)

        with mock.patch("vectocheck.gateway.core.os.replace", side_effect=fail_restart1_state):
            with self.assertRaises(PolicyActivationError) as ctx_r1:
                Gateway(load_config(cfg_m), connect_fn=self.connect_fn)
        self.assertEqual(ctx_r1.exception.reason_code, "ACTIVE_STATE_WRITE_FAILED")
        self.assertEqual(anchor_m.read_bytes(), saved_head)
        self.assertEqual(audit_m.read_bytes(), saved_audit)
        self.assertEqual(json.loads(state_m.read_text(encoding="utf-8"))["commit_state"], "pending_audit")

        # Restart #2 with storage restored STILL detects the unanchored tail and rolls back to Policy A (1.0.0)!
        gw_m2 = Gateway(load_config(cfg_m), connect_fn=self.connect_fn)
        self.addCleanup(gw_m2.close)
        self.assertEqual(gw_m2.policy.version, "1.0.0")
        self.assertFalse(gw_m2._durable)
        self.assertFalse(state_m.exists())
        self.assertFalse(gw_m2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))
        evs_m2 = HashChainedAuditLog.verify_and_load_jsonl(audit_m).value
        rec_m = next(e for e in reversed(evs_m2) if e["event"] == "PolicyPromotionRecovered")
        self.assertEqual(rec_m["outcome"], "rolled_back")
        self.assertEqual(rec_m["cause"], "audit_checkpoint_failed")
        self.assertEqual(rec_m["active_policy_version"], "1.0.0")
        ok_m_follow = gw_m2.reload_policy(pol_mb, proof_mb, actor="op-multi-followup")
        self.assertTrue(ok_m_follow.ok, ok_m_follow)
        self.assertEqual(ok_m_follow.active_policy_version, "2.0.0")

    def test_audit_and_restore_double_failure_requires_recovery_and_blocks_until_reconciled(self):
        import os

        d, cfg_path = self._setup_dir("audit_restore_dbl")
        pol_a = d / "policy_a.air"
        proof_a = d / "policy_a.proof.json"
        proof_a_orig = proof_a.read_bytes()
        pol_b = d / "policy_b.air"
        pol_b_src = _read_acc("gateway_refund_policy_b.air")
        pol_b.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_b = d / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b)
        pol_b_sha = hashlib.sha256(pol_b.read_bytes()).hexdigest()

        gw1 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        audit_path = gw1.cfg.state_dir / "audit.jsonl"
        state_path = gw1.active_state_path
        held = gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 50000})
        aid = held["structuredContent"]["approval_id"]
        calls_before = len(self.clients["pay"].calls)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gw1, [TOKEN.encode()], [ADMIN.encode()], True, []))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        real_open = os.open
        real_unlink = Path.unlink
        real_replace = os.replace

        def fail_audit_open(path, flags, mode=0o777, *args, **kwargs):
            if Path(path) == audit_path:
                raise OSError("simulated audit log I/O failure")
            return real_open(path, flags, mode, *args, **kwargs)

        def fail_state_unlink(self_path, missing_ok=False):
            if self_path == state_path:
                raise PermissionError("simulated unlink failure during rollback")
            return real_unlink(self_path, missing_ok=missing_ok)

        # 1. Inject both audit.jsonl failure and rollback unlink failure on initial A -> B via HTTP /admin/reload.
        with mock.patch("vectocheck_runtime.agent_harness.os.open", side_effect=fail_audit_open), \
             mock.patch.object(Path, "unlink", fail_state_unlink):
            req = urllib.request.Request(
                f"{base}/admin/reload",
                data=json.dumps({"policy": "policy_b.air", "proof": "policy_b.proof.json"}).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {ADMIN}"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_http:
                urllib.request.urlopen(req, timeout=10)
        self.assertEqual(ctx_http.exception.code, 409)
        body = json.loads(ctx_http.exception.read().decode("utf-8"))
        self.assertFalse(body["ok"])
        self.assertEqual(body["reason_code"], "RECOVERY_REQUIRED")
        self.assertTrue(body["recovery_required"])
        self.assertIn("recovery required", body["reason"].lower())
        self.assertIn("simulated unlink failure during rollback", body["reason"])
        self.assertNotIn("active policy unchanged", body["reason"].lower())

        # Disk preserves pending_audit evidence; /healthz returns 503; actions, approvals, and reloads are blocked.
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "pending_audit")
        with self.assertRaises(urllib.error.HTTPError) as ctx_hz:
            urllib.request.urlopen(f"{base}/healthz", timeout=10)
        self.assertEqual(ctx_hz.exception.code, 503)
        self.assertTrue(json.loads(ctx_hz.exception.read().decode("utf-8"))["recovery_required"])

        blocked_call = gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
        self.assertTrue(blocked_call["isError"])
        self.assertEqual(blocked_call["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertEqual(len(self.clients["pay"].calls), calls_before)
        with self.assertRaises(ValueError):
            gw1.decide_approval(aid, False, "op")
        self.assertEqual(gw1.reload_policy(pol_a, proof_a, actor="op-blocked").reason_code, "RECOVERY_REQUIRED")

        srv.shutdown()
        srv.server_close()
        gw1.close()

        # Tampered Policy A proof must refuse startup BEFORE deleting recovery evidence.
        proof_a.write_text("{}", encoding="utf-8")
        with self.assertRaises(PolicyActivationError):
            Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertTrue(state_path.exists())
        proof_a.write_bytes(proof_a_orig)

        # Restart reconciles cleanly back to verified Policy A (1.0.0) and logs accurate PolicyPromotionRecovered.
        gw2 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.assertEqual(gw2.policy.version, "1.0.0")
        self.assertFalse(gw2._durable)
        self.assertFalse(state_path.exists())
        self.assertFalse(gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))
        evs2 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        self.assertEqual([e for e in evs2 if e["event"] == "PolicyReloaded"], [])
        rec1 = next(e for e in reversed(evs2) if e["event"] == "PolicyPromotionRecovered")
        self.assertEqual(rec1["outcome"], "rolled_back")
        self.assertEqual(rec1["cause"], "audit_not_recorded")
        self.assertEqual(rec1["reverted_to"], "boot_config")
        self.assertEqual(rec1["active_policy_version"], "1.0.0")

        # Promote B cleanly, then test durable B -> A double failure (audit open + rollback os.replace both fail).
        self.assertTrue(gw2.reload_policy(pol_b, proof_b, actor="op-b").ok)
        state_replaces = {"n": 0}

        def fail_restore_replace(src, dst):
            if Path(dst) == state_path:
                state_replaces["n"] += 1
                if state_replaces["n"] == 2:
                    raise OSError("simulated restore replace failure")
            return real_replace(src, dst)

        with mock.patch("vectocheck_runtime.agent_harness.os.open", side_effect=fail_audit_open), \
             mock.patch("vectocheck.gateway.core.os.replace", side_effect=fail_restore_replace):
            res_dbl_b = gw2.reload_policy(pol_a, proof_a, actor="op-dbl-b")
        self.assertFalse(res_dbl_b.ok)
        self.assertEqual(res_dbl_b.reason_code, "RECOVERY_REQUIRED")
        self.assertTrue(res_dbl_b.recovery_required)
        self.assertIn("simulated restore replace failure", res_dbl_b.reason)
        self.assertNotIn("active policy unchanged", res_dbl_b.reason.lower())
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "pending_audit")
        self.assertEqual(gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 29999})["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertEqual(gw2.reload_policy(pol_a, proof_a, actor="op-blocked-b").reason_code, "RECOVERY_REQUIRED")
        gw2.close()

        gw3 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw3.close)
        self.assertEqual(gw3.policy.version, "2.0.0")
        self.assertEqual(gw3.policy.sha256, pol_b_sha)
        self.assertTrue(gw3._durable)
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["commit_state"], "committed")
        self.assertEqual(gw3.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})["structuredContent"]["verdict"], "pending")
        evs3 = HashChainedAuditLog.verify_and_load_jsonl(audit_path).value
        rec2 = next(e for e in reversed(evs3) if e["event"] == "PolicyPromotionRecovered")
        self.assertEqual(rec2["outcome"], "rolled_back")
        self.assertEqual(rec2["cause"], "audit_not_recorded")
        self.assertEqual(rec2["reverted_to"], "2.0.0")
        self.assertEqual(rec2["active_policy_version"], "2.0.0")
        self.assertEqual(rec2["active_policy_sha256"], pol_b_sha)

        # Subsequent valid reload succeeds cleanly after durable recovery.
        rb = gw3.reload_policy(pol_a, proof_a, actor="op-post-recovery")
        self.assertTrue(rb.ok, rb)
        self.assertEqual(rb.active_policy_version, "1.0.0")
        gw3.close()
        gw4 = Gateway(load_config(cfg_path), connect_fn=self.connect_fn)
        self.addCleanup(gw4.close)
        self.assertEqual(gw4.policy.version, "1.0.0")
        self.assertFalse(gw4.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

    def test_uncertain_audit_writes_across_reload_call_and_approval_require_recovery(self):
        import errno
        import os

        def http_req(base: str, method: str, path: str, body=None, *, token: str | None = ADMIN, sid: str | None = None):
            hdrs = {}
            if token:
                hdrs["Authorization"] = f"Bearer {token}"
            if sid:
                hdrs["Mcp-Session-Id"] = sid
            raw = None
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
            r = urllib.request.Request(f"{base}{path}", data=raw, method=method, headers=hdrs)
            try:
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read().decode("utf-8")), dict(e.headers)

        # 1. Reload Phase 2 os.fsync failure after writing PolicyReloaded to audit.jsonl ->
        #    immediately enters RECOVERY_REQUIRED (/healthz 503, blocks tool actions, approvals, and reloads),
        #    preserves recovery evidence, rolls back cleanly on restart to Policy A, and allows follow-up reload.
        d1, cfg1 = self._setup_dir("uncertain_reload_fsync")
        pol_a1 = d1 / "policy_a.air"
        proof_a1 = d1 / "policy_a.proof.json"
        pol_a_sha = hashlib.sha256(pol_a1.read_bytes()).hexdigest()
        pol_b1 = d1 / "policy_b.air"
        pol_b_src = _read_acc("gateway_refund_policy_b.air")
        pol_b1.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_b1 = d1 / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b1)

        gw1 = Gateway(load_config(cfg1), connect_fn=self.connect_fn)
        held1 = gw1.call_tool(Session(), "pay__refund_payment", {"amount_cents": 50000})
        aid1 = held1["structuredContent"]["approval_id"]
        calls_before_1 = len(self.clients["pay"].calls)
        srv1 = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gw1, [TOKEN.encode()], [ADMIN.encode()], True, []))
        threading.Thread(target=srv1.serve_forever, daemon=True).start()
        base1 = f"http://127.0.0.1:{srv1.server_address[1]}"

        st_init, _, hdrs_init = http_req(
            base1, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
            token=TOKEN,
        )
        self.assertEqual(st_init, 200)
        sid1 = hdrs_init["Mcp-Session-Id"]

        audit1 = gw1.cfg.state_dir / "audit.jsonl"
        real_open1 = os.open
        real_fsync1 = os.fsync
        audit_fds1: set[int] = set()

        def track_audit_open1(path, flags, mode=0o777, *a, **kw):
            fd = real_open1(path, flags, mode, *a, **kw)
            if Path(path) == audit1:
                audit_fds1.add(fd)
            return fd

        def fail_audit_fsync1(fd: int) -> None:
            if fd in audit_fds1:
                audit_fds1.discard(fd)
                raise OSError(errno.EIO, "simulated fsync EIO")
            return real_fsync1(fd)

        with mock.patch("vectocheck_runtime.agent_harness.os.open", side_effect=track_audit_open1), \
             mock.patch("vectocheck_runtime.agent_harness.os.fsync", side_effect=fail_audit_fsync1):
            r_st, r_body, _ = http_req(base1, "POST", "/admin/reload", {"policy": "policy_b.air", "proof": "policy_b.proof.json"})
        self.assertEqual(r_st, 409)
        self.assertFalse(r_body["ok"])
        self.assertEqual(r_body["reason_code"], "RECOVERY_REQUIRED")
        self.assertTrue(r_body["recovery_required"])

        hz_st, hz_body, _ = http_req(base1, "GET", "/healthz", token=None)
        self.assertEqual(hz_st, 503)
        self.assertFalse(hz_body["ok"])
        self.assertTrue(hz_body["recovery_required"])

        mcp_st, mcp_body, _ = http_req(
            base1, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "pay__refund_payment", "arguments": {"amount_cents": 40000}}},
            token=TOKEN, sid=sid1,
        )
        self.assertEqual(mcp_st, 200)
        self.assertEqual(mcp_body["result"]["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertEqual(len(self.clients["pay"].calls), calls_before_1)

        ap_st, ap_body, _ = http_req(base1, "POST", f"/admin/approvals/{aid1}", {"approve": True})
        self.assertEqual(ap_st, 409)
        self.assertIn("recovery required", ap_body["error"].lower())

        r2_st, r2_body, _ = http_req(base1, "POST", "/admin/reload", {"policy": "policy_a.air", "proof": "policy_a.proof.json"})
        self.assertEqual(r2_st, 409)
        self.assertEqual(r2_body["reason_code"], "RECOVERY_REQUIRED")
        self.assertTrue(r2_body["recovery_required"])

        state_disk_1 = json.loads(gw1.active_state_path.read_text(encoding="utf-8"))
        self.assertEqual(state_disk_1["commit_state"], "recovery_required")
        self.assertEqual(state_disk_1["recovery_cause"], "audit_write_uncertain")
        srv1.shutdown()
        srv1.server_close()
        gw1.close()

        gw1_rec = Gateway(load_config(cfg1), connect_fn=self.connect_fn)
        self.addCleanup(gw1_rec.close)
        self.assertEqual(gw1_rec.policy.version, "1.0.0")
        self.assertEqual(gw1_rec.policy.sha256, pol_a_sha)
        self.assertFalse(gw1_rec._recovery_required)
        self.assertFalse(gw1_rec.active_state_path.exists())
        evs1 = HashChainedAuditLog.verify_and_load_jsonl(gw1_rec.cfg.state_dir / "audit.jsonl").value
        rec1 = next(e for e in evs1 if e["event"] == "PolicyPromotionRecovered")
        self.assertEqual(rec1["outcome"], "rolled_back")
        self.assertEqual(rec1["cause"], "audit_write_uncertain")
        self.assertIn("superseded_audit_seq", rec1)
        self.assertTrue(gw1_rec.reload_policy(pol_b1, proof_b1, actor="op-after-fsync-rec").ok)

        # 2. Partial os.write failure during reload_policy -> immediately enters RECOVERY_REQUIRED and
        #    fresh process stays unavailable (fails closed on corrupted truncated audit log).
        d2, cfg2 = self._setup_dir("uncertain_partial_write")
        pol_b2 = d2 / "policy_b.air"
        pol_b2.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_b2 = d2 / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b2)

        gw2 = Gateway(load_config(cfg2), connect_fn=self.connect_fn)
        real_write = os.write

        def partial_write_fail(fd: int, data) -> int:
            real_write(fd, bytes(data)[:8])
            raise OSError(errno.EIO, "simulated mid-write failure")

        with mock.patch("vectocheck_runtime.agent_harness.os.write", side_effect=partial_write_fail):
            res_part = gw2.reload_policy(pol_b2, proof_b2, actor="op-partial")
        self.assertFalse(res_part.ok)
        self.assertEqual(res_part.reason_code, "RECOVERY_REQUIRED")
        self.assertTrue(res_part.recovery_required)
        self.assertEqual(json.loads(gw2.active_state_path.read_text(encoding="utf-8"))["commit_state"], "recovery_required")
        self.assertEqual(gw2.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertEqual(gw2.reload_policy(pol_b2, proof_b2, actor="op-blocked").reason_code, "RECOVERY_REQUIRED")
        gw2.close()

        with self.assertRaises(RuntimeError):
            Gateway(load_config(cfg2), connect_fn=self.connect_fn)
        self.assertTrue(gw2.active_state_path.exists())

        # 3. Uncertain audit write during ordinary call_tool (os.fsync fails) AND decide_approval (.head fails) ->
        #    immediately marks RECOVERY_REQUIRED, flips /healthz to 503, blocks actions/approvals/reloads, and recovers cleanly on restart.
        d3, cfg3 = self._setup_dir("uncertain_call_and_approval")
        gw3 = Gateway(load_config(cfg3), connect_fn=self.connect_fn)
        held3 = gw3.call_tool(Session(), "pay__refund_payment", {"amount_cents": 50000})
        aid3 = held3["structuredContent"]["approval_id"]
        calls_before_3 = len(self.clients["pay"].calls)
        srv3 = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gw3, [TOKEN.encode()], [ADMIN.encode()], True, []))
        threading.Thread(target=srv3.serve_forever, daemon=True).start()
        base3 = f"http://127.0.0.1:{srv3.server_address[1]}"
        _, _, h3_init = http_req(
            base3, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
            token=TOKEN,
        )
        sid3 = h3_init["Mcp-Session-Id"]

        with mock.patch("vectocheck_runtime.agent_harness.os.fsync", side_effect=OSError(errno.EIO, "simulated call fsync EIO")):
            c_st, c_body, _ = http_req(
                base3, "POST", "/mcp",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "pay__refund_payment", "arguments": {"amount_cents": 40000}}},
                token=TOKEN, sid=sid3,
            )
        self.assertEqual(c_st, 200)
        self.assertTrue(c_body["result"]["isError"])
        self.assertEqual(c_body["result"]["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertEqual(len(self.clients["pay"].calls), calls_before_3)
        self.assertEqual(http_req(base3, "GET", "/healthz", token=None)[0], 503)
        self.assertEqual(http_req(base3, "POST", f"/admin/approvals/{aid3}", {"approve": True})[0], 409)
        self.assertEqual(http_req(base3, "POST", "/admin/reload", {"policy": "policy_a.air", "proof": "policy_a.proof.json"})[0], 409)
        srv3.shutdown()
        srv3.server_close()
        gw3.close()

        gw3_rec = Gateway(load_config(cfg3), connect_fn=self.connect_fn)
        self.assertFalse(gw3_rec._recovery_required)
        self.assertEqual(gw3_rec.policy.version, "1.0.0")

        # .head checkpoint failure during decide_approval -> HTTP 503, then /healthz 503 + actions/approvals/reloads blocked.
        anchor3 = gw3_rec.cfg.state_dir / "audit.jsonl.head"
        real_replace = os.replace

        def fail_anchor3(src, dst):
            if Path(dst) == anchor3:
                raise OSError(errno.EIO, "simulated approval .head EIO")
            return real_replace(src, dst)

        srv4 = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gw3_rec, [TOKEN.encode()], [ADMIN.encode()], True, []))
        threading.Thread(target=srv4.serve_forever, daemon=True).start()
        base4 = f"http://127.0.0.1:{srv4.server_address[1]}"
        with mock.patch("vectocheck_runtime.agent_harness.os.replace", side_effect=fail_anchor3):
            ap4_st, ap4_body, _ = http_req(base4, "POST", f"/admin/approvals/{aid3}", {"approve": True})
        self.assertEqual(ap4_st, 503)
        self.assertIn("recovery required", ap4_body["error"].lower())
        self.assertEqual(http_req(base4, "GET", "/healthz", token=None)[0], 503)
        self.assertEqual(gw3_rec.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertEqual(gw3_rec.reload_policy(gw3_rec.cfg.policy_path, gw3_rec.cfg.proof_path, actor="op-after-ap").reason_code, "RECOVERY_REQUIRED")
        srv4.shutdown()
        srv4.server_close()
        gw3_rec.close()

        gw3_final = Gateway(load_config(cfg3), connect_fn=self.connect_fn)
        self.addCleanup(gw3_final.close)
        self.assertFalse(gw3_final._recovery_required)
        self.assertFalse(gw3_final.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000}).get("isError"))

        # 4. Concurrent uncertainty race during reload validation + _scan() uncertain audit failure on call_tool:
        #    re-check _recovery_required after re-acquiring _lock (no pending_audit written) and return RECOVERY_REQUIRED on _scan() fault.
        d4, cfg4 = self._setup_dir("uncertain_race_and_scan")
        pol_b4 = d4 / "policy_b.air"
        pol_b4.write_text(pol_b_src, encoding="utf-8", newline="\n")
        proof_b4 = d4 / "policy_b.proof.json"
        _prove_to(pol_b_src, proof_b4)
        gw4 = Gateway(load_config(cfg4), connect_fn=self.connect_fn)
        from vectocheck.gateway import core as gw_core
        real_lvp = gw_core.load_verified_policy

        def race_lvp(*a, **kw):
            out_pol = real_lvp(*a, **kw)
            with mock.patch("vectocheck_runtime.agent_harness.os.fsync", side_effect=OSError(errno.EIO, "race fsync EIO")):
                gw4.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
            return out_pol

        with mock.patch("vectocheck.gateway.core.load_verified_policy", side_effect=race_lvp):
            race_res = gw4.reload_policy(pol_b4, proof_b4, actor="op-race")
        self.assertFalse(race_res.ok)
        self.assertEqual(race_res.reason_code, "RECOVERY_REQUIRED")
        self.assertTrue(race_res.recovery_required)
        self.assertFalse(gw4.active_state_path.exists())
        gw4.close()

        gw4_rec = Gateway(load_config(cfg4), connect_fn=self.connect_fn)
        self.addCleanup(gw4_rec.close)
        self.assertFalse(gw4_rec._recovery_required)
        gw4_rec._catalog.clear()
        gw4_rec._last_scan = 0.0
        self.clients["pay"].list_tools = lambda: (_ for _ in ()).throw(RuntimeError("downstream down"))
        with mock.patch("vectocheck_runtime.agent_harness.os.fsync", side_effect=OSError(errno.EIO, "scan fsync EIO")):
            scan_out = gw4_rec.call_tool(Session(), "pay__refund_payment", {"amount_cents": 40000})
        self.assertTrue(scan_out["isError"])
        self.assertEqual(scan_out["structuredContent"]["reason_code"], "RECOVERY_REQUIRED")
        self.assertTrue(scan_out["structuredContent"]["recovery_required"])


if __name__ == "__main__":
    unittest.main()
