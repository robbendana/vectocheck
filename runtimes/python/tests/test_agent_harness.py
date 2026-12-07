import http.server
import ipaddress
import json
import os
import socket
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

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
    check_ip_allowed,
    make_openai_compatible_reasoner,
    validate_llm_endpoint_url,
)
from vectocheck_runtime.lang import ContractHarness, execute_step, run_verified_episode

ROOT = Path(__file__).resolve().parents[3]
CONTRACT = (ROOT / "specs" / "contracts" / "agent_harness.air").read_text(encoding="utf-8")
KEY = b"k" * 32


def dummy_caps(**over):
    base = dict(
        llm_reason=lambda p, t: Ok(FinalAnswer("ok")),
        kb_list=lambda: Ok([]),
        kb_search=lambda q, k: Ok([]),
        kb_write=lambda t, b: Ok(None),
        approve_mutation=lambda t, b: Ok(True),
        audit_log=lambda e: Ok(None),
    )
    base.update(over)
    return Capabilities(**base)


class TestAgentHarnessAndVault(unittest.TestCase):
    def test_01_full_authorized_episode_and_jsonl_audit_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            audit_file = Path(tmp) / "audit.jsonl"
            kb = LocalKnowledgeBase(vault)
            self.assertIsInstance(kb.write_note("q3_roadmap", "Ship VectoCheck verifier and Rust validator."), Ok)

            audit = HashChainedAuditLog(jsonl_path=audit_file)

            def scripted_llm(prompt: str, tools: list[str]):
                if "kb.search ->" not in prompt:
                    return Ok(InvokeTool(ToolCall("kb.search", {"query": "roadmap"})))
                if "kb.write ->" not in prompt:
                    return Ok(InvokeTool(ToolCall("kb.write", {"title": "q3_summary", "body": "Approved summary."})))
                return Ok(FinalAnswer("All tasks complete."))

            caps = Capabilities(
                llm_reason=scripted_llm,
                kb_list=kb.list_notes,
                kb_search=kb.search,
                kb_write=kb.write_note,
                approve_mutation=lambda title, body: Ok(True),
                audit_log=audit.append,
            )
            st0 = HarnessState(
                goal="Summarize Q3 roadmap",
                step=0,
                max_steps=5,
                allowed_tools=("kb.search", "kb.write"),
            )
            res = run_verified_episode(st0, caps, CONTRACT)
            self.assertIsInstance(res, Ok)
            self.assertTrue(res.value.done)
            self.assertEqual(res.value.step, 3)
            self.assertTrue(audit.verify_integrity())
            self.assertEqual(kb.read_note("q3_summary").value, "Approved summary.")

            # Verify reloaded JSONL hash chain passes, and 1-byte disk tamper fails
            reloaded = HashChainedAuditLog.verify_and_load_jsonl(audit_file)
            self.assertIsInstance(reloaded, Ok)
            # The write is recorded BEFORE it happens (WriteApproved) and again after.
            self.assertEqual(
                [e["event"] for e in reloaded.value],
                ["ToolExecuted", "WriteApproved", "ToolExecuted", "Completed"],
            )

            raw_lines = audit_file.read_text(encoding="utf-8").splitlines()
            raw_lines[0] = raw_lines[0].replace("kb.search", "kb.list")
            audit_file.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
            tamper_check = HashChainedAuditLog.verify_and_load_jsonl(audit_file)
            self.assertIsInstance(tamper_check, Err)
            self.assertEqual(tamper_check.error, "AuditHashChainTampered")

    def test_02_blocks_path_traversal_null_bytes_and_dangling_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            outside = Path(tmp) / "outside_secret.txt"
            kb = LocalKnowledgeBase(vault)

            for bad_slug in ("../../outside", "../evil", "a/b", "a\\b", "bad\x00slug", ".hidden", "new\nline", "sp ace", "x" * 65, ""):
                r = kb.write_note(bad_slug, "pwn")
                self.assertIsInstance(r, Err, repr(bad_slug))

            # Create a DANGLING symlink inside vault pointing to non-existent file outside vault!
            dangling = vault / "dangling_escape.md"
            os.symlink(outside, dangling)
            r_write = kb.write_note("dangling_escape", "overwrite attempt")
            self.assertIsInstance(r_write, Err)
            self.assertIn("SymlinkBlocked", r_write.error)
            self.assertFalse(outside.exists())

            r_read = kb.read_note("dangling_escape")
            self.assertIsInstance(r_read, Err)
            self.assertIn("SymlinkBlocked", r_read.error)

    def test_03_fts5_adversarial_syntax_injection_never_throws(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            kb.write_note("security_model", "Zero ambient authority and DAG call graphs.")
            adversarial_queries = [
                'ambient" * NEAR(( )) OR NOT AND ^',
                '""""" ((()))',
                "'; DROP TABLE notes_fts; --",
                "   ---   ",
            ]
            for q in adversarial_queries:
                res = kb.search(q, 5)
                self.assertIsInstance(res, Ok)

    def test_04_blocks_bool_as_int_and_negative_step_contract_bypasses(self):
        """Out-of-contract states are refused with an Err. Nothing is raised and nothing runs."""
        for bad_state in [
            HarnessState(goal="x", step=False, max_steps=5),       # bool False == 0
            HarnessState(goal="x", step=0, max_steps=True),        # bool True == 1
            HarnessState(goal="x", step=-1, max_steps=5),          # negative step underflow
            HarnessState(goal="x", step=0, max_steps=21),          # exceeds StepBudget(20)
            HarnessState(goal="x", step=0, max_steps=5, done=True),
            HarnessState(goal="x", step=5, max_steps=5),           # budget already spent
            HarnessState(goal="", step=0, max_steps=5),            # empty goal
            HarnessState(goal="x" * 1025, step=0, max_steps=5),    # oversized goal
            HarnessState(goal="x", step=0, max_steps=5, allowed_tools=("kb.search", 7)),
            HarnessState(goal="x", step=0, max_steps=5, context_chunks=None),
            HarnessState(goal=None, step=0, max_steps=5),
        ]:
            called = []
            audited = []
            caps = dummy_caps(
                llm_reason=lambda p, t: called.append("llm") or Ok(FinalAnswer("ok")),
                kb_write=lambda t, b: called.append("write") or Ok(None),
                audit_log=lambda e: audited.append(e) or Ok(None),
            )
            res = execute_step(bad_state, caps, CONTRACT)
            self.assertIsInstance(res, Err, bad_state)
            self.assertEqual(called, [], bad_state)
            self.assertEqual([e["event"] for e in audited], ["StepFailed"], bad_state)

    def test_05_fail_closed_when_audit_log_fails(self):
        """If audit_log fails, even a Blocked or Completed event MUST return Err('AuditFailure...')!"""
        writes = []
        failing = dict(kb_write=lambda t, b: writes.append(t) or Ok(None), audit_log=lambda e: Err("DiskFull"))
        blocked = dummy_caps(llm_reason=lambda p, t: Ok(InvokeTool(ToolCall("kb.write", {"title": "x", "body": "y"}))), **failing)
        st = HarnessState(goal="test", step=0, max_steps=3, allowed_tools=("kb.search",))
        res = execute_step(st, blocked, CONTRACT)
        self.assertIsInstance(res, Err)
        self.assertIn("AuditFailure", res.error)

        completed = dummy_caps(**failing)
        res = execute_step(st, completed, CONTRACT)
        self.assertIsInstance(res, Err)
        self.assertIn("AuditFailure", res.error)

        # An approved write must NOT reach the vault when the write-ahead audit record fails.
        st_w = HarnessState(goal="test", step=0, max_steps=3, allowed_tools=("kb.write",))
        res = execute_step(st_w, blocked, CONTRACT)
        self.assertIsInstance(res, Err)
        self.assertIn("AuditFailure", res.error)
        self.assertEqual(writes, [])

        # A raising audit capability is also a failed audit, not a crash.
        def boom(_e):
            raise OSError("disk on fire")
        res = execute_step(st_w, dummy_caps(audit_log=boom), CONTRACT)
        self.assertIsInstance(res, Err)
        self.assertIn("Audit", res.error)

    def test_06_ssrf_validator_blocks_file_scheme_metadata_ip_and_ipv6_mapped(self):
        # Always blocked even when allow_private_localhost=True:
        for evil_url in (
            "file:///etc/passwd",
            "ftp://example.com/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://[::ffff:169.254.169.254]/v1",
            "http://0.0.0.0:11434/v1",
            "http://2130706433/v1",
            "https://user:pass@api.openai.com/v1",
        ):
            chk = validate_llm_endpoint_url(evil_url, allow_private_localhost=True)
            self.assertIsInstance(chk, Err, f"Failed to block {evil_url}: {chk}")

        # Localhost allowed when allow_private_localhost=True, blocked when False:
        self.assertIsInstance(validate_llm_endpoint_url("http://127.0.0.1:11434/v1", allow_private_localhost=True), Ok)
        self.assertIsInstance(validate_llm_endpoint_url("http://127.0.0.1:11434/v1", allow_private_localhost=False), Err)
        self.assertIsInstance(validate_llm_endpoint_url("http://[::ffff:127.0.0.1]:11434/v1", allow_private_localhost=False), Err)
        self.assertIsInstance(validate_llm_endpoint_url("http://10.0.0.5:8000/v1", allow_private_localhost=False), Err)

    def test_legacy_ipv4_spellings_cannot_reach_metadata(self):
        for host in ("0xa9fea9fe", "0251.0376.0251.0376", "169.254.43518", "0xa9.0xfe.0xa9.0xfe"):
            for allow in (True, False):
                res = validate_llm_endpoint_url(f"http://{host}/v1", allow_private_localhost=allow)
                self.assertIsInstance(res, Err, f"{host} allow_private={allow}")

    def test_07_contract_incompatible_with_host_is_an_err(self):
        st = HarnessState(goal="x", step=0, max_steps=3)
        res = execute_step(st, dummy_caps(), "module m version \"1\"\nfn while() {}")
        self.assertIsInstance(res, Err)
        self.assertIn("ContractRejected", res.error)
        needs_net = ('module m version "1"\ncap net.fetch : (String) -> Result[String, String]\n'
                     "type HarnessState = Record { goal: String }\n"
                     "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n  effects []\n{ return Ok(state) }\n")
        res = run_verified_episode(st, dummy_caps(), needs_net)
        self.assertIsInstance(res, Err)
        self.assertIn("net.fetch", res.error)
        with self.assertRaises(ValueError):
            ContractHarness(needs_net, dummy_caps())

    def test_08_only_a_literal_true_approves_a_write(self):
        st = HarnessState(goal="x", step=0, max_steps=3, allowed_tools=("kb.write",))
        llm = lambda p, t: Ok(InvokeTool(ToolCall("kb.write", {"title": "n", "body": "b"})))
        for answer in (Ok(1), Ok("yes"), Ok(None), Ok(False), Err("Timeout"), "yes", None):
            writes = []
            caps = dummy_caps(llm_reason=llm, approve_mutation=lambda t, b: answer, kb_write=lambda t, b: writes.append(t) or Ok(None))
            res = execute_step(st, caps, CONTRACT)
            self.assertIsInstance(res, Err, repr(answer))
            self.assertEqual(writes, [], repr(answer))

    def test_09_episode_is_bounded_and_must_start_at_zero(self):
        calls = []
        llm = lambda p, t: calls.append(1) or Ok(InvokeTool(ToolCall("kb.list", {})))
        audited = []
        caps = dummy_caps(llm_reason=llm, audit_log=lambda e: audited.append(e) or Ok(None))
        res = run_verified_episode(HarnessState(goal="x", step=0, max_steps=4, allowed_tools=("kb.list",)), caps, CONTRACT)
        self.assertIsInstance(res, Ok)
        self.assertEqual((res.value.step, res.value.done, len(calls)), (4, False, 4))
        self.assertEqual(audited[-1]["event"], "BudgetExhausted")
        res = run_verified_episode(HarnessState(goal="x", step=2, max_steps=4), caps, CONTRACT)
        self.assertEqual(res, Err("EpisodeMustStartAtStepZero"))


class TestAuditLogIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def fill(self, n=3, key=KEY, **kw):
        log = HashChainedAuditLog(self.path, hmac_key=key, **kw)
        for i in range(n):
            self.assertIsInstance(log.append({"event": "E", "n": i}), Ok)
        return log

    def verify(self, key=KEY, **kw):
        return HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=key, **kw)

    def test_keyed_chain_round_trips_and_resumes(self):
        self.fill(3)
        self.assertEqual(len(self.verify().value), 3)
        again = HashChainedAuditLog(self.path, hmac_key=KEY)
        self.assertIsInstance(again.append({"event": "E", "n": 3}), Ok)
        self.assertEqual([e["seq"] for e in self.verify().value], [0, 1, 2, 3])

    def test_wrong_or_missing_key_fails(self):
        self.fill(2)
        self.assertEqual(self.verify(key=b"z" * 32), Err("AuditHashChainTampered"))
        self.assertEqual(self.verify(key=None), Err("AuditHashChainTampered"))
        with self.assertRaises(ValueError):
            HashChainedAuditLog(hmac_key=b"short")

    def test_attacker_without_the_key_cannot_rebuild_the_chain(self):
        """A file-writer who recomputes plain SHA-256 hashes over edited events is caught."""
        self.fill(3)
        forged = HashChainedAuditLog()             # unkeyed chain over different history
        for i in range(3):
            forged.append({"event": "E", "n": 100 + i})
        self.path.write_text("".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in forged.events()))
        self.assertEqual(self.verify(), Err("AuditHashChainTampered"))

    def test_tail_truncation_is_detected(self):
        self.fill(4)
        lines = self.path.read_text().splitlines(keepends=True)
        self.path.write_text("".join(lines[:2]))
        self.assertEqual(self.verify(), Err("AuditLogTruncatedOrRolledBack"))
        with self.assertRaises(RuntimeError):
            HashChainedAuditLog(self.path, hmac_key=KEY)

    def test_emptied_or_deleted_log_is_detected(self):
        self.fill(2)
        self.path.write_text("")
        self.assertEqual(self.verify(), Err("AuditLogTruncatedOrRolledBack"))
        self.path.unlink()
        self.assertEqual(self.verify(), Err("AuditLogNotFound"))
        with self.assertRaises(RuntimeError):          # cannot silently start a fresh history
            HashChainedAuditLog(self.path, hmac_key=KEY)

    def test_missing_or_forged_anchor_is_detected(self):
        self.fill(2)
        anchor = self.path.with_name(self.path.name + ".head")
        saved = anchor.read_text()
        anchor.unlink()
        self.assertEqual(self.verify(), Err("AuditAnchorMissing"))
        obj = json.loads(saved)
        obj["count"] = 1
        anchor.write_text(json.dumps(obj))
        self.assertEqual(self.verify(), Err("AuditAnchorTampered"))
        anchor.write_text("not json")
        self.assertTrue(self.verify().error.startswith("AuditAnchorParseError"))
        anchor.unlink()
        os.symlink(self.path, anchor)
        self.assertEqual(self.verify(), Err("AuditAnchorSymlinkBlocked"))

    def test_rollback_of_log_and_anchor_is_caught_by_an_external_anchor(self):
        heads = []
        self.fill(2, on_head=lambda count, head: heads.append((count, head)))
        anchor = self.path.with_name(self.path.name + ".head")
        old_log, old_anchor = self.path.read_text(), anchor.read_text()
        log = HashChainedAuditLog(self.path, hmac_key=KEY, on_head=lambda c, h: heads.append((c, h)))
        log.append({"event": "E", "n": 2})
        self.assertEqual([c for c, _ in heads], [1, 2, 3])
        self.assertIsInstance(self.verify(expected_count=3, expected_head=heads[-1][1]), Ok)
        # Roll both files back to a genuine older pair: locally consistent...
        self.path.write_text(old_log)
        anchor.write_text(old_anchor)
        self.assertIsInstance(self.verify(), Ok)
        # ...but not against the head kept somewhere the agent cannot write.
        self.assertEqual(self.verify(expected_count=3, expected_head=heads[-1][1]), Err("AuditExternalAnchorMismatch"))
        self.assertEqual(self.verify(expected_count=2, expected_head="0" * 64), Err("AuditExternalAnchorMismatch"))

    def test_failing_head_export_fails_the_append(self):
        def boom(_c, _h):
            raise OSError("anchor store down")
        log = HashChainedAuditLog(self.path, hmac_key=KEY, on_head=boom)
        res = log.append({"event": "E"})
        self.assertIsInstance(res, Err)
        self.assertIn("AuditAnchorCallbackError", res.error)

    def test_reserved_fields_non_dict_and_unserializable_events(self):
        log = HashChainedAuditLog()
        for bad in ({"seq": 1}, {"prev_hash": "x"}, {"hash": "x"}, "text", {"x": float("nan")}, {"x": object()}):
            self.assertIsInstance(log.append(bad), Err, repr(bad))
        self.assertEqual(log.head(), (0, "0" * 64))

    def test_symlinked_log_is_refused(self):
        target = Path(self.tmp.name) / "elsewhere.jsonl"
        target.write_text("")
        os.symlink(target, self.path)
        with self.assertRaises(RuntimeError):
            HashChainedAuditLog(self.path)


class TestVaultRobustness(unittest.TestCase):
    def test_fifo_in_vault_cannot_hang_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            os.mkfifo(Path(tmp) / "pipe.md")
            self.assertTrue(stat.S_ISFIFO(os.stat(Path(tmp) / "pipe.md").st_mode))
            res = kb.read_note("pipe")          # would block forever on a plain open()
            self.assertIsInstance(res, Err)
            kb.reindex()                        # must skip it rather than hang

    def test_oversized_note_and_non_string_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            self.assertIsInstance(kb.write_note("big", "x" * 200_000), Err)
            self.assertIsInstance(kb.write_note("n", None), Err)
            self.assertIsInstance(kb.search(None, 5), Err)

    def test_search_excerpt_is_bounded_and_cheap_on_a_repetitive_note(self):
        import time
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            self.assertIsInstance(kb.write_note("flood", "needle " * 15000), Ok)
            kb.write_note("far", "x " * 500 + "needle at the far end")
            started = time.monotonic()
            for _ in range(5):
                hits = kb.search("needle", 5).value
            self.assertLess(time.monotonic() - started, 2.0)   # FTS5 snippet() needed ~2s per search
            self.assertEqual(len(hits), 2)
            self.assertTrue(all(len(h) < 200 for h in hits))
            self.assertTrue(any("needle at the far end" in h for h in hits))

    def test_database_errors_are_err_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            kb.write_note("a", "alpha")
            with mock.patch("sqlite3.connect", side_effect=__import__("sqlite3").OperationalError("locked")):
                self.assertIsInstance(kb.search("alpha", 5), Err)
                self.assertIsInstance(kb.write_note("b", "beta"), Err)


class _Handler(http.server.BaseHTTPRequestHandler):
    mode = "ok"
    seen: list = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        type(self).seen.append((self.path, self.headers.get("Host")))
        if type(self).mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps({"choices": [{"message": {"content": json.dumps({"type": "final", "answer": "hi"})}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestNetworkGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.mode = "ok"
        _Handler.seen = []

    def test_cloud_metadata_addresses_that_are_not_link_local(self):
        for addr in ("100.100.100.200", "192.0.0.192", "168.63.129.16", "fd00:ec2::254", "fd20:ce::254",
                     "169.254.169.254", "fe80::1", "::", "224.0.0.1", "::ffff:100.100.100.200"):
            for allow in (True, False):
                self.assertIsInstance(check_ip_allowed(ipaddress.ip_address(addr), allow), Err, f"{addr} {allow}")
        self.assertIsInstance(validate_llm_endpoint_url("http://100.100.100.200/v1"), Err)
        self.assertIsInstance(validate_llm_endpoint_url("http://[fd00:ec2::254]/v1"), Err)

    def test_ipv6_transition_formats_cannot_smuggle_an_ipv4_target(self):
        for addr in ("64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "2001:0:4136:e378:8000:63bf:5601:5601",
                     "::169.254.169.254", "64:ff9b::7f00:1", "2002:7f00:1::1"):
            for allow in (True, False):
                self.assertIsInstance(check_ip_allowed(ipaddress.ip_address(addr), allow), Err, f"{addr} {allow}")

    def test_strict_mode_requires_a_global_address(self):
        for addr in ("100.64.0.1", "10.0.0.1", "192.168.1.1", "127.0.0.1", "::1", "fc00::1", "198.18.0.1", "192.0.2.1"):
            self.assertIsInstance(check_ip_allowed(ipaddress.ip_address(addr), False), Err, addr)
        self.assertIsInstance(check_ip_allowed(ipaddress.ip_address("1.1.1.1"), False), Ok)
        self.assertIsInstance(check_ip_allowed(ipaddress.ip_address("10.0.0.1"), True), Ok)

    def test_malformed_urls(self):
        for url in ("http://exa mple.com/v1", "http://example.com\\@evil/v1", "http://example.com/v1?x=1",
                    "http://example.com/v1#frag", "http://example.com:0/v1", "http://example.com:99999/v1",
                    "http://exa\tmple.com/v1", "http://ⓔxample.com/v1", "http://[fe80::1%25eth0]/v1",
                    "http://a..b/v1", "http://127.1/v1", "//example.com/v1", "http:///v1", 7, None, "http://x\x00/v1"):
            self.assertIsInstance(validate_llm_endpoint_url(url), Err, repr(url))
        with self.assertRaises(ValueError):
            make_openai_compatible_reasoner("http://169.254.169.254/v1", "k", "m")

    def test_reasoner_connects_to_the_vetted_address_and_ignores_proxies(self):
        reason = make_openai_compatible_reasoner(f"http://127.0.0.1:{self.port}/v1", "key", "model", timeout_sec=5)
        dead_proxy = "http://127.0.0.1:1"
        with mock.patch.dict(os.environ, {"HTTP_PROXY": dead_proxy, "http_proxy": dead_proxy, "ALL_PROXY": dead_proxy}):
            res = reason("prompt", [])
        self.assertEqual(res, Ok(FinalAnswer("hi")))
        self.assertEqual(_Handler.seen, [("/v1/chat/completions", f"127.0.0.1:{self.port}")])

    def test_host_name_is_resolved_once_and_the_connection_is_pinned(self):
        """DNS rebinding: a second lookup (which could answer 169.254.169.254) never happens."""
        lookups = []
        real = socket.getaddrinfo

        def fake(host, port, *a, **kw):
            if host == "llm.test":
                lookups.append(host)
                answer = "127.0.0.1" if len(lookups) == 1 else "169.254.169.254"
                return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (answer, port))]
            return real(host, port, *a, **kw)

        reason = make_openai_compatible_reasoner(f"http://llm.test:{self.port}/v1", "key", "model", timeout_sec=5)
        with mock.patch("socket.getaddrinfo", side_effect=fake):
            res = reason("prompt", [])
        self.assertEqual(res, Ok(FinalAnswer("hi")))
        self.assertEqual(lookups, ["llm.test"])
        self.assertEqual(_Handler.seen, [("/v1/chat/completions", f"llm.test:{self.port}")])

    def test_any_dangerous_dns_answer_poisons_the_name(self):
        def fake(host, port, *a, **kw):
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))
                    for ip in ("93.184.216.34", "169.254.169.254")]
        reason = make_openai_compatible_reasoner("http://llm.test/v1", "key", "model", timeout_sec=5)
        with mock.patch("socket.getaddrinfo", side_effect=fake):
            res = reason("prompt", [])
        self.assertIsInstance(res, Err)
        self.assertIn("BlockedDangerousIpRange", res.error)
        self.assertEqual(_Handler.seen, [])

    def test_redirects_are_never_followed(self):
        _Handler.mode = "redirect"
        reason = make_openai_compatible_reasoner(f"http://127.0.0.1:{self.port}/v1", "key", "model", timeout_sec=5)
        res = reason("prompt", [])
        self.assertIsInstance(res, Err)
        self.assertIn("SsrfProtectionRedirectBlocked", res.error)
        self.assertEqual(len(_Handler.seen), 1)


if __name__ == "__main__":
    unittest.main()
