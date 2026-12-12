import http.server
import ipaddress
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import vectocheck_runtime.agent_harness as ah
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
from vectocheck_runtime.lang.host import action_to_air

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


def _symlink_or_skip(case: unittest.TestCase, src: Path, dst: Path) -> None:
    """Create symlink or skip on unprivileged Windows (WinError 1314)."""
    if not hasattr(os, "symlink"):
        case.skipTest("os.symlink unavailable on this OS")
    try:
        os.symlink(src, dst)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            case.skipTest("Windows symlink creation requires SeCreateSymbolicLinkPrivilege / Developer Mode (WinError 1314)")
        raise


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
            _symlink_or_skip(self, outside, dangling)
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
        _symlink_or_skip(self, self.path, anchor)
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
        _symlink_or_skip(self, target, self.path)
        with self.assertRaises(RuntimeError):
            HashChainedAuditLog(self.path)


class TestVaultRobustness(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "mkfifo"), "os.mkfifo is POSIX-only")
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
        if type(self).mode == "trickle":
            body = json.dumps({"choices": [{"message": {"content": json.dumps({"type": "final", "answer": "hi"})}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            for idx in range(0, len(body), 2):
                try:
                    self.wfile.write(body[idx:idx + 2])
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.05)
            return
        if type(self).mode == "bad_args":
            payload = getattr(type(self), "bad_action", {"type": "tool", "tool_name": "kb.list", "arguments": "oops"})
            body = json.dumps({"choices": [{"message": {"content": json.dumps(payload)}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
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

    def test_rfc2765_rfc8215_this_network_and_broadcast_blocked(self):
        # RFC 2765 IPv4-translated (::ffff:0:0:0/96), RFC 8215 local NAT64 (64:ff9b:1::/48),
        # 0.0.0.0/8, and 255.255.255.255 must all be blocked even when allow_private_localhost=True.
        for addr in (
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:7f00:1",
            "::ffff:0:0808:0808",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1::7f00:1",
            "64:ff9b:1::1",
            "0.0.0.1",
            "0.255.255.254",
            "::ffff:0.1.2.3",
            "255.255.255.255",
            "::ffff:255.255.255.255",
        ):
            for allow in (True, False):
                self.assertIsInstance(check_ip_allowed(ipaddress.ip_address(addr), allow), Err, f"{addr} {allow}")
        for evil_url in (
            "http://[::ffff:0:a9fe:a9fe]/v1",
            "http://[::ffff:0:7f00:1]/v1",
            "http://[64:ff9b:1::a9fe:a9fe]/v1",
            "http://0.1.2.3/v1",
            "http://255.255.255.255/v1",
        ):
            self.assertIsInstance(validate_llm_endpoint_url(evil_url, allow_private_localhost=True), Err, evil_url)
            self.assertIsInstance(validate_llm_endpoint_url(evil_url, allow_private_localhost=False), Err, evil_url)

    def test_pre_dns_metadata_domain_subdomains_localhost_and_dns_scope_id(self):
        for meta in ("http://metadata.google.internal/v1", "http://METADATA.GOOGLE.INTERNAL./v1", "http://sub.metadata.google.internal/v1"):
            for allow in (True, False):
                res = validate_llm_endpoint_url(meta, allow_private_localhost=allow, resolve_dns=False)
                self.assertIsInstance(res, Err, f"{meta} {allow}")

        for loc in ("http://app.localhost/v1", "http://a.b.localhost./v1", "http://localhost.localdomain/v1"):
            self.assertIsInstance(validate_llm_endpoint_url(loc, allow_private_localhost=True, resolve_dns=False), Ok, loc)
            self.assertIsInstance(validate_llm_endpoint_url(loc, allow_private_localhost=False, resolve_dns=False), Err, loc)

        # DNS-resolved IPv6 scope_id (both textual %zone and sockaddr sin6_scope_id) must be refused.
        for sockaddr in (("2001:4860:4860::8888%eth0", 443, 0, 0), ("2001:4860:4860::8888", 443, 0, 3)):
            with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]):
                res = validate_llm_endpoint_url("https://scoped.example/v1", allow_private_localhost=True, resolve_dns=True)
                self.assertEqual(res, Err("Ipv6ZoneIdForbidden"))

    def test_dual_stack_addresses_loop_falls_back_to_reachable_ipv4(self):
        real_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host, port, *a, **kw):
            if host == "dual.test":
                return [
                    (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("::1", port, 0, 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port)),
                ]
            return real_getaddrinfo(host, port, *a, **kw)

        real_connect = ah._PinnedHTTPConnection.connect

        def fake_connect(conn_self):
            if conn_self._pinned_ip == "::1":
                raise ConnectionRefusedError("IPv6 listener absent")
            return real_connect(conn_self)

        reason = make_openai_compatible_reasoner(f"http://dual.test:{self.port}/v1", "key", "model", timeout_sec=5)
        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), mock.patch.object(ah._PinnedHTTPConnection, "connect", fake_connect):
            res = reason("prompt", [])
        self.assertEqual(res, Ok(FinalAnswer("hi")))
        self.assertEqual(_Handler.seen, [("/v1/chat/completions", f"dual.test:{self.port}")])

        # Real localhost resolution also succeeds against our IPv4-only server even when ::1 resolves first.
        _Handler.seen = []
        local_reason = make_openai_compatible_reasoner(f"http://localhost:{self.port}/v1", "key", "model", timeout_sec=5)
        self.assertEqual(local_reason("prompt", []), Ok(FinalAnswer("hi")))
        self.assertEqual(_Handler.seen, [("/v1/chat/completions", f"localhost:{self.port}")])

    def test_wall_clock_read_deadline_cuts_off_trickle_response(self):
        _Handler.mode = "trickle"
        reason = make_openai_compatible_reasoner(f"http://127.0.0.1:{self.port}/v1", "key", "model", timeout_sec=0.25)
        t0 = time.monotonic()
        res = reason("prompt", [])
        elapsed = time.monotonic() - t0
        self.assertIsInstance(res, Err)
        self.assertEqual(res.error, "ModelResponseTimeout")
        self.assertLess(elapsed, 2.0)

    def test_strict_mode_refuses_plaintext_http_with_api_key(self):
        with self.assertRaises(ValueError):
            make_openai_compatible_reasoner("http://api.example.com/v1", "sk-secret", "model", allow_private_localhost=False)
        # Strict mode with HTTPS or without an api_key is allowed at construction time;
        # default mode (allow_private_localhost=True) allows http:// with an api_key for local servers.
        make_openai_compatible_reasoner("https://api.example.com/v1", "sk-secret", "model", allow_private_localhost=False)
        make_openai_compatible_reasoner("http://api.example.com/v1", "", "model", allow_private_localhost=False)
        make_openai_compatible_reasoner("http://127.0.0.1:11434/v1", "sk-local", "model", allow_private_localhost=True)

    def test_reasoner_fails_closed_on_non_dict_or_non_str_arguments(self):
        _Handler.mode = "bad_args"
        reason = make_openai_compatible_reasoner(f"http://127.0.0.1:{self.port}/v1", "key", "model", timeout_sec=5)
        for bad_action in (
            {"type": "tool", "tool_name": "kb.list", "arguments": "oops"},
            {"type": "tool", "tool_name": "kb.list", "arguments": ["a"]},
            {"type": "tool", "tool_name": "kb.list"},
            {"type": "tool", "tool_name": "kb.write", "arguments": {"title": "x", "body": 123}},
            {"type": "tool", "tool_name": "kb.write", "arguments": {"title": "x", "body": None}},
            ["not", "a", "dict"],
        ):
            _Handler.bad_action = bad_action
            res = reason("prompt", [])
            self.assertEqual(res, Err("MalformedModelActionSchema"), repr(bad_action))


class TestAuditHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_concurrent_appends_are_serialized_and_valid(self):
        log = HashChainedAuditLog(self.path, hmac_key=KEY)
        errors: list[str] = []

        def worker(tid: int) -> None:
            for j in range(15):
                r = log.append({"event": "W", "tid": tid, "j": j})
                if isinstance(r, Err):
                    errors.append(r.error)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(log.head()[0], 60)
        self.assertTrue(log.verify_integrity())
        reloaded = HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY)
        self.assertIsInstance(reloaded, Ok)
        self.assertEqual(len(reloaded.value), 60)

    def test_partial_os_write_loops_until_all_bytes_written(self):
        real_write = os.write

        def short_write(fd: int, data) -> int:
            return real_write(fd, bytes(data)[:5])

        log = HashChainedAuditLog(self.path, hmac_key=KEY)
        with mock.patch("os.write", side_effect=short_write):
            res = log.append({"event": "Partial", "payload": "x" * 200})
        self.assertIsInstance(res, Ok)
        loaded = HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY)
        self.assertIsInstance(loaded, Ok)
        self.assertEqual(loaded.value[0]["payload"], "x" * 200)

    def test_staged_updates_and_anchor_off_by_one_vs_multi_lag(self):
        # Initial event (seq=0) anchor failure: in-memory state does NOT commit,
        # and restart recovers the 1-event-ahead record using initial count=0 anchor.
        log = HashChainedAuditLog(self.path, hmac_key=KEY)
        self.assertFalse(log.unanchored_tail)
        self.assertIsNone(log.recovered_unanchored_seq)
        with mock.patch.object(log, "_write_anchor", return_value=Err("AuditAnchorIOError: disk full")):
            res = log.append({"event": "First"})
        self.assertIsInstance(res, Err)
        self.assertTrue(log.unanchored_tail)
        self.assertEqual(log.head(), (0, "0" * 64))
        self.assertEqual(log.events(), [])
        # Further appends on the desynchronized instance refuse to drift multi-record lag.
        self.assertEqual(log.append({"event": "Second"}), Err("AuditLogAnchorOutOfSync"))

        # Verification accepts exact off-by-1 recovery and restart syncs the anchor.
        recovered = HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY)
        self.assertIsInstance(recovered, Ok)
        self.assertEqual(len(recovered.value), 1)
        reopened = HashChainedAuditLog(self.path, hmac_key=KEY)
        self.assertFalse(reopened.unanchored_tail)
        self.assertEqual(reopened.recovered_unanchored_seq, 0)
        self.assertEqual(reopened.head()[0], 1)

        # Normal reopen when anchor already matches reports no unanchored tail recovery.
        reopened_clean = HashChainedAuditLog(self.path, hmac_key=KEY)
        self.assertIsNone(reopened_clean.recovered_unanchored_seq)

        # Deferred anchor sync keeps .head on disk untouched and blocks appends until sync_unanchored_tail().
        anchor_path = self.path.with_name(self.path.name + ".head")
        saved_anchor_before = anchor_path.read_bytes()
        with mock.patch.object(reopened_clean, "_write_anchor", return_value=Err("AuditAnchorIOError: disk full")):
            self.assertIsInstance(reopened_clean.append({"event": "DeferredEvent"}), Err)
        self.assertEqual(anchor_path.read_bytes(), saved_anchor_before)
        deferred = HashChainedAuditLog(self.path, hmac_key=KEY, defer_anchor_sync=True)
        self.assertTrue(deferred.unanchored_tail)
        self.assertEqual(deferred.recovered_unanchored_seq, 1)
        self.assertEqual(anchor_path.read_bytes(), saved_anchor_before)
        self.assertEqual(deferred.append({"event": "WhileDeferred"}), Err("AuditLogAnchorOutOfSync"))
        self.assertIsInstance(deferred.sync_unanchored_tail(), Ok)
        self.assertFalse(deferred.unanchored_tail)
        self.assertIsInstance(deferred.append({"event": "AfterDeferredSync"}), Ok)
        # Re-open cleanly once synced; restore single-event state for multi-lag check below.
        reopened = HashChainedAuditLog(self.path, hmac_key=KEY)
        saved_anchor = anchor_path.read_text(encoding="utf-8")
        self.assertIsInstance(reopened.append({"event": "Two"}), Ok)
        self.assertIsInstance(reopened.append({"event": "Three"}), Ok)
        anchor_path.write_text(saved_anchor, encoding="utf-8")
        self.assertEqual(
            HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY),
            Err("AuditLogTruncatedOrRolledBack"),
        )

    def test_uncertain_write_fsync_and_partial_write_lock_out_appends(self):
        # 1. os.fsync failure after _write_all leaves an unanchored tail, sets write_uncertain,
        #    and locks out both future appends and live sync_unanchored_tail().
        log = HashChainedAuditLog(self.path, hmac_key=KEY)
        self.assertFalse(log.write_uncertain)
        self.assertFalse(log.audit_write_uncertain)
        real_fsync = os.fsync
        with mock.patch("vectocheck_runtime.agent_harness.os.fsync", side_effect=OSError("simulated fsync EIO")):
            res = log.append({"event": "UncertainFsync"})
        self.assertIsInstance(res, Err)
        self.assertTrue(res.error.startswith("AuditPersistenceUncertainIOError:"), res)
        self.assertTrue(log.write_uncertain)
        self.assertTrue(log.audit_write_uncertain)
        self.assertFalse(log.unanchored_tail)
        self.assertEqual(log.append({"event": "BlockedAfterUncertain"}), Err("AuditLogWriteUncertain"))
        self.assertEqual(log.sync_unanchored_tail(), Err("AuditLogWriteUncertain"))

        # Restart with defer_anchor_sync sees the 1-ahead unanchored event cleanly.
        deferred = HashChainedAuditLog(self.path, hmac_key=KEY, defer_anchor_sync=True)
        self.assertTrue(deferred.unanchored_tail)
        self.assertTrue(deferred.audit_write_uncertain)
        self.assertEqual(deferred.recovered_unanchored_seq, 0)
        self.assertIsInstance(deferred.sync_unanchored_tail(), Ok)
        self.assertFalse(deferred.audit_write_uncertain)

        # 2. Partial os.write followed by OSError locks out appends and leaves truncated JSONL that fails startup.
        partial_path = Path(self.tmp.name) / "partial_audit.jsonl"
        log_p = HashChainedAuditLog(partial_path, hmac_key=KEY)
        real_write = os.write

        def write_partial_then_fail(fd: int, data) -> int:
            n = real_write(fd, bytes(data)[:8])
            if n < len(data):
                raise OSError("simulated mid-write EIO")
            return n

        with mock.patch("vectocheck_runtime.agent_harness.os.write", side_effect=write_partial_then_fail):
            res_p = log_p.append({"event": "PartialBoom", "x": "1234567890"})
        self.assertIsInstance(res_p, Err)
        self.assertTrue(res_p.error.startswith("AuditPersistenceUncertainIOError:"), res_p)
        self.assertTrue(log_p.write_uncertain)
        self.assertTrue(log_p.audit_write_uncertain)
        self.assertEqual(log_p.append({"event": "BlockedAfterPartial"}), Err("AuditLogWriteUncertain"))
        loaded_p = HashChainedAuditLog.verify_and_load_jsonl(partial_path, hmac_key=KEY)
        self.assertIsInstance(loaded_p, Err)
        self.assertTrue(loaded_p.error.startswith("AuditParseError:"), loaded_p)
        with self.assertRaises(RuntimeError):
            HashChainedAuditLog(partial_path, hmac_key=KEY)
        self.assertIsNotNone(real_fsync)

    def test_deep_copy_prevents_post_append_mutation(self):
        log = HashChainedAuditLog(self.path, hmac_key=KEY)
        nested = {"event": "Mut", "items": ["a", {"k": "v"}]}
        self.assertIsInstance(log.append(nested), Ok)
        nested["items"].append("evil")
        nested["items"][1]["k"] = "tampered"
        exported = log.events()
        exported[0]["items"].append("also_evil")
        self.assertTrue(log.verify_integrity())
        self.assertEqual(log.events()[0]["items"], ["a", {"k": "v"}])

    def test_empty_log_external_anchor_blank_lines_key_and_file_checks(self):
        log = HashChainedAuditLog(self.path, hmac_key=KEY)
        self.path.write_text("", encoding="utf-8")
        self.assertEqual(
            HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY, expected_count=0, expected_head="0" * 64),
            Ok([]),
        )
        self.assertEqual(
            HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY, expected_count=0, expected_head="a" * 64),
            Err("AuditExternalAnchorMismatch"),
        )

        # Invalid hmac_key in verify_and_load_jsonl returns Err.
        self.assertIsInstance(HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=b"short"), Err)
        self.assertIsInstance(HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key="not-bytes"), Err)  # type: ignore[arg-type]

        # Blank lines in JSONL must be rejected.
        self.assertIsInstance(log.append({"event": "One"}), Ok)
        content = self.path.read_text(encoding="utf-8")
        self.path.write_text(content + "\n", encoding="utf-8")
        self.assertEqual(HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY), Err("AuditParseError: blank line"))
        self.path.write_text(content, encoding="utf-8")

        # S_ISREG and size cap checks on anchor and log files.
        anchor_path = self.path.with_name(self.path.name + ".head")
        with mock.patch.object(ah, "MAX_ANCHOR_BYTES", 10):
            self.assertEqual(HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY), Err("AuditAnchorTooLarge"))
        with mock.patch.object(ah, "MAX_AUDIT_BYTES", 10):
            self.assertEqual(HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY), Err("AuditLogTooLarge"))

        dir_log = Path(self.tmp.name) / "dir_as_log.jsonl"
        dir_log.mkdir()
        self.assertEqual(HashChainedAuditLog.verify_and_load_jsonl(dir_log), Err("AuditLogNotRegularFile"))
        anchor_path.unlink()
        anchor_path.mkdir()
        self.assertEqual(HashChainedAuditLog.verify_and_load_jsonl(self.path, hmac_key=KEY), Err("AuditAnchorNotRegularFile"))


class TestVaultAndHostHardening(unittest.TestCase):
    def test_windows_reserved_device_names_rejected_by_sanitize_slug(self):
        for bad in ("CON", "con", "Prn", "AUX", "nul", "COM1", "com9", "LPT1", "lpt9", "CON.md", "nul.md"):
            res = LocalKnowledgeBase.sanitize_slug(bad)
            self.assertIsInstance(res, Err, bad)
            self.assertIn("ReservedDeviceSlugForbidden", res.error)
        self.assertEqual(LocalKnowledgeBase.sanitize_slug("console"), Ok("console"))
        self.assertEqual(LocalKnowledgeBase.sanitize_slug("nul_note"), Ok("nul_note"))

    def test_case_insensitive_collision_reindexes_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            self.assertIsInstance(kb.write_note("Roadmap", "alpha_only"), Ok)
            self.assertIsInstance(kb.write_note("roadmap", "beta_only"), Ok)
            if kb._case_insensitive:
                self.assertEqual(kb.search("alpha_only", 5), Ok([]))
                hits = kb.search("beta_only", 5).value
                self.assertEqual(len(hits), 1)
                self.assertEqual(kb.list_notes().value, [hits[0].split(":", 1)[0]])
            else:
                # On case-sensitive FS, simulate collision handling cleanly.
                self.assertEqual(len(kb.list_notes().value), 2)

    def test_list_notes_filters_directories_and_caps_at_max_list_len(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            (Path(tmp) / "dir_note.md").mkdir()
            for i in range(1030):
                (Path(tmp) / f"note_{i:04d}.md").write_text("x", encoding="utf-8")
            listed = kb.list_notes()
            self.assertIsInstance(listed, Ok)
            self.assertNotIn("dir_note", listed.value)
            self.assertEqual(len(listed.value), 1024)
            # Works end-to-end inside ContractHarness without HostContractViolation.
            caps = dummy_caps(
                llm_reason=lambda p, t: Ok(InvokeTool(ToolCall("kb.list", {}))) if "kb.list ->" not in p else Ok(FinalAnswer("done")),
                kb_list=kb.list_notes,
            )
            res = run_verified_episode(HarnessState(goal="list", step=0, max_steps=3, allowed_tools=("kb.list",)), caps, CONTRACT)
            self.assertIsInstance(res, Ok)

    def test_read_and_write_loops_handle_partial_io_and_reject_hardlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            real_write = os.write
            real_read = os.read
            with mock.patch("os.write", side_effect=lambda fd, d: real_write(fd, bytes(d)[:4])):
                self.assertIsInstance(kb.write_note("chunked", "hello " * 30), Ok)
            with mock.patch("os.read", side_effect=lambda fd, n: real_read(fd, min(n, 7))):
                self.assertEqual(kb.read_note("chunked"), Ok("hello " * 30))

            outside = Path(tmp) / "outside_hard.txt"
            outside.write_text("secret", encoding="utf-8")
            hard = Path(tmp) / "hardlinked.md"
            try:
                os.link(outside, hard)
            except OSError as exc:
                self.skipTest(f"os.link unsupported: {exc}")
            self.assertEqual(kb.read_note("hardlinked"), Err("HardlinkBlocked"))
            self.assertIsInstance(kb.write_note("hardlinked", "overwrite"), Err)
            self.assertNotIn("hardlinked", kb.list_notes().value)

    def test_sqlite_wal_shm_symlinks_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            wal_path = Path(f"{kb.db_path}-wal")
            real_is_symlink = Path.is_symlink

            def fake_is_symlink(p: Path) -> bool:
                if p == wal_path:
                    return True
                return real_is_symlink(p)

            with mock.patch.object(Path, "is_symlink", fake_is_symlink):
                self.assertIsInstance(kb.search("anything", 5), Err)
                self.assertIsInstance(kb.write_note("n", "body"), Err)

    def test_unicode_fts5_bm25_ordering_and_snippet_offsets(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = LocalKnowledgeBase(tmp)
            self.assertIsInstance(kb.write_note("low", "café appears once here"), Ok)
            self.assertIsInstance(kb.write_note("high", "café café café repeated match"), Ok)
            self.assertIsInstance(kb.write_note("cyr", "привет мир 東京"), Ok)
            self.assertIsInstance(kb.write_note("turkish_i", ("İ" * 200) + " NEEDLE_HERE tail"), Ok)

            res = kb.search("cafe\u0301", 5)  # NFD -> normalized to NFC café
            self.assertIsInstance(res, Ok)
            self.assertEqual([h.split(":", 1)[0] for h in res.value], ["high", "low"])

            self.assertEqual([h.split(":", 1)[0] for h in kb.search("привет", 5).value], ["cyr"])
            self.assertEqual([h.split(":", 1)[0] for h in kb.search("東京", 5).value], ["cyr"])

            hits = kb.search("needle_here", 5).value
            self.assertEqual(len(hits), 1)
            self.assertIn("NEEDLE_HERE", hits[0])

    def test_host_initial_state_refinements_and_done_checked_before_loop(self):
        for bad_state in (
            HarnessState(goal="x", step=0, max_steps=0),
            HarnessState(goal="x", step=0, max_steps=21),
            HarnessState(goal="x", step=0, max_steps=True),
            HarnessState(goal="x", step=-1, max_steps=5),
            HarnessState(goal="x", step=False, max_steps=5),
            HarnessState(goal="", step=0, max_steps=5),
            HarnessState(goal="x", step=0, max_steps=5, done=True),
            HarnessState(goal="x", step=0, max_steps=5, allowed_tools=("kb.search", 7)),
            HarnessState(goal="x", step=0, max_steps=5, context_chunks=None),
        ):
            called = []
            audited = []
            caps = dummy_caps(
                llm_reason=lambda p, t: called.append("llm") or Ok(FinalAnswer("ok")),
                audit_log=lambda e: audited.append(e) or Ok(None),
            )
            res = run_verified_episode(bad_state, caps, CONTRACT)
            self.assertIsInstance(res, Err, repr(bad_state))
            self.assertEqual(called, [], repr(bad_state))
            self.assertEqual([e["event"] for e in audited], ["StepFailed"], repr(bad_state))

    def test_host_strict_list_bindings_and_action_to_air(self):
        # Returning "oops" from kb.list / kb.search must trigger HostContractViolation, not ('o', 'o', 'p', 's').
        st = HarnessState(goal="x", step=0, max_steps=3, allowed_tools=("kb.list", "kb.search"))
        for bad_val in ("oops", {"a": 1}, 42):
            res_list = execute_step(
                st,
                dummy_caps(llm_reason=lambda p, t: Ok(InvokeTool(ToolCall("kb.list", {}))), kb_list=lambda: Ok(bad_val)),
                CONTRACT,
            )
            self.assertIsInstance(res_list, Err, repr(bad_val))
            self.assertIn("HostContractViolation", res_list.error)

            res_search = execute_step(
                st,
                dummy_caps(llm_reason=lambda p, t: Ok(InvokeTool(ToolCall("kb.search", {"query": "x"}))), kb_search=lambda q, k: Ok(bad_val)),
                CONTRACT,
            )
            self.assertIsInstance(res_search, Err, repr(bad_val))
            self.assertIn("HostContractViolation", res_search.error)

        # action_to_air must reject non-dict arguments / non-str values instead of coercing.
        for bad_action in (
            InvokeTool(ToolCall("kb.list", None)),  # type: ignore[arg-type]
            InvokeTool(ToolCall("kb.list", "oops")),  # type: ignore[arg-type]
            InvokeTool(ToolCall("kb.write", {"title": "a", "body": 123})),  # type: ignore[dict-item]
            InvokeTool(ToolCall("kb.write", {1: "a"})),  # type: ignore[dict-item]
            InvokeTool(None),  # type: ignore[arg-type]
            FinalAnswer(123),  # type: ignore[arg-type]
        ):
            with self.assertRaises(TypeError):
                action_to_air(bad_action)
            res = execute_step(st, dummy_caps(llm_reason=lambda p, t, a=bad_action: Ok(a)), CONTRACT)
            self.assertIsInstance(res, Err)

    def test_contract_harness_validates_harness_state_fields(self):
        bad_contracts = [
            # Missing done field
            'module m version "1"\ntype HarnessState = Record { goal: String, step: Int32, max_steps: Int32, context_chunks: List[String], allowed_tools: List[String] }\n'
            "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n effects []\n{ return Ok(state) }\n",
            # Wrong field type (step: String)
            'module m version "1"\ntype HarnessState = Record { goal: String, step: String, max_steps: Int32, context_chunks: List[String], allowed_tools: List[String], done: Bool }\n'
            "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n effects []\n{ return Ok(state) }\n",
            # Extra field
            'module m version "1"\ntype HarnessState = Record { goal: String, step: Int32, max_steps: Int32, context_chunks: List[String], allowed_tools: List[String], done: Bool, extra: Int32 }\n'
            "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n effects []\n{ return Ok(state) }\n",
            # Wrong return error type (Result[HarnessState, Int32] instead of String)
            'module m version "1"\ntype HarnessState = Record { goal: String, step: Int32, max_steps: Int32, context_chunks: List[String], allowed_tools: List[String], done: Bool }\n'
            "fn execute_step(state: HarnessState) -> Result[HarnessState, Int32]\n effects []\n{ return Ok(state) }\n",
            # Non-record HarnessState (refinement and union)
            'module m version "1"\ntype HarnessState = Int32 where self >= 0\n'
            "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n effects []\n{ return Ok(state) }\n",
            'module m version "1"\ntype HarnessState = Union { S(Int32) }\n'
            "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n effects []\n{ return Ok(state) }\n",
            # Wrong List element type (List[Int32] instead of List[String])
            'module m version "1"\ntype HarnessState = Record { goal: String, step: Int32, max_steps: Int32, context_chunks: List[String], allowed_tools: List[Int32], done: Bool }\n'
            "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n effects []\n{ return Ok(state) }\n",
        ]
        for src in bad_contracts:
            with self.assertRaises(ValueError):
                ContractHarness(src, dummy_caps())
            res = execute_step(HarnessState(goal="g", step=0, max_steps=2), dummy_caps(), src)
            self.assertIsInstance(res, Err)
            self.assertIn("ContractRejected", res.error)


if __name__ == "__main__":
    unittest.main()
