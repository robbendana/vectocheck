"""The hosted connector (vectocheck.hosted, api/tools.py): stateless, text-only, no sign-in, capped."""
import ast
import importlib.util
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from vectocheck import hosted
from vectocheck.mcp_server import TOOLS as LOCAL_TOOLS
from _helpers import EXAMPLE, FORGE

REPO = FORGE.parents[1]
REVIEW = FORGE / "examples" / "tool_review"


def texts(folder: Path = EXAMPLE) -> dict:
    return {"contract": (folder / "app.air").read_text(), "manifest": (folder / "vectocheck.json").read_text(),
            "examples": (folder / "examples.json").read_text()}


def call(name, **args):
    r = hosted.server().handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": name, "arguments": args}})
    return r["result"]


def text_of(res) -> str:
    return res["content"][0]["text"]


class TestHostedTools(unittest.TestCase):
    def test_only_pure_tools_are_offered(self):
        self.assertEqual(set(hosted.TOOLS), {"vectocheck_triage", "vectocheck_scan", "vectocheck_guide", "vectocheck_verify", "vectocheck_explain",
                                             "vectocheck_test", "vectocheck_mutate", "vectocheck_corpus", "vectocheck_confirm",
                                             "vectocheck_export_tests", "vectocheck_report", "vectocheck_adapters"})
        for bad in ("vectocheck_run", "vectocheck_audit", "vectocheck_conform", "vectocheck_save", "vectocheck_doctor"):
            self.assertIn(bad, LOCAL_TOOLS)
            self.assertNotIn(bad, hosted.TOOLS)
        for name, (_, schema, _, ann) in hosted.TOOLS.items():
            self.assertNotIn("project", schema.get("properties", {}), name)
            self.assertNotIn("file", schema.get("properties", {}), name)
            self.assertTrue(ann.get("readOnlyHint"), name)
        s = hosted.server()
        init = s.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("no folders", init["result"]["instructions"])
        listed = s.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        self.assertEqual({t["name"] for t in listed}, set(hosted.TOOLS))

    def test_guide_says_pass_text(self):
        t = text_of(call("vectocheck_guide", intent="split a tip"))
        self.assertIn("no folders", t)
        self.assertIn("split a tip", t)

    def test_verify_explain_test_mutate_on_text(self):
        r = call("vectocheck_verify", **texts())
        self.assertNotIn("isError", r)
        self.assertTrue(r["structuredContent"]["verified"], text_of(r))
        only = call("vectocheck_verify", contract=texts()["contract"])
        self.assertTrue(only["structuredContent"]["verified"], text_of(only))
        self.assertIn("Only the contract", only["structuredContent"]["note"])
        self.assertTrue(call("vectocheck_explain", **texts())["structuredContent"]["verified"])
        t = call("vectocheck_test", **texts())
        self.assertIn("examples pass", text_of(t))
        m = call("vectocheck_mutate", **texts(REVIEW))
        self.assertNotIn("isError", m, text_of(m))

    def test_nothing_reveals_the_scratch_folder(self):
        broken = dict(texts(), examples=json.dumps([{"name": "x", "entry": "nope", "args": [], "expect": {"ok": 1}}]))
        for name in ("vectocheck_test", "vectocheck_mutate", "vectocheck_export_tests"):
            r = call(name, **broken, language="json")
            self.assertNotIn("vectocheck-hosted-", json.dumps(r), name)
            self.assertNotIn("/tmp", json.dumps(r), name)

    def test_project_paths_are_refused(self):
        for name in ("vectocheck_verify", "vectocheck_explain", "vectocheck_test", "vectocheck_report"):
            r = call(name, project=str(EXAMPLE), **texts())
            self.assertTrue(r.get("isError"), name)
        r = call("vectocheck_corpus", **texts(REVIEW), entry="review", arg="name", file="../../README.md")
        self.assertTrue(r["isError"])

    def test_export_returns_files_instead_of_writing(self):
        r = call("vectocheck_export_tests", **texts(), language="python")
        self.assertNotIn("isError", r, text_of(r))
        d = r["structuredContent"]
        self.assertTrue(d["generated"] and d["glue"])
        for body in list(d["generated"].values()) + list(d["glue"].values()):
            self.assertNotIn("vectocheck-hosted-", body)
        self.assertTrue(call("vectocheck_export_tests", **texts(), language="cobol")["isError"])

    def test_report_is_a_link_and_is_not_stored(self):
        r = call("vectocheck_report", model="m", host="claude.ai", task="t", summary="s", tried=["verify"])
        self.assertNotIn("isError", r, text_of(r))
        self.assertFalse(r["structuredContent"]["filed"])
        self.assertTrue(r["structuredContent"]["issue_link"].startswith("https://github.com/"))
        self.assertNotIn("saved_to", r["structuredContent"])
        fi = r["structuredContent"]["file_it"]  # the calling AI files it with its own GitHub access
        self.assertEqual((fi["repo"], fi["labels"]), ("robbendana/vectocheck", ["field-report"]))
        self.assertIn("gh issue create", text_of(r))

    def test_size_and_work_caps(self):
        big = dict(texts(), contract="x" * (hosted.MAX_TEXT + 1))
        self.assertIn("too large", text_of(call("vectocheck_verify", **big)))
        table = [{"table": "many", "entry": "submit_expense", "says": "row {amount}", "expect": {"ok": None},
                  "columns": ["amount"], "rows": [[i] for i in range(hosted.MAX_CASES + 1)]}]
        many = dict(texts(), examples=json.dumps(table))
        r = call("vectocheck_test", **many)
        self.assertTrue(r["isError"])
        self.assertIn(str(hosted.MAX_CASES), text_of(r))
        r = call("vectocheck_corpus", **texts(REVIEW), entry="review", arg="name",
                 values=["x"] * (hosted.MAX_CORPUS + 1))
        self.assertTrue(r["isError"])

    def test_internal_errors_have_no_stack_trace(self):
        r = call("vectocheck_verify", contract="fn f(" * 5000)
        self.assertNotIn("Traceback", json.dumps(r))

    def test_rate_limit(self):
        now = [0.0]
        rl = hosted.RateLimit(per_caller=3, total=5, clock=lambda: now[0])
        self.assertEqual([rl.allow("a") for _ in range(4)], [True, True, True, False])
        self.assertEqual([rl.allow("b") for _ in range(3)], [True, True, False])  # instance total is 5
        now[0] = 61.0
        self.assertTrue(rl.allow("a"))
        # Batch cost accounting & expired caller eviction (>10,000 old callers pruned cleanly)
        rl_ev = hosted.RateLimit(per_caller=5, total=20000, clock=lambda: now[0])
        for i in range(10_005):
            rl_ev.allow(f"old-{i}")
        now[0] += 61.0
        self.assertTrue(rl_ev.allow("fresh", cost=3))
        self.assertEqual(len(rl_ev._calls), 1)
        self.assertFalse(rl_ev.allow("fresh", cost=3))  # 3 + 3 > 5

    def test_hosted_hardening_scrub_caps_stdout_and_export_sync(self):
        # MAX_TEXT on triage files and scan code/files
        r = call("vectocheck_triage", change="ok", files=["a" * (hosted.MAX_TEXT + 1)])
        self.assertTrue(r["isError"])
        r = call("vectocheck_scan", code="x" * (hosted.MAX_TEXT + 1))
        self.assertTrue(r["isError"])
        r = call("vectocheck_scan", files=[{"path": "a.py", "text": "x" * (hosted.MAX_TEXT + 1)}])
        self.assertTrue(r["isError"])

        # _scrub strips POSIX and Windows/POSIX-escaped scratch paths inside nested structures
        root = Path(r"C:\Temp\vectocheck-hosted-abc123")
        dirty = {
            "msg": f"failed at {root}\\app.air and {root.as_posix()}/examples.json",
            "nested": [{"err": str(root)}],
        }
        cleaned = hosted._scrub(dirty, root)
        dumped = json.dumps(cleaned)
        self.assertNotIn("vectocheck-hosted-abc123", dumped)
        self.assertIn("app.air", cleaned["msg"])

        # Thread-safe stdout capture under concurrent calls
        import sys
        errs = []

        def worker():
            try:
                with hosted._capture_stdout():
                    print("leaked inside worker")
            except Exception as exc:
                errs.append(exc)
        threads = [threading.Thread(target=worker) for _ in range(16)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(errs, [])
        self.assertIsNotNone(sys.stdout)

        # export_tests: \r in test_command rejected; non-tests Rust dir omits default command; lock syncs options
        bad_cmd = call("vectocheck_export_tests", **texts(), language="python", test_command="pytest\recho hi")
        self.assertTrue(bad_cmd["isError"])
        r_custom = call("vectocheck_export_tests", **texts(), language="rust", tests_path="mycrate/custom_dir")
        self.assertNotIn("isError", r_custom, text_of(r_custom))
        self.assertEqual(r_custom["structuredContent"]["commands"], [])
        self.assertTrue(any("tests/" in n for n in r_custom["structuredContent"]["notes"]))

        first = call("vectocheck_export_tests", **texts(), language="go", calls="declared", errors="any",
                     go_package="billing", test_command="go test ./billing/...")
        self.assertNotIn("isError", first, text_of(first))
        lock_txt = first["structuredContent"]["guard_files"]["vectocheck/vectocheck.lock.json"]
        second = call("vectocheck_export_tests", **texts(), language="python", lock=lock_txt)
        self.assertNotIn("isError", second, text_of(second))
        lock2 = json.loads(second["structuredContent"]["guard_files"]["vectocheck/vectocheck.lock.json"])
        by_lang = {e["language"]: e for e in lock2["exports"]}
        self.assertEqual(by_lang["go"]["calls"], "declared")
        self.assertEqual(by_lang["go"]["errors"], "any")
        self.assertEqual(by_lang["go"]["go_package"], "billing")
        self.assertEqual(by_lang["go"]["command"], "go test ./billing/...")


class TestHostedHttp(unittest.TestCase):
    """api/tools.py as Vercel runs it, served locally."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("vercel_tools", REPO / "api" / "tools.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, path="/", body=None, method=None, headers=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **(headers or {})}
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        r = urllib.request.Request(self.base + path, data=data, headers=h, method=method or ("POST" if data else "GET"))
        try:
            with urllib.request.urlopen(r, timeout=20) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def test_vercel_can_detect_the_entry_point(self):
        tree = ast.parse((REPO / "api" / "tools.py").read_text())
        self.assertIn("handler", [n.name for n in tree.body if isinstance(n, ast.ClassDef)])
        cfg = json.loads((REPO / "vercel.json").read_text())
        self.assertIn({"source": "/", "destination": "/api/tools"}, cfg["rewrites"])
        self.assertIn({"source": "/mcp", "destination": "/api/mcp"}, cfg["rewrites"])  # gateway untouched
        self.assertIn("examples/expense_approver", cfg["functions"]["api/tools.py"]["includeFiles"])

    def test_vercel_only_deploys_the_release_branch(self):
        # Vercel Hobby allows 100 deployments a day. Only pushes to "release" may deploy;
        # main and every PR branch must stay off, so releases happen in batches (docs/RELEASING.md).
        cfg = json.loads((REPO / "vercel.json").read_text())
        self.assertEqual(cfg["git"]["deploymentEnabled"], {"**": False, "release": True})

    def test_stateless_mcp_flow_without_sign_in(self):
        for path in ("/", "/mcp-tools", "/api/tools"):
            code, h, raw = self.req(path, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                           "params": {"protocolVersion": "2025-06-18", "capabilities": {}}})
            self.assertEqual(code, 200, raw)
            self.assertIsNone(h.get("Mcp-Session-Id"))
            self.assertEqual(json.loads(raw)["result"]["serverInfo"]["name"], "vectocheck")
        code, _, raw = self.req("/", {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(code, 202)
        code, _, raw = self.req("/", {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                      "params": {"name": "vectocheck_verify", "arguments": texts()}})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["result"]["structuredContent"]["verified"])

    def test_get_shows_a_page_and_sse_is_refused(self):
        code, h, raw = self.req("/", headers={"Accept": "text/html"})
        self.assertEqual(code, 200)
        self.assertIn("text/html", h["Content-Type"])
        self.assertIn(b"Add custom connector", raw)
        for tool_name in (b"Claude", b"ChatGPT", b"Codex", b"Antigravity", b"Streamable HTTP", b"claude mcp add", b"/mcp", b"#0B0F17", b"#09090B",
                          b"#10B981", b"#F59E0B", b"#EF4444"):
            self.assertIn(tool_name, raw)
        # Local HTTP fallback uses http:// instead of https:// when X-Forwarded-Proto is absent
        self.assertIn(f"http://127.0.0.1:{self.srv.server_address[1]}".encode(), raw)
        csp = h.get("Content-Security-Policy", "")
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("sha256-", csp)
        self.assertEqual(h.get("X-Frame-Options"), "DENY")
        self.assertNotIn(b"Live Policy Decision Preview", raw)
        code, _, _ = self.req("/", headers={"Accept": "text/event-stream"})
        self.assertEqual(code, 405)
        code, _, raw = self.req("/healthz")
        self.assertEqual(json.loads(raw)["ok"], True)
        self.assertEqual(self.req("/elsewhere")[0], 404)
        self.assertEqual(self.req("/", method="OPTIONS")[1]["Access-Control-Allow-Origin"], "*")

    def test_bad_requests(self):
        self.assertEqual(self.req("/", b"{}", headers={"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.req("/", b"not json")[0], 400)
        self.assertEqual(self.req("/", b'{"a":1,"a":2}')[0], 400)
        self.assertEqual(self.req("/", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}')[0], 400)
        self.assertEqual(self.req("/", b'{"a":' * 6000 + b"1" + b"}" * 6000)[0], 400)
        self.assertEqual(self.req("/", [{"jsonrpc": "2.0", "id": i, "method": "ping"}
                                        for i in range(hosted.MAX_BATCH + 1)])[0], 400)
        # Declare an oversized body but send only a little of it: the server must refuse on the header
        # alone. (Sending the full megabyte races the early 413 and breaks the pipe on slow CI runners.)
        import http.client
        conn = http.client.HTTPConnection(self.base.split("//")[1], timeout=20)
        conn.putrequest("POST", "/")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(hosted.MAX_BODY + 1))
        conn.endheaders(b"{}")
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()

        # Missing Content-Length returns 411
        conn = http.client.HTTPConnection(self.base.split("//")[1], timeout=20)
        conn.putrequest("POST", "/")
        conn.putheader("Content-Type", "application/json")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 411)
        conn.close()

        # Batch requests count each item in len(msg) against RateLimit
        rl_srv = ThreadingHTTPServer(("127.0.0.1", 0), hosted.make_handler(hosted.RateLimit(per_caller=2, total=10)))
        threading.Thread(target=rl_srv.serve_forever, daemon=True).start()
        try:
            r = urllib.request.Request(
                f"http://127.0.0.1:{rl_srv.server_address[1]}/",
                data=json.dumps([{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(3)]).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(r, timeout=10)
            self.assertEqual(cm.exception.code, 429)
            cm.exception.close()
        finally:
            rl_srv.shutdown()
            rl_srv.server_close()


if __name__ == "__main__":
    unittest.main()
