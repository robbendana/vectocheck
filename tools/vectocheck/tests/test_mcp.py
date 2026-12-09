import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from vectocheck import hooks
from vectocheck.mcp_server import TOOLS, Server, serve_stdio
from vectocheck.project import Project
from _helpers import FORGE, TmpDir, copy_example

REPO = FORGE.parents[1]


def call(server, name, **args):
    r = server.handle({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": args}})
    return r["result"]


class TestMcpProtocol(unittest.TestCase):
    def test_initialize_negotiates_version_and_lists_tools(self):
        s = Server()
        r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}}})
        self.assertEqual(r["result"]["protocolVersion"], "2025-06-18")
        r = s.handle({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})
        self.assertEqual(r["result"]["protocolVersion"], "2026-07-28")
        self.assertIsNone(s.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = s.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, set(TOOLS))
        for t in tools:
            self.assertEqual(t["inputSchema"]["type"], "object")
        self.assertEqual(s.handle({"jsonrpc": "2.0", "id": 4, "method": "nope"})["error"]["code"], -32601)
        self.assertEqual(s.handle({"id": 5})["error"]["code"], -32600)

    def test_stdio_is_one_json_message_per_line_and_nothing_else(self):
        inp = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\nnot json\n\n'
                          '{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        out = io.StringIO()
        serve_stdio(inp, out)
        lines = out.getvalue().splitlines()
        self.assertEqual([json.loads(x).get("id", "parse") if "result" in x else json.loads(x)["error"]["code"]
                          for x in lines], [1, -32700])

    def test_unknown_tool_and_bad_arguments_are_tool_errors(self):
        s = Server()
        self.assertTrue(call(s, "rm_rf")["isError"])
        self.assertTrue(call(s, "vectocheck_explain", project="/definitely/not/here")["isError"])
        self.assertTrue(call(s, "vectocheck_run", project=123)["isError"])


class TestMcpTools(unittest.TestCase):
    def test_verify_explain_test_run_audit_on_a_project(self):
        s = Server()
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            r = call(s, "vectocheck_verify", project=str(proj))
            self.assertNotIn("isError", r)
            self.assertTrue(r["structuredContent"]["verified"])
            self.assertIn("Verified", r["structuredContent"]["report"])     # text survives structuredContent
            self.assertIn("8 of 8", call(s, "vectocheck_test", project=str(proj))["content"][0]["text"])
            self.assertIn("allowed", call(s, "vectocheck_explain", project=str(proj))["content"][0]["text"].lower())
            run = call(s, "vectocheck_run", project=str(proj), entry="submit_expense",
                       args={"amount": 120, "category": "meals", "note": "lunch"})
            self.assertTrue(run["structuredContent"]["ok"], run)
            # big expense needs approval; MCP has nobody to ask, so it is denied and never saved
            big = call(s, "vectocheck_run", project=str(proj), entry="submit_expense",
                       args={"amount": 900, "category": "equipment", "note": "laptop"})
            self.assertNotIn("ledger.save", big["structuredContent"]["calls"])
            audit = call(s, "vectocheck_audit", project=str(proj), last=50)
            self.assertTrue(audit["structuredContent"]["intact"])
            # tamper with the log: audit must say so
            log = Project(proj).state / "audit.jsonl"
            log.write_text(log.read_text().replace("lunch", "LUNCH"))
            self.assertFalse(call(s, "vectocheck_audit", project=str(proj))["structuredContent"]["intact"])

    def test_run_refuses_unverified_changes(self):
        s = Server()
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            call(s, "vectocheck_verify", project=str(proj))
            (proj / "app.air").write_text((proj / "app.air").read_text() + "\n// edited\n")
            r = call(s, "vectocheck_run", project=str(proj), entry="submit_expense", args={})
            self.assertTrue(r["isError"])
            self.assertIn("vectocheck_verify", r["content"][0]["text"])

    def test_inline_contract_check_gives_code_line_and_fix(self):
        bad = 'module a version "1"\nfn f(x: Int32) -> Result[Int32, String]\n effects []\n{\n parse_int("3")\n return Ok(x)\n}'
        r = call(Server(), "vectocheck_verify", contract=bad)["structuredContent"]
        self.assertFalse(r["verified"])
        p = r["problems"][0]
        self.assertEqual((p["code"], p["line"]), ("E_DISCARDED_RESULT", 5))
        self.assertIn("?", p["hint"])
        self.assertIn('>  parse_int("3")', r["contract_context"])
        good = bad.replace(' parse_int("3")\n', "")
        self.assertTrue(call(Server(), "vectocheck_verify", contract=good)["structuredContent"]["verified"])

    def test_save_writes_verifies_and_refuses_foreign_folders(self):
        s = Server()
        ex = FORGE / "examples" / "expense_approver"
        files = {k: (ex / f).read_text() for k, f in
                 (("contract", "app.air"), ("manifest", "vectocheck.json"), ("examples", "examples.json"))}
        with TmpDir() as tmp:
            r = call(s, "vectocheck_save", project=str(Path(tmp) / "new"), intent="# Intent\nexpenses\n", **files)
            self.assertTrue(r["structuredContent"]["verified"], r)
            self.assertTrue(Project(Path(tmp) / "new").stamp_matches(Project(Path(tmp) / "new").read()))
            other = Path(tmp) / "other"
            other.mkdir()
            (other / "notes.txt").write_text("mine")
            self.assertTrue(call(s, "vectocheck_save", project=str(other), **files)["isError"])

    def test_root_confinement(self):
        s = Server()
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            os.environ["VECTOCHECK_ROOT"] = str(Path(tmp) / "jail")
            try:
                r = call(s, "vectocheck_verify", project=str(proj))
                self.assertTrue(r["isError"])
                self.assertIn("VECTOCHECK_ROOT", r["content"][0]["text"])
            finally:
                del os.environ["VECTOCHECK_ROOT"]

    def test_guide_contains_language_and_new_builtins(self):
        text = call(Server(), "vectocheck_guide", intent="split a bill")["content"][0]["text"]
        for needle in ("parse_int", "div", "vectocheck_verify", "split a bill", "kv.put"):
            self.assertIn(needle, text)


class TestHooks(unittest.TestCase):
    def run_hook(self, which, event):
        launcher = REPO / "bin" / "vectocheck"
        if os.name == "nt":
            sh = shutil.which("sh") or (
                r"C:\Program Files\Git\bin\sh.exe" if Path(r"C:\Program Files\Git\bin\sh.exe").is_file() else None
            )
            if sh:
                cmd = [sh, str(launcher), "hook", which]
                env = dict(os.environ)
                env["PYTHONUTF8"] = "1"
            else:
                cmd = [sys.executable, "-m", "vectocheck", "hook", which]
                env = dict(os.environ)
                env["PYTHONPATH"] = os.pathsep.join([
                    str(REPO / "verifiers" / "python"),
                    str(REPO / "runtimes" / "python"),
                    str(REPO / "tools" / "vectocheck"),
                ])
        else:
            cmd = [str(launcher), "hook", which]
            env = None
        p = subprocess.run(cmd, input=json.dumps(event), capture_output=True, text=True, timeout=60, env=env)
        return p.returncode, p.stdout, p.stderr

    def test_post_edit_flags_a_broken_contract_and_ignores_other_files(self):
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            code, _, err = self.run_hook("post-edit", {"tool_input": {"file_path": str(proj / "app.air")}})
            self.assertEqual(code, 0, err)
            (proj / "app.air").write_text((proj / "app.air").read_text().replace("effects [", "effects [ghost.call, ", 1))
            code, _, err = self.run_hook("post-edit", {"tool_input": {"file_path": str(proj / "app.air")}})
            self.assertEqual(code, 2)
            self.assertIn("no longer verifies", err)
            self.assertEqual(self.run_hook("post-edit", {"tool_input": {"file_path": str(proj / "README.md")}})[0], 0)
            self.assertEqual(self.run_hook("post-edit", {"tool_input": {}})[0], 0)

    def test_post_edit_waits_until_all_files_exist(self):
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            (proj / "examples.json").unlink()
            self.assertEqual(self.run_hook("post-edit", {"tool_input": {"file_path": str(proj / "app.air")}})[0], 0)

    def test_stop_blocks_once_on_a_failing_project(self):
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            self.assertEqual(self.run_hook("stop", {"cwd": tmp})[1], "")
            (proj / "examples.json").write_text("[]")
            code, out, _ = self.run_hook("stop", {"cwd": tmp})
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["decision"], "block")
            self.assertEqual(self.run_hook("stop", {"cwd": tmp, "stop_hook_active": True})[1], "")

    def test_hook_never_breaks_the_session_on_garbage(self):
        launcher = REPO / "bin" / "vectocheck"
        if os.name == "nt":
            sh = shutil.which("sh") or (
                r"C:\Program Files\Git\bin\sh.exe" if Path(r"C:\Program Files\Git\bin\sh.exe").is_file() else None
            )
            cmd = [sh, str(launcher), "hook", "stop"] if sh else [sys.executable, "-m", "vectocheck", "hook", "stop"]
        else:
            cmd = [str(launcher), "hook", "stop"]
        p = subprocess.run(cmd, input="{{{", capture_output=True, text=True, timeout=60)
        self.assertEqual((p.returncode, p.stdout), (0, ""))


class TestPluginFiles(unittest.TestCase):
    def test_plugin_and_marketplace_manifests(self):
        plugin = json.loads((REPO / ".claude-plugin" / "plugin.json").read_text())
        market = json.loads((REPO / ".claude-plugin" / "marketplace.json").read_text())
        self.assertEqual(plugin["name"], "vectocheck")
        self.assertEqual(market["plugins"][0]["name"], "vectocheck")
        self.assertEqual(plugin["mcpServers"]["vectocheck"]["command"], "${CLAUDE_PLUGIN_ROOT}/bin/vectocheck")
        hooks_json = json.loads((REPO / "hooks" / "hooks.json").read_text())
        self.assertIn("PostToolUse", hooks_json["hooks"])
        self.assertTrue((REPO / "skills" / "contract-first" / "SKILL.md").is_file())
        self.assertTrue(os.access(REPO / "bin" / "vectocheck", os.X_OK))


class TestV060HardeningAndFixes(unittest.TestCase):
    def test_examples_reject_cartesian_explosion_before_materializing(self):
        from vectocheck.examples import MAX_CASES, expand_examples
        big = list(range(10_000))
        cases, probs = expand_examples([{
            "property": "huge", "entry": "f", "for_each": {"a": big, "b": big}, "expect": {"ok": 1},
        }])
        self.assertEqual(cases, [])
        self.assertEqual([p.code for p in probs], ["X_BAD_PROPERTY"])
        self.assertIn(str(MAX_CASES), probs[0].message)

    def test_mcp_server_fixes_and_stdio_batch(self):
        s = Server()

        # Falsy non-dict params / arguments rejected; inline examples without manifest rejected
        for bad in ([], "", 0, False):
            res = s.handle({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": bad})
            self.assertEqual(res["error"]["code"], -32602, bad)
            tres = s.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                             "params": {"name": "vectocheck_guide", "arguments": bad}})
            self.assertTrue(tres["result"]["isError"], bad)
        r_no_man = call(s, "vectocheck_verify", contract='module a version "1"', examples="[]")
        self.assertTrue(r_no_man["isError"])
        self.assertIn("manifest", r_no_man["content"][0]["text"])

        # export_tests: preview=True & guard=False writes nothing; check=True & language; invalid go_package; \r in cmd
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            p_res = call(s, "vectocheck_export_tests", project=str(proj), language="python", preview=True, guard=False)
            self.assertNotIn("isError", p_res, p_res)
            self.assertTrue(p_res["structuredContent"]["preview"])
            self.assertIn("without a drift guard", p_res["structuredContent"]["plan"][0])
            self.assertFalse((proj / "vectocheck" / "tests").exists())

            for bad_pkg in ("func", "1abc", "_"):
                self.assertTrue(call(s, "vectocheck_export_tests", project=str(proj), language="go",
                                     go_package=bad_pkg)["isError"], bad_pkg)
            self.assertTrue(call(s, "vectocheck_export_tests", project=str(proj), language="python",
                                 test_command="pytest\recho bad")["isError"])

            call(s, "vectocheck_verify", project=str(proj))
            out_dir = str(proj / "vectocheck" / "tests")
            ex_res = call(s, "vectocheck_export_tests", project=str(proj), out=out_dir, language="python", hook=False)
            self.assertNotIn("isError", ex_res, ex_res)
            chk = call(s, "vectocheck_export_tests", project=str(proj), out=out_dir, language="python", check=True)
            self.assertNotIn("isError", chk, chk)
            self.assertIn("Exported python tests", chk["content"][0]["text"])

            # vectocheck_save populates guard_ok when lock exists
            files = {k: (proj / f).read_text(encoding="utf-8") for k, f in
                     (("contract", "app.air"), ("manifest", "vectocheck.json"), ("examples", "examples.json"))}
            sv = call(s, "vectocheck_save", project=str(proj), **files)
            self.assertIn("guard_ok", sv["structuredContent"])

            # Bad manifest name with newline rejected
            bad_man = json.loads(files["manifest"])
            bad_man["name"] = "evil\nworkflow"
            sv_bad = call(s, "vectocheck_save", project=str(proj),
                          contract=files["contract"], manifest=json.dumps(bad_man), examples=files["examples"])
            self.assertFalse(sv_bad["structuredContent"]["verified"])
            self.assertIn("M_NAME", [p["code"] for p in sv_bad["structuredContent"]["problems"]])

        # serve_stdio captures stdout in batch, enforces batch limit (>50), and rejects NaN
        batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(51)]
        inp = io.StringIO(
            '[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vectocheck_guide","arguments":{"intent":"hi"}}}]\n'
            + json.dumps(batch) + "\n"
            + '{"jsonrpc":"2.0","id":2,"method":"ping","params":{"x":NaN}}\n'
        )
        out = io.StringIO()
        serve_stdio(inp, out)
        lines = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertIsInstance(lines[0], list)
        self.assertEqual(lines[1]["error"]["code"], -32600)
        self.assertEqual(lines[2]["error"]["code"], -32700)

    def test_runner_host_origin_content_type_and_native_floats(self):
        import threading
        import urllib.error
        import urllib.request
        from vectocheck.native_tests import _rs_val, valid_go_package
        from vectocheck.runner import load_runtime, make_server

        self.assertEqual(_rs_val(1.5), "Value::Float(1.5_f64)")
        with self.assertRaises(ValueError):
            _rs_val(float("nan"))
        self.assertFalse(valid_go_package("switch"))
        self.assertTrue(valid_go_package("orders_v1"))

        with TmpDir() as tmp:
            proj = copy_example(tmp)
            from vectocheck.cli import main as cli
            self.assertEqual(cli(["check", str(proj)]), 0)
            rt = load_runtime(proj, echo=False)
            srv = make_server(rt, port=0)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            port = srv.server_address[1]
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/call/submit_expense",
                    data=json.dumps({"amount": 10, "category": "meals", "note": "tea"}).encode(),
                    headers={"Content-Type": "Application/JSON; charset=utf-8"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

                for bad_hdr in ({"Host": "evil.example"}, {"Origin": "https://evil.example"}):
                    bad = urllib.request.Request(f"http://127.0.0.1:{port}/", headers=bad_hdr, method="GET")
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        urllib.request.urlopen(bad, timeout=5)
                    self.assertEqual(cm.exception.code, 403)
                    cm.exception.close()

                nan_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/call/submit_expense",
                    data=b'{"amount":NaN}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(nan_req, timeout=5)
                self.assertEqual(cm.exception.code, 400)
                cm.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                rt.close()

    def test_scan_mutate_confirm_guard_and_hints_fixes(self):
        from vectocheck.air import check_contract
        from vectocheck.confirm import BLANKET, _plural
        from vectocheck.guard import check as guard_check
        from vectocheck.hints import HINTS, hint
        from vectocheck.mutate import mutants
        from vectocheck.scan import read_folder
        from vectocheck.scan_report import report
        from vectocheck_py.errors import ERROR_CODES

        # All canonical static error codes + falsifier X_ENSURES_VIOLATED have hints
        for code in (*ERROR_CODES, "X_ENSURES_VIOLATED"):
            h = hint(code)
            self.assertIn(code, HINTS)
            self.assertTrue(h, code)

        # confirm._plural and narrowed BLANKET
        self.assertEqual(_plural("status"), "statuses")
        self.assertEqual(_plural("category"), "categories")
        self.assertEqual(_plural("item", 1), "item")
        self.assertTrue(BLANKET.search("all yes"))
        self.assertTrue(BLANKET.search("lgtm"))
        self.assertFalse(BLANKET.search("yes, approve all refunds in staging"))
        self.assertFalse(BLANKET.search("looks normal here"))

        # scan.read_folder posix paths & report HTML forward dedup order
        with TmpDir() as tmp:
            sub = Path(tmp) / "sub"
            sub.mkdir()
            (sub / "app.py").write_text("def f(x):\n  if x > 10:\n    return 1\n", encoding="utf-8")
            (sub / "dir.py").mkdir()  # is_file() is False; does not crash
            files = read_folder(tmp)
            self.assertEqual([f["path"] for f in files], ["sub/app.py"])
            (Path(tmp) / "vectocheck.lock.json").write_text(json.dumps({"format": "other/0"}), encoding="utf-8")
            gok, glines = guard_check(tmp)
            self.assertFalse(gok)
            self.assertIn("not a vectocheck-lock/1", glines[0])

        r = {
            "label": "app", "found": 2, "share_percent": 50, "tell_person": "",
            "share_how": "count", "next": "done",
            "groups": [{"kind": "limits", "title": "Limits", "found": 2, "more": 0,
                        "how_it_helps": "h", "what_could_go_wrong": "w",
                        "items": [
                            {"id": "L1", "where": "a.py:1", "snippet": "if x > 10", "rule": "x is more than 10",
                             "moment": "m", "you_see": "y", "choices": ["Y", "N"], "impact": "i"},
                            {"id": "L2", "where": "a.py:2", "snippet": "if x > 10", "rule": "x is more than 10",
                             "moment": "m", "you_see": "y", "choices": ["Y", "N"], "impact": "i"},
                        ]}],
        }
        rep = report(r)
        self.assertIn("(reference: L1)", rep["markdown"])
        self.assertIn("(L1)", rep["html"])
        self.assertNotIn("(L2)", rep["html"].split("<details>")[0])

        # mutate: unary minus after keywords is not flipped to unary `+`, and fn.end_line bounds body lines
        src = '''module t.mut version "1"
fn f(x: Int32) -> Result[Int32, String]
  effects []
  requires x > -5
{
  return Ok(-1)
}
'''
        checked, prob = check_contract(src)
        self.assertIsNone(prob)
        ms = mutants(src, checked)
        self.assertFalse(any(m.before == "-" and m.after == "+" for m in ms), [(m.line, m.before, m.after) for m in ms])


if __name__ == "__main__":
    unittest.main()
