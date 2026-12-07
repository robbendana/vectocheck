import io
import json
import os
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
        p = subprocess.run([str(REPO / "bin" / "vectocheck"), "hook", which], input=json.dumps(event),
                           capture_output=True, text=True, timeout=60)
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
        p = subprocess.run([str(REPO / "bin" / "vectocheck"), "hook", "stop"], input="{{{", capture_output=True,
                           text=True, timeout=60)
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


if __name__ == "__main__":
    unittest.main()
