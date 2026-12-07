"""Point anything at VectoCheck: the scan finds the rule-shaped part of any project and stays quiet about the rest."""
import json
import unittest
from pathlib import Path

from vectocheck import hosted, scan as sc, workflow as wf
from vectocheck import mcp_server as local
from _helpers import FORGE

REPO = FORGE.parents[1]
SAMPLES = REPO / "benchmark" / "tasks" / "scan-any-codebase" / "samples"


def rpc(server, method, params=None):
    return server.handle({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def call(srv, name, **args):
    return rpc(srv, "tools/call", {"name": name, "arguments": args})["result"]


def sample(name):
    return [{"path": name, "text": (SAMPLES / name).read_text(encoding="utf-8")}]


class TestScan(unittest.TestCase):
    def test_same_scan_works_on_four_kinds_of_project(self):
        for name, label, kind in (("game.gd", "game", "calculations"), ("profile_form.tsx", "interface", "controls"),
                                  ("billing.py", "billing code", "permissions"), ("agent_tools.py", "agent", "actions")):
            r = sc.scan(sample(name))
            self.assertEqual(r["label"], label, name)
            self.assertIn(kind, [g["kind"] for g in r["groups"]], name)
            self.assertIn("Here's what I found VectoCheck can help with", r["tell_person"])
            self.assertTrue(0 < r["share_percent"] <= 100)

    def test_never_talks_about_what_does_not_apply(self):
        for name in ("game.gd", "noise.py"):
            t = sc.scan_text(sc.scan(sample(name))).lower()
            for bad in ("not applicable", "doesn't apply", "does not apply", "can't help", "cannot help"):
                self.assertNotIn(bad, t)

    def test_no_rules_means_quiet_and_no_share(self):
        r = sc.scan(sample("noise.py"))
        self.assertEqual((r["level"], r["found"], r["share_percent"], r["groups"]), ("none", 0, 0, []))

    def test_every_finding_is_a_confirm_style_decision(self):
        for g in sc.scan(sample("game.gd"))["groups"]:
            self.assertTrue(g["how_it_helps"] and g["what_could_go_wrong"])
            for i in g["items"]:
                self.assertRegex(i["where"], r"game\.gd:\d+")
                self.assertEqual(len(i["choices"]), 2)
                self.assertTrue(i["moment"] and i["you_see"] and i["impact"])

    def test_share_is_rule_lines_over_code_lines(self):
        code = "x = 1\ny = 2\nif hp <= 0:\n    dead = True\nz = 3\nw = 4\n"
        r = sc.scan([{"path": "a.py", "text": code}])
        self.assertEqual(r["share_percent"], round(100 * 2 / 6))

    def test_description_only_and_limits_on_size(self):
        r = sc.scan([], "Players can carry at most 20 items. The theme is blue.")
        self.assertEqual([g["kind"] for g in r["groups"]], ["limits"])
        with self.assertRaises(ValueError):
            sc.normalize_files([{"path": "a", "text": "x" * (sc.MAX_BYTES + 1)}])
        with self.assertRaises(ValueError):
            sc.normalize_files("nope")

    def test_scanning_is_safe_on_hostile_text(self):
        evil = "if " + "a" * 5000 + " >= 3:\n" + "(" * 3000 + "\n" + "\x00" * 100 + "x = " + "*" * 400 + "\n"
        sc.scan([{"path": "evil", "text": evil}], evil)


class TestReport(unittest.TestCase):
    def test_report_is_plain_words_for_every_kind_of_project(self):
        from vectocheck import scan_report as sr
        for name in ("game.gd", "profile_form.tsx", "billing.py", "agent_tools.py"):
            r = sc.scan(sample(name))
            rep = sr.report(r)
            body = rep["markdown"].split("## Paste this into your AI")[0]
            self.assertNotRegex(body, r"[{}<>=]|\w\(|_\w|\.(?:py|gd|tsx)\b", name)     # no code or file names up front
            self.assertIn(f"VectoCheck can protect about {r['share_percent']}%", body)
            for line in body.splitlines():
                if line.startswith("- [ ]"):
                    self.assertLessEqual(len(line.split()), 34, line)             # short, plain sentences
            tail = rep["markdown"].split("## Paste this into your AI")[1]
            self.assertIn("https://vectocheck.vercel.app", tail)
            self.assertIn("Claude Code, Cursor, Antigravity", tail)
            self.assertIn(name, tail.split("## Appendix")[1])                     # file and line references live in the appendix
            self.assertTrue(rep["html"].startswith("<!doctype html>"))
            self.assertNotIn("<script", rep["html"].replace("onclick", ""))

    def test_report_html_escapes_the_code(self):
        from vectocheck import scan_report as sr
        r = sc.scan([{"path": "x<b>.py", "text": "if hp <= 0:\n    dead = '<script>alert(1)</script>'\n"}])
        self.assertNotIn("<script>alert(1)", sr.report(r)["html"])

    def test_tool_and_cli_give_the_report(self):
        r = call(hosted.server(), "vectocheck_scan", files=sample("game.gd"), report=True)
        d = r["structuredContent"]
        self.assertIn("# What VectoCheck can protect in your game", d["report_markdown"])
        self.assertTrue(d["report_html"].startswith("<!doctype html>"))
        self.assertIn("\nNext: ", r["content"][0]["text"])


class TestScanTool(unittest.TestCase):
    def test_tool_on_both_servers_and_first_in_instructions(self):
        for srv in (hosted.server(), local.Server()):
            r = call(srv, "vectocheck_scan", files=sample("game.gd"))
            text, d = r["content"][0]["text"], r["structuredContent"]
            self.assertEqual(d["label"], "game")
            self.assertIn("\nNext: ", text)
            self.assertIn("tell_person", d["next"])
            self.assertTrue(call(srv, "vectocheck_scan").get("isError"))
            self.assertTrue(call(srv, "vectocheck_scan", files="x").get("isError"))
            init = rpc(srv, "initialize", {})["result"]["instructions"]
            self.assertLess(init.index("vectocheck_scan"), init.index("vectocheck_triage"))
            self.assertIn("vectocheck-scan", [p["name"] for p in rpc(srv, "prompts/list")["result"]["prompts"]])

    def test_hosted_never_reads_the_server_disk(self):
        self.assertTrue(call(hosted.server(), "vectocheck_scan", path="/etc").get("isError"))
        self.assertNotIn("path", hosted.TOOLS["vectocheck_scan"][1]["properties"])

    def test_local_reads_a_folder_and_stays_inside_root(self):
        r = call(local.Server(), "vectocheck_scan", path=str(SAMPLES))
        self.assertFalse(r.get("isError"))
        self.assertGreaterEqual(r["structuredContent"]["found"], 10)

    def test_scan_playbook_is_a_skill_and_leads_the_workflow(self):
        self.assertIn("vectocheck_scan", wf.PLAYBOOKS["scan"].body)
        self.assertIn("scan", [n for n in wf.SKILL_PLAYBOOKS])
        self.assertTrue((REPO / "skills" / "vectocheck-scan" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
