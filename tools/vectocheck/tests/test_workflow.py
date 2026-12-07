"""The workflow ships with the tools: verified is not done, every answer has a next step, and the
playbooks are served as MCP prompts and resources (and as SKILL.md files) from one source."""
import json
import unittest
from pathlib import Path

from vectocheck import hosted, workflow as wf
from vectocheck import mcp_server as local
from _helpers import EXAMPLE, FORGE, TmpDir, copy_example

REPO = FORGE.parents[1]

# A contract the examples pin down completely: every mutant of `>= 18` is caught.
ADULT = """module app.adult version "0.1.0"

fn is_adult(age: Int32) -> Result[Bool, String]
  effects []
{
  return Ok(age >= 18)
}
"""
ADULT_MANIFEST = json.dumps({"name": "adult", "entrypoints": ["is_adult"], "capabilities": {}})
ADULT_EXAMPLES = json.dumps([
    {"name": n, "says": f"{a} is {'' if ok else 'not '}an adult", "entry": "is_adult", "args": {"age": a},
     "expect": {"ok": ok}, "expect_calls": []}
    for n, a, ok in (("seventeen", 17, False), ("eighteen", 18, True), ("nineteen", 19, True))])


def texts(folder: Path = EXAMPLE) -> dict:
    return {"contract": (folder / "app.air").read_text(), "manifest": (folder / "vectocheck.json").read_text(),
            "examples": (folder / "examples.json").read_text()}


def rpc(server, method, params=None):
    return server.handle({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def call(server, name, **args):
    return rpc(server, "tools/call", {"name": name, "arguments": args})["result"]


class TestVerifiedIsNotDone(unittest.TestCase):
    def test_loose_examples_are_verified_but_not_complete(self):
        for srv in (hosted.server(), local.Server()):
            r = call(srv, "vectocheck_verify", **texts())
            text, data = r["content"][0]["text"], r["structuredContent"]
            self.assertTrue(text.startswith("Verified, but not complete:"), text[:80])
            self.assertTrue(data["verified"])
            self.assertFalse(data["complete"])
            self.assertLess(data["completeness"]["percent"], 100)
            self.assertTrue(data["completeness"]["gaps"])
            self.assertIn("\nNext: add an example", text)
            steps = {s["step"]: s["status"] for s in data["checklist"]}
            self.assertEqual(steps["verified"], "done")
            self.assertEqual(steps["pinned"], "open")
            self.assertEqual(steps["report"], "yours")

    def test_pinned_down_contract_is_complete_and_points_to_explain(self):
        r = call(hosted.server(), "vectocheck_verify", contract=ADULT, manifest=ADULT_MANIFEST, examples=ADULT_EXAMPLES)
        text, data = r["content"][0]["text"], r["structuredContent"]
        self.assertTrue(text.startswith("Verified and pinned down (100%)"), text)
        self.assertTrue(data["complete"])
        self.assertEqual(data["completeness"]["percent"], 100)
        self.assertIn("vectocheck_explain", data["next"])
        self.assertNotIn("vectocheck_corpus", data["next"])     # no text input, so no corpus to run
        self.assertEqual({s["step"]: s["status"] for s in data["checklist"]}["corpus"], "not needed")

    def test_removing_the_boundary_example_opens_a_gap(self):
        loose = json.dumps([e for e in json.loads(ADULT_EXAMPLES) if e["name"] != "eighteen"])
        d = call(hosted.server(), "vectocheck_verify", contract=ADULT, manifest=ADULT_MANIFEST,
                 examples=loose)["structuredContent"]
        self.assertFalse(d["complete"])
        self.assertTrue(any("`>=` -> `>`" in g for g in d["completeness"]["gaps"]), d["completeness"]["gaps"])

    def test_over_budget_says_not_measured(self):
        t = texts()
        text, d = local.tool_verify(t, budget=1)
        self.assertTrue(text.startswith("Verified, completeness not measured yet"), text)
        self.assertFalse(d["complete"])
        self.assertIn("vectocheck_mutate", d["next"])

    def test_text_input_suggests_corpus(self):
        d = call(hosted.server(), "vectocheck_verify", **texts(FORGE / "examples" / "tool_review"))["structuredContent"]
        self.assertTrue(d["verified"])
        self.assertEqual({s["step"]: s["status"] for s in d["checklist"]}["corpus"], "yours")

    def test_folder_verify_and_save_measure_too(self):
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            d = call(local.Server(), "vectocheck_verify", project=str(proj))["structuredContent"]
            self.assertIn("completeness", d)
            self.assertFalse(d["complete"])
            d = call(local.Server(), "vectocheck_save", project=str(Path(tmp) / "adult"), contract=ADULT,
                     manifest=ADULT_MANIFEST, examples=ADULT_EXAMPLES)["structuredContent"]
            self.assertTrue(d["complete"])

    def test_contract_only_check_is_never_done(self):
        d = call(hosted.server(), "vectocheck_verify", contract=ADULT)["structuredContent"]
        self.assertFalse(d["complete"])
        self.assertIn("manifest", d["next"])


class TestEveryAnswerHasANextStep(unittest.TestCase):
    def test_hosted_tools(self):
        s, t = hosted.server(), texts()
        answers = {
            "vectocheck_guide": {},
            "vectocheck_verify": t,
            "vectocheck_explain": t,
            "vectocheck_test": t,
            "vectocheck_mutate": t,
            "vectocheck_corpus": {**texts(FORGE / "examples" / "tool_review"), "entry": "review", "arg": "name", "args": {"input": "{}"},
                                  "values": ["send_email", "read_file"]},
            "vectocheck_export_tests": {**t, "language": "python"},
            "vectocheck_report": {"model": "test", "host": "unittest", "task": "t", "summary": "s", "worked": ["the next steps"]},
        }
        for name, args in answers.items():
            r = call(s, name, **args)
            self.assertFalse(r.get("isError"), (name, r["content"][0]["text"][:200]))
            self.assertIn("\nNext: ", r["content"][0]["text"], name)
            self.assertTrue(r["structuredContent"].get("next"), name)

    def test_failing_verify_says_fix_first(self):
        r = call(hosted.server(), "vectocheck_verify", contract="module x version", manifest="{}", examples="[]")
        self.assertIn("Next: fix the problems", r["content"][0]["text"])


class TestTriage(unittest.TestCase):
    CASES = [
        ("Fix a typo in the README", "skip"),
        ("Add a dark mode toggle", "skip"),
        ("Change the signup button color to blue", "skip"),
        ("Show a list of recipes sorted by rating", "light"),
        ("Make the homepage faster", "light"),            # unsure: never skip
        ("Add Stripe checkout so customers can pay for a subscription", "full"),
        ("Let the agent delete old files in the uploads folder", "full"),
        ("Email the weekly report to the team", "full"),
        ("Gate connector tool calls: go, ask, or always ask", "full"),
        ("Store patients' birth dates", "full"),
        ("Change the checkout button color and charge a 5% fee if the cart is over $100", "full"),
    ]

    def test_levels(self):
        for change, level in self.CASES:
            self.assertEqual(wf.triage(change)["level"], level, change)

    def test_files_count_too(self):
        self.assertEqual(wf.triage("tidy up this module", ["src/payments/refund.py"])["level"], "full")

    def test_tool_on_both_servers(self):
        for srv in (hosted.server(), local.Server()):
            r = call(srv, "vectocheck_triage", change="Add Stripe checkout")
            text, d = r["content"][0]["text"], r["structuredContent"]
            self.assertEqual(d["level"], "full")
            self.assertIn("money", d["tell_person"])
            self.assertIn("Tell the person:", text)
            self.assertIn("\nNext: ", text)
            names = [t["name"] for t in rpc(srv, "tools/list")["result"]["tools"]]
            self.assertEqual(names[0], "vectocheck_triage")
            self.assertTrue(call(srv, "vectocheck_triage", change=3).get("isError"))
            self.assertTrue(call(srv, "vectocheck_triage", change="x", files="a.py").get("isError"))

    def test_instructions_and_playbook_start_with_triage(self):
        init = rpc(hosted.server(), "initialize", {})["result"]["instructions"]
        self.assertLess(init.index("vectocheck_triage"), init.index("vectocheck_guide"))
        self.assertIn("vectocheck_triage", wf.PLAYBOOKS["build"].body.split("\n2.")[0])


class TestPlaybooksInsideTheServer(unittest.TestCase):
    def test_capabilities_prompts_and_resources(self):
        for srv in (hosted.server(), local.Server()):
            init = rpc(srv, "initialize", {"protocolVersion": "2025-06-18"})["result"]
            self.assertIn("prompts", init["capabilities"])
            self.assertIn("resources", init["capabilities"])
            self.assertIn("Verified is not done", init["instructions"])
            self.assertIn(wf.DONE_TEXT, init["instructions"])
            names = [p["name"] for p in rpc(srv, "prompts/list")["result"]["prompts"]]
            self.assertEqual(names, ["vectocheck-scan", "vectocheck-build", "vectocheck-harden", "vectocheck-review-code"])
            got = rpc(srv, "prompts/get", {"name": "vectocheck-harden", "arguments": {"request": "my rules"}})["result"]
            self.assertIn("Harden an existing contract", got["messages"][0]["content"]["text"])
            self.assertIn("my rules", got["messages"][0]["content"]["text"])
            self.assertIn("error", rpc(srv, "prompts/get", {"name": "nope"}))
            uris = [r["uri"] for r in rpc(srv, "resources/list")["result"]["resources"]]
            self.assertIn("vectocheck://playbook/review-code", uris)
            body = rpc(srv, "resources/read", {"uri": uris[0]})["result"]["contents"][0]
            self.assertEqual(body["mimeType"], "text/markdown")
            self.assertIn("## Done", body["text"])
            self.assertIn("error", rpc(srv, "resources/read", {"uri": "file:///etc/passwd"}))

    def test_guide_carries_the_playbook(self):
        t = call(hosted.server(), "vectocheck_guide")["content"][0]["text"]
        self.assertIn("Verified is not done", t)
        self.assertIn(wf.DONE_TEXT, t)

    def test_skill_files_match_the_server(self):
        for rel, text in wf.skill_files().items():
            self.assertEqual((REPO / "skills" / rel).read_text(encoding="utf-8"), text,
                             f"skills/{rel} drifted; run `vectocheck skills`")
        self.assertIn(wf.DONE_TEXT, (REPO / "skills" / "contract-first" / "SKILL.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
