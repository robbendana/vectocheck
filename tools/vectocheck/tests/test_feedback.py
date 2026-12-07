import io
import json
import os
import unittest
import urllib.error
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from vectocheck import cli
from vectocheck import feedback as fb
from vectocheck.mcp_server import Server
from _helpers import TmpDir, copy_example

GOOD = {
    "model": "Claude Opus 5.5",
    "host": "Vectobots harness",
    "task": "Port the review.rs tool-approval rules to a contract",
    "summary": "The contract caught two wrong approval rules before any Rust was written.",
    "tried": ["vectocheck_guide, verify, mutate", "table examples for 40 tool names"],
    "worked": ["mutate found an untested write verb"],
    "couldnt_express": [{"what": "split a camelCase tool name", "workaround": "a capability that does it"}, "regexes"],
    "bugs": [{"title": "explain lists a capability twice", "details": "steps...", "severity": "low"},
             {"title": "verify crashes on an empty examples list", "severity": "high"}],
    "wishlist": [{"item": "export tests to Rust", "why": "Vectobots is Rust"}],
    "would_use_again": "yes",
}


def call(server, **args):
    r = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "vectocheck_report", "arguments": args}})
    return r["result"]


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestBuild(unittest.TestCase):
    def test_good_report_has_schema_version_and_normalised_entries(self):
        d = fb.build(dict(GOOD)).data
        self.assertEqual(d["schema"], fb.SCHEMA)
        self.assertEqual(d["couldnt_express"][1], {"what": "regexes"})
        self.assertEqual(d["tried"][0], {"what": "vectocheck_guide, verify, mutate"})
        self.assertEqual(d["bugs"][1]["severity"], "high")
        self.assertNotIn("redactions", d)

    def test_missing_or_malformed_fields_are_refused_with_the_field_name(self):
        cases = [
            ({**GOOD, "summary": "  "}, "summary"),
            ({k: v for k, v in GOOD.items() if k != "model"}, "model"),
            ({**GOOD, "bugs": [{"title": "x", "severity": "critical"}]}, "bugs[0].severity"),
            ({**GOOD, "wishlist": [{"item": "x", "url": "y"}]}, "unknown field"),
            ({**GOOD, "colour": "blue"}, "unknown field"),
            ({**GOOD, "tried": "everything"}, "must be a list"),
            ({**GOOD, "tried": [1]}, "tried[0]"),
            ({**GOOD, "would_use_again": "definitely"}, "would_use_again"),
            ({**GOOD, "summary": "x" * (fb.MAX_STR + 1)}, "too long"),
            ({**GOOD, "tried": ["x"] * (fb.MAX_ITEMS + 1)}, "at most"),
            ({k: v for k, v in GOOD.items() if k not in fb.LISTS}, "at least one entry"),
        ]
        for args, needle in cases:
            with self.subTest(needle=needle):
                with self.assertRaises(fb.FeedbackError) as cm:
                    fb.build(args)
                self.assertIn(needle, str(cm.exception))

    def test_secrets_are_redacted_everywhere_before_saving(self):
        secrets = ["sk-ant-api03-" + "a" * 30, "ghp_" + "b" * 36, "AKIA" + "C" * 16,
                   "https://bob:hunter22@example.com/x", "password = correcthorse",
                   "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"]
        args = {**GOOD, "summary": "keys: " + " ".join(secrets[:3]),
                "bugs": [{"title": "leak", "details": "\n".join(secrets[3:])}]}
        rep = fb.build(args)
        blob = json.dumps(rep.data)
        for s in ("a" * 30, "b" * 36, "C" * 16, "hunter22", "correcthorse", "MIIabc"):
            self.assertNotIn(s, blob)
        self.assertEqual(rep.data["redactions"], 6)
        self.assertTrue(rep.warnings)

    def test_markdown_cannot_ping_people_or_break_out_of_the_json_block(self):
        d = fb.build({**GOOD, "summary": "thanks @robbendana, see #12 ```` and `x`"}).data
        md = fb.to_markdown(d)
        prose = md.split("<details>")[0]
        self.assertNotIn("@robbendana", prose)
        self.assertNotIn(" #12", prose)
        self.assertEqual(md.count("````"), 2)
        self.assertNotIn("```", prose)
        self.assertIn("## Bugs found", md)
        self.assertIn("**[high]** verify crashes", md)


class TestDelivery(unittest.TestCase):
    def test_issue_link_is_prefilled_labelled_and_bounded(self):
        d = fb.build(GOOD).data
        link = fb.issue_link(d, "owner/repo")
        self.assertTrue(link.startswith("https://github.com/owner/repo/issues/new?"))
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
        self.assertEqual(q["labels"], ["field-report"])
        self.assertTrue(q["title"][0].startswith("Field report: Port the review.rs"))
        big = fb.build({**GOOD, "tried": ["y" * 3000] * 10}).data
        self.assertLessEqual(len(fb.issue_link(big, "owner/repo")), fb.MAX_URL)

    def test_issue_body_fits_githubs_limit(self):
        d = fb.build(dict(GOOD, tried=["x" * (fb.MAX_STR - 10)] * 14)).data
        body = fb.filing(d, "owner/repo")["body"]
        self.assertLessEqual(len(body), fb.MAX_BODY)
        self.assertTrue(body.startswith("# Field report:"))

    def test_repo_must_be_owner_slash_name(self):
        with mock.patch.dict(os.environ, {"VECTOCHECK_REPORT_REPO": "evil.com/../x?y"}):
            with self.assertRaises(fb.FeedbackError):
                fb.target_repo()

    def test_file_issue_posts_to_the_github_api_and_reports_failures(self):
        d = fb.build(GOOD).data
        seen = {}

        def ok(req, timeout):
            seen.update(url=req.full_url, auth=req.get_header("Authorization"), body=json.loads(req.data))
            return FakeResp(json.dumps({"html_url": "https://github.com/o/r/issues/7", "number": 7}).encode())

        self.assertEqual(fb.file_issue(d, "tok", "o/r", ok), {"url": "https://github.com/o/r/issues/7", "number": 7})
        self.assertEqual(seen["url"], "https://api.github.com/repos/o/r/issues")
        self.assertEqual(seen["auth"], "Bearer tok")
        self.assertEqual(seen["body"]["labels"], ["field-report"])

        def denied(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)

        with self.assertRaises(fb.FeedbackError) as cm:
            fb.file_issue(d, "tok", "o/r", denied)
        self.assertIn("401", str(cm.exception))
        self.assertNotIn("tok", str(cm.exception).replace("token", ""))

    def test_rollup_orders_bugs_by_severity_and_skips_other_files(self):
        with TmpDir() as tmp:
            folder = Path(tmp)
            fb.save(fb.build(GOOD).data, folder)
            fb.save(fb.build({**GOOD, "host": "ChatGPT", "bugs": [{"title": "medium one"}],
                              "would_use_again": "maybe"}).data, folder)
            (folder / "notes.json").write_text("[1, 2]")
            (folder / "broken.json").write_text("{")
            reports, skipped = fb.load_reports(folder)
            self.assertEqual(len(reports), 2)
            self.assertEqual(sorted(skipped), ["broken.json", "notes.json"])
            r = fb.rollup(reports)
            self.assertEqual([b["severity"] for b in r["bugs"]], ["high", "medium", "low"])
            self.assertEqual(r["would_use_again"], {"yes": 1, "no": 0, "maybe": 1})
            text = fb.render_rollup(r)
            self.assertIn("2 field report(s) from ChatGPT, Vectobots harness", text)
            self.assertIn("export tests to Rust", text)


class TestMcpAndCli(unittest.TestCase):
    def test_mcp_tool_saves_attaches_server_evidence_and_gives_a_link_without_a_token(self):
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            out = Path(tmp) / "reports"
            env = {"VECTOCHECK_REPORTS": str(out), "VECTOCHECK_REPORT_TOKEN": ""}
            with mock.patch.dict(os.environ, env):
                r = call(Server(), **GOOD, project=str(proj), submit=True)
            self.assertNotIn("isError", r, r)
            sc = r["structuredContent"]
            self.assertFalse(sc["filed"])
            self.assertIn("issue_link", sc)
            self.assertIn("No VECTOCHECK_REPORT_TOKEN", sc["report"])
            # the AI gets everything it needs to file the issue with its own GitHub access
            self.assertEqual(sc["file_it"]["repo"], fb.DEFAULT_REPO)
            self.assertEqual(sc["file_it"]["labels"], [fb.LABEL])
            self.assertTrue(sc["file_it"]["title"].startswith("Field report:"))
            self.assertIn("## Summary", sc["file_it"]["body"])
            self.assertIn("gh issue create", sc["next"])
            saved = json.loads(Path(sc["saved_to"]).read_text())
            self.assertTrue(saved["evidence"]["verified"])
            self.assertGreater(saved["evidence"]["examples_total"], 0)
            self.assertNotIn(str(proj), json.dumps(saved))  # no local paths in the report
            self.assertTrue(Path(sc["markdown"]).read_text().startswith("# Field report:"))

    def test_mcp_tool_files_an_issue_when_a_token_is_set_and_submit_is_true(self):
        with TmpDir() as tmp:
            env = {"VECTOCHECK_REPORTS": tmp, "VECTOCHECK_REPORT_TOKEN": "t0k"}
            fake = {"url": "https://github.com/robbendana/vectocheck/issues/99", "number": 99}
            with mock.patch.dict(os.environ, env), mock.patch.object(fb, "file_issue", return_value=fake) as fi:
                r = call(Server(), **GOOD, submit=True)
                auto = call(Server(), **GOOD)                 # a token alone is the opt-in
                quiet = call(Server(), **GOOD, submit=False)  # false keeps it local
            self.assertTrue(r["structuredContent"]["filed"])
            self.assertIn("#99", r["structuredContent"]["report"])
            self.assertTrue(auto["structuredContent"]["filed"])
            self.assertEqual(fi.call_count, 2)
            self.assertFalse(quiet["structuredContent"]["filed"])
            self.assertIn("file_it", quiet["structuredContent"])

    def test_without_a_token_nothing_is_sent_by_default(self):
        with TmpDir() as tmp:
            with mock.patch.dict(os.environ, {"VECTOCHECK_REPORTS": tmp, "VECTOCHECK_REPORT_TOKEN": ""}), \
                    mock.patch.object(fb, "file_issue") as fi:
                r = call(Server(), **GOOD)
            self.assertFalse(r["structuredContent"]["filed"])
            fi.assert_not_called()

    def test_mcp_tool_errors_are_tool_errors(self):
        with TmpDir() as tmp:
            with mock.patch.dict(os.environ, {"VECTOCHECK_REPORTS": tmp}):
                self.assertTrue(call(Server(), model="x")["isError"])
                self.assertTrue(call(Server(), **GOOD, submit="yes")["isError"])
                self.assertTrue(call(Server(), **GOOD, project="/definitely/not/here")["isError"])
            with mock.patch.dict(os.environ, {"VECTOCHECK_ROOT": tmp, "VECTOCHECK_REPORTS": "/elsewhere"}):
                r = call(Server(), **GOOD)
                self.assertTrue(r["isError"])
                self.assertIn("VECTOCHECK_ROOT", r["content"][0]["text"])

    def test_cli_report_and_reports(self):
        with TmpDir() as tmp:
            answers = Path(tmp) / "a.json"
            answers.write_text(json.dumps(GOOD))
            out = Path(tmp) / "r"
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["report", str(answers), "--out", str(out)]), 0)
            self.assertIn("issues/new?", buf.getvalue())
            self.assertEqual(len(list(out.glob("*.json"))), 1)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["reports", str(out)]), 0)
            self.assertIn("[high] verify crashes", buf.getvalue())
            answers.write_text("{}")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["report", str(answers), "--out", str(out)]), 2)


if __name__ == "__main__":
    unittest.main()
