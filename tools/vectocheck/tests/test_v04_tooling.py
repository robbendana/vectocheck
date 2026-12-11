"""Tables, properties, Json arguments, corpus runs, "what changed", the mutation check and packaging."""
import io
import json
import os
import shutil
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from vectocheck import __version__, hooks
from vectocheck.cli import main as cli
from vectocheck.corpus import CorpusError, read_corpus, run_corpus
from vectocheck.doctor import doctor, plugin_versions
from vectocheck.examples import expand_examples
from vectocheck.mcp_server import Server
from vectocheck.mutate import mutation_check
from vectocheck.project import Project, validate
from _helpers import FORGE, TmpDir

REPO = FORGE.parents[1]
REVIEW = FORGE / "examples" / "tool_review"


def copy_review(tmp: str) -> Path:
    dst = Path(tmp) / "review"
    shutil.copytree(REVIEW, dst, ignore=shutil.ignore_patterns(".vectocheck"))
    return dst


def call(server, name, **args):
    return server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": name, "arguments": args}})["result"]


def run_cli(*argv) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli(list(argv))
    return code, buf.getvalue()


class TestTablesAndProperties(unittest.TestCase):
    def test_table_rows_and_property_values_become_concrete_cases(self):
        cases, probs = expand_examples([
            {"table": "t", "entry": "f", "says": "{name} gives {expect}", "args": {"input": {}},
             "columns": ["name", "expect"], "rows": [["a", {"ok": "Go"}], ["b", {"ok": "Ask"}]]},
            {"property": "p", "entry": "f", "for_each": {"name": ["x", "y"], "n": [1, 2]}, "expect": {"ok": 1}},
            {"name": "plain", "entry": "f", "args": {}, "expect": {"ok": 1}},
        ])
        self.assertEqual(probs, [])
        self.assertEqual([c["name"] for c in cases],
                         ["t [row 1]", "t [row 2]", "p [name=x, n=1]", "p [name=x, n=2]", "p [name=y, n=1]",
                          "p [name=y, n=2]", "plain"])
        self.assertEqual(cases[0], {"entry": "f", "name": "t [row 1]", "args": {"input": {}, "name": "a"},
                                    "expect": {"ok": "Go"}, "says": 'a gives {"ok": "Go"}'})
        self.assertEqual(cases[2]["args"], {"name": "x", "n": 1})

    def test_malformed_tables_and_properties_are_reported(self):
        for bad, code in [({"table": "t", "columns": ["a"], "rows": [[1, 2]]}, "X_BAD_TABLE"),
                          ({"table": "t", "columns": [], "rows": [[1]]}, "X_BAD_TABLE"),
                          ({"table": "t", "columns": ["a"], "rows": [[1]], "args": [1]}, "X_BAD_TABLE"),
                          ({"table": "t", "columns": ["a"], "rows": [[1]], "oops": 1}, "X_BAD_TABLE"),
                          ({"property": "p", "for_each": {"a": []}, "expect": {"ok": 1}}, "X_BAD_PROPERTY"),
                          ({"property": "p", "for_each": {"a": [1]}}, "X_BAD_PROPERTY"),
                          ({"property": "p", "for_each": {"a": list(range(80)), "b": list(range(80))},
                            "expect": {"ok": 1}}, "X_BAD_PROPERTY")]:
            with self.subTest(bad=str(bad)[:40]):
                self.assertEqual(expand_examples([bad])[1][0].code, code)

    def test_worked_example_uses_tables_properties_and_json_and_verifies(self):
        rep = validate(Project(REVIEW).read())
        self.assertTrue(rep.ok, [p.render() for p in rep.problems])
        names = [e.name for e in rep.examples]
        self.assertIn("how names are read [row 1]", names)
        self.assertIn("a read verb followed by a write word still asks [get_and_send_all]", names)

    def test_a_failing_row_names_its_row(self):
        with TmpDir() as tmp:
            d = copy_review(tmp)
            ex = json.loads((d / "examples.json").read_text())
            for e in ex:
                if e.get("table") == "how names are read":
                    e["rows"][1][2] = {"ok": "Ask"}          # listFiles really gives Go
            (d / "examples.json").write_text(json.dumps(ex))
            rep = validate(Project(d).read())
            self.assertFalse(rep.ok)
            self.assertEqual([p.where for p in rep.problems], ["how names are read [row 2]"])


class TestCorpus(unittest.TestCase):
    def setUp(self):
        self.rep = validate(Project(REVIEW).read())

    def test_groups_names_by_outcome_and_flags_mismatches(self):
        names = read_corpus(REVIEW / "tool_names.txt")
        self.assertNotIn("# A sample corpus: one tool name per line. Try:", names)
        out = run_corpus(self.rep.checked, "review", "name", names, {"input": {}})
        self.assertEqual(out.groups["Go"][:2], ["get_events", "list_calendars"])
        self.assertIn("get_and_send_all", out.groups["Ask"])
        self.assertIn("list_and_delete", out.groups["AlwaysAsk"])
        self.assertTrue(out.ok)
        strict = run_corpus(self.rep.checked, "review", "name", ["get_events", "send_email"], {"input": {}},
                            expect={"ok": "Ask"})
        self.assertEqual(strict.mismatches, ["get_events"])
        self.assertFalse(strict.ok)
        self.assertIn("NOT as expected", strict.render())

    def test_bad_inputs_are_explained(self):
        with self.assertRaises(CorpusError):
            run_corpus(self.rep.checked, "review", "nope", ["a"], {"input": {}})
        with self.assertRaises(CorpusError):
            run_corpus(self.rep.checked, "review", "name", ["a"])          # input missing
        out = run_corpus(self.rep.checked, "review", "name", [7], {"input": {}})
        self.assertIn("7", out.problems)
        err = run_corpus(self.rep.checked, "review", "name", [""], {"input": {}})
        self.assertEqual(list(err.groups), ['Err: RequiresViolated: review clause 1'])

    def test_cli_and_mcp(self):
        code, text = run_cli("corpus", str(REVIEW), "tool_names.txt", "--entry", "review", "--arg", "name",
                             "--args", '{"input": {}}')
        self.assertEqual(code, 0)
        self.assertIn("- Go (6):", text)
        code, _ = run_cli("corpus", str(REVIEW), "tool_names.txt", "--entry", "review", "--arg", "name",
                          "--args", '{"input": {}}', "--expect", '{"ok": "Go"}')
        self.assertEqual(code, 1)
        r = call(Server(), "vectocheck_corpus", project=str(REVIEW), entry="review", arg="name",
                 values=["getThing", "sendThing"], args={"input": {}})
        self.assertEqual(r["structuredContent"]["groups"], {"Go": ["getThing"], "Ask": ["sendThing"]})
        r = call(Server(), "vectocheck_corpus", project=str(REVIEW), entry="review", arg="name", file="../../README.md")
        self.assertTrue(r["isError"])


class TestWhatChanged(unittest.TestCase):
    def test_check_and_explain_report_what_moved_since_the_last_verified_version(self):
        with TmpDir() as tmp:
            d = copy_review(tmp)
            code, out = run_cli("check", str(d))
            self.assertEqual(code, 0)
            self.assertIn("First verified version", out)
            ex = json.loads((d / "examples.json").read_text())
            ex[0]["says"] = "Reads go ahead."
            ex.pop(1)
            ex.append({"name": "new one", "says": "Searching goes ahead.", "entry": "review",
                       "args": {"name": "search", "input": {}}, "expect": {"ok": "Go"}})
            (d / "examples.json").write_text(json.dumps(ex))
            (d / "app.air").write_text((d / "app.air").read_text().replace('"lookup"]', '"lookup", "peek"]'))
            code, out = run_cli("check", str(d))
            self.assertEqual(code, 0)
            self.assertIn("promises 1 added, 1 dropped, 1 reworded, contract logic edited", out)
            code, out = run_cli("explain", str(d))
            self.assertIn("## What changed since the last verify", out)
            self.assertIn("  - Searching goes ahead.", out)
            r = call(Server(), "vectocheck_verify", project=str(d))
            self.assertIn("promises 1 added", r["structuredContent"]["changed_since_last_verify"])
            # permissions and function rules are compared too
            (d / "app.air").write_text((d / "app.air").read_text().replace("requires len(name) > 0", "requires len(name) > 1"))
            code, out = run_cli("check", str(d))
            self.assertIn("1 function rule change(s)", out)


class TestMutationCheck(unittest.TestCase):
    def test_worked_example_kills_nearly_every_mutant(self):
        files = Project(REVIEW).read()
        rep = validate(files)
        out = mutation_check(files.contract, rep.checked, json.loads(files.examples))
        self.assertGreater(out.total, 50)
        self.assertGreaterEqual(out.score, 95)

    def test_weak_examples_leave_survivors_at_the_boundary(self):
        from vectocheck.air import check_contract
        src = ('module m version "1"\ntype V = Union { Go, Ask }\n'
               'fn f(n: Int32) -> Result[V, String]\n  effects []\n{\n  if n >= 10 {\n    return Ok(Ask)\n  }\n'
               '  return Ok(Go)\n}\n')
        checked, _ = check_contract(src)
        weak = [{"name": "big", "entry": "f", "args": {"n": 50}, "expect": {"ok": "Ask"}},
                {"name": "small", "entry": "f", "args": {"n": 1}, "expect": {"ok": "Go"}}]
        out = mutation_check(src, checked, weak)
        self.assertIn("line 6: `>=` -> `>`", [m.label for m, _ in out.survivors])
        strong = weak + [{"name": "edge", "entry": "f", "args": {"n": 10}, "expect": {"ok": "Ask"}},
                         {"name": "below", "entry": "f", "args": {"n": 9}, "expect": {"ok": "Go"}}]
        self.assertEqual(mutation_check(src, checked, strong).survivors, [])

    def test_cli_and_mcp(self):
        code, text = run_cli("mutate", str(REVIEW))
        self.assertEqual(code, 0)
        self.assertIn("Mutation check:", text)
        r = call(Server(), "vectocheck_mutate", project=str(REVIEW))
        self.assertGreaterEqual(r["structuredContent"]["score_percent"], 95)


class TestPackaging(unittest.TestCase):
    def test_versions_are_pinned_together(self):
        self.assertEqual(set(plugin_versions(REPO).values()), {__version__})
        toml = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', toml)
        self.assertFalse((FORGE / "pyproject.toml").exists())

    def test_doctor_is_one_line_and_ok(self):
        ok, line, details = doctor(REPO)
        self.assertTrue(ok, line)
        self.assertNotIn("\n", line)
        self.assertIn(__version__, line)
        self.assertIn("VECTOCHECK_HOOKS=off", line)
        r = call(Server(), "vectocheck_doctor")
        self.assertTrue(r["structuredContent"]["ok"])

    def test_hooks_can_be_turned_off_and_announce_themselves(self):
        with TmpDir() as tmp:
            d = copy_review(tmp)
            (d / "app.air").write_text("broken")
            event = json.dumps({"cwd": tmp})
            buf = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(event)), redirect_stdout(buf):
                hooks.main(["stop"])
            self.assertIn("this hook blocks finishing", json.loads(buf.getvalue())["reason"])
            self.assertIn("VECTOCHECK_HOOKS=off", json.loads(buf.getvalue())["reason"])
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"VECTOCHECK_HOOKS": "off"}), \
                    mock.patch("sys.stdin", io.StringIO(event)), redirect_stdout(buf):
                self.assertEqual(hooks.main(["stop"]), 0)
            self.assertEqual(buf.getvalue(), "")
            buf = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(event)), redirect_stdout(buf):
                hooks.main(["session-start"])
            self.assertIn("hooks are active for 1 contract project", buf.getvalue())
        hooks_json = json.loads((REPO / "hooks" / "hooks.json").read_text())
        self.assertIn("SessionStart", hooks_json["hooks"])


if __name__ == "__main__":
    unittest.main()
