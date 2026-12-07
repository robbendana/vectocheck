"""0.4.0, from the VectoBots field report: named constants, words_plain, first-mismatch diffs, where
fuel ran out, label-only conformance differences, and the worked JSON-arguments example."""
import json
import shutil
import sys
import unittest
from pathlib import Path

from vectocheck.air import check_contract
from vectocheck.conform import Caps, judge, label_only, run_all, summary
from vectocheck.examples import first_difference, mismatch, run_example, run_examples
from vectocheck.mutate import mutation_check
from vectocheck.project import Project, validate
from vectocheck.testvectors import build
from _helpers import FORGE, TmpDir

ARGS = FORGE / "examples" / "connector_args"

LISTS = '''module t.lists version "0.1.0"

const WRITE: List[String] = ["send", "post"]
const LIMIT: Int32 = 3

fn asks(name: String) -> Result[Bool, String]
  effects []
{
  return Ok(any(words(name), w => contains(WRITE, w)) or len(words_plain(name)) > LIMIT)
}

fn many(names: List[String]) -> Result[List[Bool], String]
  effects []
{
  return Ok(map(names, n => any(words(n), w => any(WRITE, v => contains(w, v)))))
}
'''


def checked(src: str):
    c, prob = check_contract(src)
    assert prob is None, prob
    return c


class TestConstantsAndWordsPlain(unittest.TestCase):
    def test_constants_and_plain_words_run(self):
        c = checked(LISTS)
        for name, want in [("send_mail", True), ("getAndPost", True), ("get_mail", False), ("a_b_c_d", True)]:
            r = run_example(c, {"name": name, "entry": "asks", "args": {"name": name}, "expect": {"ok": want}})
            self.assertTrue(r.passed, (name, r.detail))

    def test_mutation_check_reaches_words_in_a_constant(self):
        c = checked(LISTS)
        ex = [{"name": "send", "entry": "asks", "args": {"name": "send_x"}, "expect": {"ok": True}},
              {"name": "read", "entry": "asks", "args": {"name": "get_x"}, "expect": {"ok": False}}]
        rep = mutation_check(LISTS, c, ex)
        changes = [f"{m.before} -> {m.after}" for m, _ in rep.survivors]
        self.assertIn('"post" -> ""', changes)        # no example uses "post", so dropping it goes unnoticed
        self.assertNotIn('"send" -> ""', changes)


class TestReadableFailures(unittest.TestCase):
    def test_first_difference(self):
        self.assertEqual(first_difference([1, 2, 3], [1, 2, 4]), ("[2]", 3, 4))
        self.assertEqual(first_difference({"ok": [1]}, {"ok": [1, 2]}), (".ok[1]", "(nothing: the list ends here)", 2))
        self.assertIsNone(first_difference({"a": [1]}, {"a": [1]}))
        self.assertEqual(first_difference(True, 1), ("", True, 1))

    def test_long_mismatch_shows_the_first_differing_item_on_one_short_line(self):
        want = {"ok": [False] * 300}
        got = {"ok": [False] * 120 + [True] + [False] * 179}
        line = mismatch(want, got)
        self.assertTrue(line.startswith("first difference at ok[120]: expected false, got true"), line)
        self.assertLess(len(line), 500)
        self.assertEqual(mismatch({"ok": 1}, {"ok": 2}), 'expected {"ok": 1}, got {"ok": 2}')

    def test_running_out_of_fuel_names_the_list_item(self):
        c = checked(LISTS)
        names = [f"get_and_list_all_the_things_now_please_x{i}" for i in range(1000)]
        r = run_example(c, {"name": "big", "entry": "many", "args": {"names": names}, "expect": {"ok": [False] * 1000}})
        self.assertFalse(r.passed)
        self.assertIn("evaluation fuel exhausted", r.detail)
        self.assertRegex(r.detail, r"ran out of fuel in map at line 15, on item \d+ of 1000; split the inputs into table rows")

    def test_too_many_entries_points_to_tables(self):
        c = checked(LISTS)
        ex = [{"name": f"e{i}", "entry": "asks", "args": {"name": "x"}, "expect": {"ok": False}} for i in range(101)]
        _, probs = run_examples(c, ex)
        self.assertEqual(probs[0].code, "X_TOO_MANY")
        self.assertIn("table", probs[0].message)


class TestLabelOnly(unittest.TestCase):
    CASE = {"forbid_calls": [], "expect": {"ok": {"tag": "Ask", "args": ["connector_write"]}},
            "observed_calls": [], "expect_calls": None}

    def test_classes(self):
        ask = lambda k: {"ok": {"tag": "Ask", "args": [k]}}  # noqa: E731
        self.assertTrue(label_only(ask("connector_write"), ask("send_message")))
        self.assertTrue(label_only({"ok": "Go"}, {"ok": {"tag": "Go", "args": []}}))
        self.assertFalse(label_only(ask("x"), {"ok": "Go"}))
        self.assertFalse(label_only(ask("x"), ask("x")))
        self.assertFalse(label_only({"ok": "Go"}, {"ok": "Ask"}))
        self.assertFalse(label_only({"err": "a"}, {"err": "b"}))
        why = judge(self.CASE, ask("send_message"), Caps({}, {}))
        self.assertTrue(why.startswith("label-only difference: same outcome Ask"), why)
        self.assertIn("expected", judge(self.CASE, {"ok": "Go"}, Caps({}, {})))
        self.assertIsNone(judge(self.CASE, ask("connector_write"), Caps({}, {})))

    def test_conform_reports_label_only_separately_and_ok_mode_accepts_it(self):
        with TmpDir() as tmp:
            proj = Path(tmp) / "args"
            shutil.copytree(ARGS, proj, ignore=shutil.ignore_patterns(".vectocheck"))
            self.assertTrue(validate(Project(proj).read()).ok)
            from vectocheck.cli import main as cli
            import io
            from contextlib import redirect_stdout
            with redirect_stdout(io.StringIO()):
                cli(["check", str(proj)])
            vectors = build(Project(proj))
            # A "real program" that gets every decision right but always shows the same card label.
            prog = Path(tmp) / "prog.py"
            prog.write_text(
                "import json, sys\n"
                "sys.path[:0] = " + json.dumps(sys.path) + "\n"
                "from vectocheck.air import check_contract, Interpreter\n"
                "from vectocheck.values import bind_args, to_json\n"
                "c, _ = check_contract(open(" + json.dumps(str(proj / "app.air")) + ").read())\n"
                "msg = json.loads(sys.stdin.readline())\n"
                "fn = c.module.functions[msg['entry']]\n"
                "got = to_json(Interpreter(c, {}).call(msg['entry'], bind_args(fn, msg['args'], c.module)), fn.ret, c.module)\n"
                "ok = got.get('ok') if isinstance(got, dict) else None\n"
                "if isinstance(ok, dict) and ok.get('tag') == 'Ask':\n"
                "    got = {'ok': {'tag': 'Ask', 'args': ['send_message']}}\n"
                "print(json.dumps({'type': 'result', 'result': got}))\n", encoding="utf-8")
            cmd = [sys.executable, str(prog)]
            only = [c["name"] for c in vectors["cases"][:14]]      # the name table: Go, Ask and AlwaysAsk rows
            strict = run_all(vectors, cmd, timeout=30, only=only)
            labels = [r for r in strict if r.label_only]
            self.assertTrue(labels)
            self.assertTrue(all(not r.passed and r.status == "LABEL" for r in labels))
            self.assertTrue(all(r.passed for r in strict if not r.label_only))
            self.assertIn("differ only in a label", summary(strict))
            lenient = run_all(vectors, cmd, timeout=30, only=only, labels="ok")
            self.assertTrue(all(r.passed for r in lenient))


class TestJsonArgumentsExample(unittest.TestCase):
    def test_verifies_and_every_mutant_is_caught(self):
        files = Project(ARGS).read()
        rep = validate(files)
        self.assertTrue(rep.ok, [p.render() for p in rep.problems])
        examples = json.loads(files.examples)
        self.assertLessEqual(len(examples), 10)        # tables keep the entry count small
        m = mutation_check(files.contract, rep.checked, examples)
        self.assertEqual(m.survivors, [])
        self.assertEqual(m.vacuous, [])
        self.assertGreater(m.total, 50)


if __name__ == "__main__":
    unittest.main()
