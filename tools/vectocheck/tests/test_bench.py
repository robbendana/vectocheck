"""The benchmark every new version must beat: check kinds, the baseline ratchet and the gate."""
import json
import shutil
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from vectocheck import bench
from vectocheck.bench import Check, RecordRefused, TaskResult

TIP = bench.TASKS_DIR / "tip-splitter"


def result(tid, passed=(), open_=(), skipped=(), digest="d"):
    r = TaskResult(tid, tid, digest)
    r.checks = ([Check(c, True) for c in passed] + [Check(c, False) for c in open_]
                + [Check(c, False, skipped=True) for c in skipped])
    return r


def baseline(results, version="1.0.0"):
    return bench.make_baseline(results, None, version=version, today="2026-11-28")


class ShippedBenchmark(unittest.TestCase):
    def test_every_task_loads_and_matches_the_baseline_without_engines(self):
        results = bench.run_all(engines=())
        cmp = bench.compare(bench.load_baseline(), results)
        self.assertEqual(cmp.regressions, [])
        self.assertEqual(cmp.solved, [], "an open check passes: run `vectocheck bench record`")
        self.assertEqual((cmp.edited, cmp.added_tasks, cmp.removed_tasks), ([], [], []),
                         "a task changed: run `vectocheck bench record`")
        self.assertFalse(cmp.version_changed, "the version changed: run `vectocheck bench record`")
        self.assertTrue(all(c.startswith(tuple(f"{r.id}::engine/" for r in results)) for c in cmp.skipped))

    def test_frontier_checks_are_open_and_named_as_such(self):
        base = bench.load_baseline()
        open_ = [c for t in base["tasks"].values() for c in t["open"]]
        self.assertTrue(open_, "the benchmark needs open checks for the next version to solve")
        for t in base["tasks"].values():
            for c in t["passed"]:
                self.assertNotIn("frontier-", c, f"{c} passes: drop 'frontier-' from its id")

    def test_history_shows_every_version_beating_the_last(self):
        hist = bench.load_baseline()["history"]
        for prev, cur in zip(hist, hist[1:]):
            if cur["version"] != prev["version"]:
                self.assertTrue(cur["solved"], f"{cur['version']} solved nothing that {prev['version']} left open")
                self.assertGreater(cur["score"], prev["score"])


class Gate(unittest.TestCase):
    def setUp(self):
        self.base = baseline([result("t", ["a", "b"], ["c"])])

    def test_identical_run_matches(self):
        cmp = bench.compare(self.base, [result("t", ["a", "b"], ["c"])], "1.0.0")
        self.assertTrue(cmp.matches)
        self.assertTrue(bench.explain_comparison(cmp, [result("t", ["a", "b"], ["c"])])[0])

    def test_regression_fails_and_cannot_be_recorded(self):
        now = [result("t", ["a"], ["b", "c"])]
        cmp = bench.compare(self.base, now, "1.0.0")
        self.assertEqual(cmp.regressions, ["t::b"])
        ok, lines = bench.explain_comparison(cmp, now)
        self.assertFalse(ok)
        self.assertIn("REGRESSION", "\n".join(lines))
        with self.assertRaises(RecordRefused):
            bench.make_baseline(now, self.base, version="1.0.0")

    def test_a_missing_check_counts_as_a_regression(self):
        self.assertEqual(bench.compare(self.base, [result("t", ["a"], ["c"])], "1.0.0").regressions, ["t::b"])
        self.assertEqual(bench.compare(self.base, [], "1.0.0").regressions, ["t::a", "t::b"])

    def test_retiring_a_check_is_explicit_and_written_down(self):
        now = [result("t", ["a"], ["c"])]
        data = bench.make_baseline(now, self.base, version="1.0.0", retire=["t::b"])
        self.assertEqual(data["history"][-1]["retired"], ["t::b"])
        with self.assertRaises(RecordRefused):
            bench.make_baseline(now, self.base, version="1.0.0", retire=["t::a"])

    def test_unrecorded_improvement_fails_until_recorded(self):
        now = [result("t", ["a", "b", "c"])]
        cmp = bench.compare(self.base, now, "1.0.0")
        self.assertEqual(cmp.solved, ["t::c"])
        self.assertFalse(bench.explain_comparison(cmp, now)[0])
        data = bench.make_baseline(now, self.base, version="1.0.0")
        self.assertTrue(bench.compare(data, now, "1.0.0").matches)

    def test_new_version_must_solve_an_open_check(self):
        same = [result("t", ["a", "b"], ["c"])]
        self.assertFalse(bench.compare(self.base, same, "1.1.0").matches)
        with self.assertRaises(RecordRefused) as e:
            bench.make_baseline(same, self.base, version="1.1.0")
        self.assertIn("must beat", str(e.exception))
        # Adding a new task that passes is not enough: it was never open for 1.0.0.
        with self.assertRaises(RecordRefused):
            bench.make_baseline(same + [result("u", ["x"])], self.base, version="1.1.0")
        better = [result("t", ["a", "b", "c"])]
        data = bench.make_baseline(better, self.base, version="1.1.0")
        self.assertEqual(data["history"][-1]["solved"], ["t::c"])
        self.assertEqual([h["version"] for h in data["history"]], ["1.0.0", "1.1.0"])

    def test_field_report_first_lands_as_an_open_task_then_a_release_solves_it(self):
        with_report = [result("t", ["a", "b"], ["c"]), result("report", [], ["bug/x"])]
        step1 = bench.make_baseline(with_report, self.base, version="1.0.0")
        fixed = [result("t", ["a", "b"], ["c"]), result("report", ["bug/x"])]
        step2 = bench.make_baseline(fixed, step1, version="1.1.0")
        self.assertEqual(step2["history"][-1]["solved"], ["report::bug/x"])

    def test_edited_or_new_tasks_must_be_recorded(self):
        edited = [result("t", ["a", "b"], ["c"], digest="other")]
        self.assertEqual(bench.compare(self.base, edited, "1.0.0").edited, ["t"])
        added = [result("t", ["a", "b"], ["c"]), result("u", ["x"])]
        cmp = bench.compare(self.base, added, "1.0.0")
        self.assertEqual((cmp.added_tasks, cmp.new_checks), (["u"], ["u::x"]))
        self.assertFalse(bench.explain_comparison(cmp, added)[0])

    def test_skipped_checks_are_ignored_by_the_gate_but_never_recorded(self):
        now = [result("t", ["a"], ["c"], skipped=["b"])]
        cmp = bench.compare(self.base, now, "1.0.0")
        self.assertEqual(cmp.regressions, [])
        self.assertTrue(cmp.matches)
        with self.assertRaises(RecordRefused):
            bench.make_baseline(now, self.base, version="1.0.0")


class CheckKinds(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = Path(self._t.name) / "tasks"
        self.task = self.root / "tip"
        shutil.copytree(TIP, self.task)

    def tearDown(self):
        self._t.cleanup()

    def test_task_runs_in_a_copy_and_writes_nothing(self):
        before = bench.task_digest(self.task)
        r = bench.run_task(self.task, engines=())
        self.assertEqual(bench.task_digest(self.task), before)
        self.assertFalse((self.task / "reference" / ".vectocheck").exists())
        self.assertIn("verifies", r.passed)

    def test_digest_changes_with_any_edit(self):
        before = bench.task_digest(self.task)
        (self.task / "holdout.json").write_text((self.task / "holdout.json").read_text() + " ", encoding="utf-8")
        self.assertNotEqual(bench.task_digest(self.task), before)

    def test_planted_bug_text_must_occur_exactly_once(self):
        with self.assertRaises(bench.TaskError):
            bench.plant("a a", {"id": "x", "find": "a", "replace": "b"}, "app.air")
        with self.assertRaises(bench.TaskError):
            bench.plant("abc", {"id": "x", "find": "zzz", "replace": "b"}, "app.air")
        self.assertEqual(bench.plant("abc", {"id": "x", "find": "b", "replace": "B"}, "app.air"), "aBc")

    def test_an_uncaught_bug_is_open(self):
        bugs = [{"id": "harmless", "find": "// Tip splitter.", "replace": "// A tip splitter."}]
        (self.task / "bugs.json").write_text(json.dumps(bugs), encoding="utf-8")
        checks = bench.check_bugs(self.task, {"project": "reference", "bugs": "bugs.json"}, {})
        self.assertEqual([(c.id, c.passed) for c in checks], [("bug/harmless", False)])

    def test_holdout_scores_a_drafted_project_that_does_not_verify_as_zero(self):
        bad = Path(self._t.name) / "draft"
        shutil.copytree(self.task / "reference", bad)
        (bad / "app.air").write_text("module broken version \"0.1.0\"\nfn f(", encoding="utf-8")
        checks = bench.score_project(bad, self.task, "holdout.json")
        self.assertTrue(checks)
        self.assertFalse(any(c.passed for c in checks))

    def test_engine_that_disagrees_with_python_is_caught(self):
        liar = Path(self._t.name) / "liar.py"
        liar.write_text(textwrap.dedent('''
            import json, sys
            for line in sys.stdin:
                print(json.dumps({"result": {"$variant": "Ok", "args": [0]}, "calls": []}))
        '''), encoding="utf-8")
        real = bench._engine_commands()
        orig = bench._engine_commands
        bench._engine_commands = lambda: {"native": ([sys.executable, str(liar)], {}, ""),
                                         "wasm": (None, {}, "not built"),
                                         "ctypes": real["ctypes"] if real["ctypes"][0] else (None, {}, "not built")}
        try:
            checks = {c.id: c for c in bench.check_engines(self.task, {"project": "reference",
                                                                       "cases": ["holdout.json"]}, {})}
        finally:
            bench._engine_commands = orig
        self.assertFalse(checks["engine/native"].passed)
        self.assertIn("differ", checks["engine/native"].detail)
        self.assertFalse(checks["engine/wasm"].passed)
        self.assertIn("not available", checks["engine/wasm"].detail)

    def test_unknown_check_kind_is_a_task_error(self):
        (self.task / "task.json").write_text(json.dumps({"title": "x", "checks": [{"kind": "vibes"}]}), encoding="utf-8")
        with self.assertRaises(bench.TaskError):
            bench.run_task(self.task, engines=())


if __name__ == "__main__":
    unittest.main()
