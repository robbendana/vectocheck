"""Limit 4 (is this what the person meant?) and limit 5 (do the tests keep running?).

Intent: vectocheck_confirm asks concrete, plain-English questions (undecided cases first) and records
the person's answers as examples; a "no" becomes a failing example.
Drift: every export writes a lock, a standalone guard, a CI workflow and a pre-commit hook; the guard
fails when the contract or a generated test changes without verifying and exporting again.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vectocheck import confirm as cf
from vectocheck import guard as g
from vectocheck import hosted
from vectocheck import mcp_server as m
from vectocheck.mutate import mutation_check
from vectocheck.project import Files, Project, validate

FORGE = Path(__file__).resolve().parents[1]
EXPENSE = FORGE / "examples" / "expense_approver"
TOOL_REVIEW = FORGE / "examples" / "tool_review"


def weakened_expense(dst: Path) -> Path:
    """The expense example without its exactly-$500 example, so `> 500` vs `>= 500` is undecided."""
    shutil.copytree(EXPENSE, dst, ignore=shutil.ignore_patterns(".vectocheck", "native", "vectocheck.tests.json"))
    ex = json.loads((dst / "examples.json").read_text(encoding="utf-8"))
    ex = [e for e in ex if e.get("name") != "exactly $500 needs no approval"]
    (dst / "examples.json").write_text(json.dumps(ex, indent=2), encoding="utf-8")
    return dst


def questions(files: Files, corpus=None):
    rep = validate(files)
    ex = json.loads(files.examples)
    survivors = [mm for mm, _ in mutation_check(files.contract, rep.checked, ex, {}).survivors]
    return rep, cf.build(files.contract, rep.checked, ex, {}, survivors, corpus)


def hosted_call(name, **args):
    r = hosted.server().handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": name, "arguments": args}})
    return r["result"]


class TestQuestions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = weakened_expense(Path(self.tmp.name) / "proj")
        self.files = Project(self.p).read()

    def tearDown(self):
        self.tmp.cleanup()

    def test_undecided_boundary_is_asked_first_in_plain_words(self):
        _, qs = questions(self.files)
        self.assertEqual(qs.questions[0].kind, "unpinned")
        at_500 = [q for q in qs.questions if q.kind == "unpinned" and q.args.get("amount") == 500]
        self.assertTrue(at_500, [q.text for q in qs.questions])
        for q in qs.questions:
            for jargon in ("RequiresViolated", "EnsuresViolated", "RuntimeFault", "mutant"):
                self.assertNotIn(jargon, q.text)
        kinds = [q.kind for q in qs.questions]
        self.assertEqual(kinds, sorted(kinds, key=cf.KINDS.index))
        self.assertIn("safety", kinds)
        self.assertGreater(qs.open_must, 0)
        self.assertFalse(qs.done)

    def test_question_ids_are_stable(self):
        _, a = questions(self.files)
        _, b = questions(self.files)
        self.assertEqual([q.id for q in a.questions], [q.id for q in b.questions])

    def test_yes_is_recorded_and_not_asked_again(self):
        rep, qs = questions(self.files)
        q = qs.questions[0]
        new, lines, contra = cf.record(json.loads(self.files.examples), qs,
                                       [{"id": q.id, "agree": True, "person_said": "yes, that's right"}], rep.checked)
        self.assertEqual(contra, [])
        table = [e for e in new if isinstance(e, dict) and str(e.get("table", "")).startswith(cf.CONFIRMED)]
        self.assertEqual(len(table), 1)
        self.assertIn("expect_calls", table[0]["columns"])
        after = Files(self.files.contract, self.files.manifest, json.dumps(new))
        self.assertTrue(validate(after).ok, [p.render() for p in validate(after).problems])
        _, qs2 = questions(after)
        self.assertNotIn(q.id, [x.id for x in qs2.questions])
        self.assertEqual(qs2.confirmed, 1)
        self.assertIn("The person said", table[0]["rows"][0][-1])

    def test_no_becomes_a_failing_example(self):
        rep, qs = questions(self.files)
        q = next(q for q in qs.questions if q.kind == "unpinned" and q.args.get("amount") == 500)
        new, lines, contra = cf.record(json.loads(self.files.examples), qs, [{
            "id": q.id, "agree": False, "person_said": "no, $500 should need approval too",
            "expect_calls": ["boss.approve", "clock.today", "ledger.save"]}], rep.checked)
        self.assertEqual(contra, [q.id])
        after = Files(self.files.contract, self.files.manifest, json.dumps(new))
        self.assertFalse(validate(after).ok)
        text, _ = m.tool_verify({"contract": after.contract, "manifest": after.manifest, "examples": after.examples})
        self.assertIn("the contract is wrong there, not the example", text)
        fixed = Files(after.contract.replace("amount > 500", "amount >= 500"), after.manifest, after.examples)
        self.assertTrue(validate(fixed).ok, [p.render() for p in validate(fixed).problems])

    def test_answers_are_checked(self):
        rep, qs = questions(self.files)
        ex = json.loads(self.files.examples)
        q = qs.questions[0]
        bad = [
            [],
            [{"id": "nope", "agree": True, "person_said": "yes"}],
            [{"id": q.id, "agree": True}],
            [{"id": q.id, "agree": True, "person_said": "   "}],
            [{"id": q.id, "agree": "yes", "person_said": "yes"}],
            [{"id": q.id, "agree": True, "person_said": "yes", "expect": {"ok": None}}],
            [{"id": q.id, "agree": False, "person_said": "no"}],
            [{"id": q.id, "agree": False, "person_said": "no", "expect": {"maybe": 1}}],
            [{"id": q.id, "agree": False, "person_said": "no", "expect_calls": ["mail.send"]}],
            [{"id": q.id, "agree": True, "person_said": "yes"}, {"id": q.id, "agree": True, "person_said": "yes"}],
        ]
        for answers in bad:
            with self.assertRaises(cf.ConfirmError, msg=answers):
                cf.record(ex, qs, answers, rep.checked)

    def test_hand_edited_table_is_refused(self):
        rep, qs = questions(self.files)
        ex = json.loads(self.files.examples)
        new, _, _ = cf.record(ex, qs, [{"id": qs.questions[0].id, "agree": True, "person_said": "yes"}], rep.checked)
        t = next(e for e in new if isinstance(e, dict) and str(e.get("table", "")).startswith(cf.CONFIRMED))
        t["columns"] = t["columns"][:-1]
        _, qs2 = questions(Files(self.files.contract, self.files.manifest, json.dumps(ex)))
        with self.assertRaises(cf.ConfirmError):
            cf.record(new, qs2, [{"id": qs2.questions[1].id, "agree": True, "person_said": "yes"}], rep.checked)

    def test_surprising_real_values(self):
        files = Project(TOOL_REVIEW).read()
        names = [ln.strip() for ln in (TOOL_REVIEW / "tool_names.txt").read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.startswith("#")]
        _, qs = questions(files, {"entry": "review", "arg": "name", "values": names})
        surprising = [q for q in qs.questions if q.kind == "surprising"]
        self.assertTrue(surprising)
        self.assertTrue(all("looks like" in q.text for q in surprising))
        example_names = {c["args"]["name"] for c in cf._cases(json.loads(files.examples))
                         if isinstance(c.get("args"), dict)}
        self.assertFalse({q.args["name"] for q in surprising} & example_names)

    def test_words_split_like_the_contract(self):
        self.assertEqual(cf.words("HTTPFetchStatus"), {"http", "fetch", "status"})
        self.assertEqual(cf.words("get_and_send_all"), {"get", "send"})


class TestPutToAVibeCoder(unittest.TestCase):
    """The questions as a person who doesn't read code gets them: a moment first and names last, the
    impact on their real list, only real decisions, the riskiest answered on their own, and how many
    questions the rules will cause."""

    def setUp(self):
        self.files = Project(TOOL_REVIEW).read()
        self.names = [ln.strip() for ln in (TOOL_REVIEW / "tool_names.txt").read_text(encoding="utf-8").splitlines()
                      if ln.strip() and not ln.startswith("#")]
        self.rep, self.qs = questions(self.files, {"entry": "review", "arg": "name", "values": self.names})

    def test_moment_first_names_last(self):
        for q in self.qs.decisions:
            text = q.plain()
            self.assertFalse(text.startswith("If someone runs"), text)
            self.assertNotIn("review(", text)
            self.assertIn("review(", q.for_ai)
            self.assertEqual(len(q.choices), 2)
        out = cf.render(self.qs)
        first = next(ln for ln in out.splitlines() if ln.startswith("1. "))
        self.assertLess(first.index("Today:"), first.index("[id "))

    def test_friction_impact_and_overall_from_the_real_list(self):
        n = len(self.names)
        self.assertIn(f"on your {n} real names", self.qs.friction)
        self.assertIn("need a person's OK", self.qs.friction)      # this contract's outcomes include Ask
        self.assertIn(f"none of your {n} real names changes", self.qs.overall)
        self.assertTrue(all(f"of your {n} real names" in q.impact for q in self.qs.decisions), 
                        [q.impact for q in self.qs.decisions])
        _, bare = questions(self.files)
        self.assertEqual(bare.friction, "")
        self.assertIn("No real list was given", cf.render(bare))

    def test_friction_is_not_about_approvals(self):
        """Any contract: the line uses the contract's own outcome words and outside actions."""
        with tempfile.TemporaryDirectory() as tmp:
            files = Project(weakened_expense(Path(tmp) / "proj")).read()
        rep = validate(files)
        vals = ["meals", "travel", "equipment", "gifts", "meals", "travel"]
        _, qs = questions(files, {"entry": "submit_expense", "arg": "category", "values": vals,
                                  "args": {"amount": 900, "note": "x"},
                                  "mocks": {"boss.approve": [{"ok": True}], "clock.today": {"ok": "2026-11-28"},
                                            "ledger.save": [{"ok": None}]}})
        self.assertIn("on your 6 real categories", qs.friction)
        self.assertNotIn("ask the person", qs.friction)
        self.assertIn("rejected", qs.friction)
        self.assertIn("ledger save on", qs.friction)
        self.assertIn("boss approve on", qs.friction)

    def test_notices_need_no_answer(self):
        fyi = {q.kind: q for q in self.qs.fyi}
        self.assertIn("safety", fyi)              # an empty name is simply refused
        self.assertEqual(fyi["safety"].args["name"], "")
        self.assertIn("surprising", fyi)          # a more careful answer than its lookalike
        self.assertIn("Recommended: keep it", fyi["surprising"].you_see)
        self.assertLessEqual(len(cf.render(self.qs).split("For your info")[0].splitlines()),
                             4 + cf.MAX_DECISIONS + 1)
        yes = [{"id": q.id, "agree": True, "person_said": f"yes to {i}"} for i, q in enumerate(self.qs.decisions)]
        new, _, _ = cf.record(json.loads(self.files.examples), self.qs, yes, self.rep.checked)
        _, after = questions(Files(self.files.contract, self.files.manifest, json.dumps(new)),
                             {"entry": "review", "arg": "name", "values": self.names})
        self.assertEqual(after.open_must, 0)
        self.assertTrue(after.done)

    def test_riskiest_need_their_own_answer(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = Project(weakened_expense(Path(tmp) / "proj")).read()
        rep, qs = questions(files)
        alone = [q for q in qs.decisions if q.alone]
        self.assertTrue(1 <= len(alone) <= cf.MAX_ALONE)
        self.assertEqual(qs.decisions[0], alone[0])
        self.assertIn("ANSWER ON ITS OWN", cf.render(qs))
        other = next(q for q in qs.decisions if not q.alone)
        ex = json.loads(files.examples)
        for blanket in ("all yes", "Yes to all", "yes except 4", "looks good"):
            with self.assertRaises(cf.ConfirmError, msg=blanket) as e:
                cf.record(ex, qs, [{"id": alone[0].id, "agree": True, "person_said": blanket}], rep.checked)
            self.assertIn("on its own", str(e.exception))
        with self.assertRaises(cf.ConfirmError):      # the same words as another answer
            cf.record(ex, qs, [{"id": alone[0].id, "agree": True, "person_said": "yes"},
                               {"id": other.id, "agree": True, "person_said": "yes"}], rep.checked)
        _, lines, _ = cf.record(ex, qs, [{"id": alone[0].id, "agree": True, "person_said": "A, keep it"},
                                         {"id": other.id, "agree": True, "person_said": "yes"}], rep.checked)
        self.assertEqual(len(lines), 2)

    def test_one_table_one_question(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = weakened_expense(Path(tmp) / "proj")
            ex = json.loads((p / "examples.json").read_text(encoding="utf-8"))
            ex.append({"table": "small lunches skip approval", "entry": "submit_expense",
                       "says": "A ${amount} lunch is saved and nobody is asked.",
                       "args": {"category": "meals", "note": "team lunch"},
                       "mocks": {"clock.today": {"ok": "2026-11-28"}, "ledger.save": [{"ok": None}]},
                       "expect": {"ok": {"tag": "Saved", "args": ["2026-11-28/team lunch"]}},
                       "forbid_calls": ["boss.approve"], "columns": ["amount"], "rows": [[10], [20], [30]]})
            (p / "examples.json").write_text(json.dumps(ex), encoding="utf-8")
            files = Project(p).read()
        rep, qs = questions(files)
        lead = next(q for q in qs.questions if q.group and "small lunches" in q.moment)
        self.assertEqual(len(lead.group), 3)
        self.assertIn("These 3 work the same way", lead.moment)
        self.assertEqual(sum(1 for q in qs.decisions if set(q.group) == set(lead.group)), 1)
        new, lines, _ = cf.record(json.loads(files.examples), qs,
                                  [{"id": lead.id, "agree": True, "person_said": "yes, small lunches are fine"}],
                                  rep.checked)
        self.assertEqual(len(lines), 3)
        self.assertTrue(validate(Files(files.contract, files.manifest, json.dumps(new))).ok)


class TestConfirmTools(unittest.TestCase):
    def test_local_tool_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = weakened_expense(Path(tmp) / "proj")
            t, d = m.tool_confirm({"project": str(p)})
            self.assertTrue(d["questions"])
            self.assertIn("never answer for them", t)
            q = d["questions"][0]
            t, d = m.tool_confirm({"project": str(p), "answers": [
                {"id": q["id"], "agree": True, "person_said": "yes"}]})
            self.assertEqual(d["recorded"], 1)
            self.assertTrue(d["verified_after"])
            t, d = m.tool_verify({"project": str(p)})
            self.assertEqual(d["confirmed"], 1)
            step = {c["step"]: c["status"] for c in d["checklist"]}
            self.assertEqual(step["confirmed"], "yours")

    def test_verify_keeps_confirmed_open_until_someone_answers(self):
        t, d = m.tool_verify({"project": str(EXPENSE)})
        self.assertEqual({c["step"]: c["status"] for c in d["checklist"]}["confirmed"], "open")

    def test_explain_ends_with_questions(self):
        t, d = m.tool_explain({"project": str(EXPENSE)})
        self.assertIn("## Questions to ask the person", t)
        self.assertTrue(d["questions"])

    def test_hosted_confirm_returns_the_new_examples(self):
        f = Project(EXPENSE).read()
        texts = {"contract": f.contract, "manifest": f.manifest, "examples": f.examples}
        r = hosted_call("vectocheck_confirm", **texts)
        self.assertFalse(r.get("isError"), r)
        q = r["structuredContent"]["questions"][0]
        r = hosted_call("vectocheck_confirm", **texts, answers=[{"id": q["id"], "agree": True, "person_said": "yes"}])
        self.assertFalse(r.get("isError"), r)
        new = r["structuredContent"]["examples"]
        self.assertIn(cf.CONFIRMED, new)
        r = hosted_call("vectocheck_confirm", **texts, values="not a list")
        self.assertTrue(r["isError"])
        r = hosted_call("vectocheck_explain", **texts)
        self.assertIn("Questions to ask the person", r["content"][0]["text"])


class TestDriftGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.p = self.repo / "rules"
        shutil.copytree(EXPENSE, self.p, ignore=shutil.ignore_patterns(".vectocheck", "native", "vectocheck.tests.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def export(self, **extra):
        return m.tool_export_tests({"project": str(self.p), "language": "python",
                                    "out": str(self.repo / "tests" / "contract"), **extra})

    def run_guard(self):
        return subprocess.run([sys.executable, "-I", str(self.p / g.GUARD)], capture_output=True, text=True)

    def test_export_installs_everything_and_the_guard_passes(self):
        t, d = self.export()
        self.assertIn("Drift guard", t)
        lock = json.loads((self.p / g.LOCK).read_text(encoding="utf-8"))
        self.assertEqual(lock["format"], g.LOCK_FORMAT)
        self.assertEqual(lock["source"], Project(self.p).read().digest())
        self.assertEqual(lock["exports"][0]["repo_dir"], "tests/contract")
        wf = self.repo / ".github" / "workflows" / "vectocheck-expense-approver.yml"
        text = wf.read_text(encoding="utf-8")
        self.assertIn("python3 rules/vectocheck_guard.py", text)
        self.assertIn("unittest discover -s tests/contract", text)
        hook = (self.repo / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        self.assertIn(g.HOOK_MARK, hook)
        r = self.run_guard()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("VectoCheck guard OK", r.stdout)
        sh_bin = shutil.which("sh") or (
            r"C:\Program Files\Git\bin\sh.exe" if Path(r"C:\Program Files\Git\bin\sh.exe").is_file() else None
        )
        if sh_bin:
            hr = subprocess.run([sh_bin, ".git/hooks/pre-commit"], cwd=self.repo, capture_output=True, text=True)
            self.assertEqual(hr.returncode, 0, hr.stdout + hr.stderr)
        # exporting again changes nothing
        before = (self.p / g.LOCK).read_text(encoding="utf-8")
        self.export()
        self.assertEqual(before, (self.p / g.LOCK).read_text(encoding="utf-8"))

    def test_contract_change_without_reexport_fails(self):
        self.export()
        c = self.p / "app.air"
        c.write_text(c.read_text(encoding="utf-8") + "\n// a later edit, never verified or exported\n", encoding="utf-8")
        r = self.run_guard()
        self.assertEqual(r.returncode, 1)
        self.assertIn("app.air changed", r.stdout)
        self.assertIn("Ask your AI", r.stdout)
        ok, lines = g.check(self.p)            # the in-process check says exactly the same
        self.assertFalse(ok)
        self.assertEqual("\n".join(lines), r.stdout.strip())
        _, d = m.tool_verify({"project": str(self.p)})
        self.assertFalse(d["guard_ok"])
        self.assertEqual({c["step"]: c["status"] for c in d["checklist"]}["tests"], "open")

    def test_hand_edited_generated_test_fails(self):
        self.export()
        t = self.repo / "tests" / "contract" / "test_vectocheck_contract.py"
        t.write_text(t.read_text(encoding="utf-8") + "\n# skip the failing one\n", encoding="utf-8")
        r = self.run_guard()
        self.assertEqual(r.returncode, 1)
        self.assertIn("was edited or is out of date", r.stdout)
        self.assertIn("fix the code instead", r.stdout)
        t.unlink()
        self.assertIn("is missing", self.run_guard().stdout)

    def test_windows_line_endings_still_match(self):
        self.export()
        for name in ("app.air", "examples.json"):
            f = self.p / name
            f.write_bytes(f.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        self.assertEqual(self.run_guard().returncode, 0)

    def test_someone_elses_hook_and_workflow_are_left_alone(self):
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\nnpm run lint\n", encoding="utf-8")
        wf = self.repo / ".github" / "workflows" / "vectocheck-expense-approver.yml"
        wf.parent.mkdir(parents=True)
        wf.write_text("name: mine\n", encoding="utf-8")
        t, d = self.export()
        self.assertEqual(hook.read_text(encoding="utf-8"), "#!/bin/sh\nnpm run lint\n")
        self.assertEqual(wf.read_text(encoding="utf-8"), "name: mine\n")
        self.assertIn("add this line", d["guard"]["hook"])
        self.assertIn("vectocheck_guard.py", d["guard"]["workflow_text"])

    def test_guard_off_and_custom_command(self):
        self.export(guard=False)
        self.assertFalse((self.p / g.LOCK).exists())
        self.export(test_command="make contract-tests")
        self.assertIn("make contract-tests",
                      (self.repo / ".github" / "workflows" / "vectocheck-expense-approver.yml").read_text(encoding="utf-8"))
        with self.assertRaises(m.ToolError):
            m.tool_export_tests({"project": str(self.p), "language": "python", "out": "t", "test_command": "a\nb"})

    def test_check_mode_runs_the_guard(self):
        self.export()
        t, d = m.tool_export_tests({"project": str(self.p), "check": True})
        self.assertTrue(d["guard_ok"])
        (self.p / "examples.json").write_text((self.p / "examples.json").read_text(encoding="utf-8") + " ",
                                              encoding="utf-8")
        t, d = m.tool_export_tests({"project": str(self.p), "check": True})
        self.assertFalse(d["guard_ok"])


class TestHostedDriftGuard(unittest.TestCase):
    def texts(self):
        f = Project(EXPENSE).read()
        return {"contract": f.contract, "manifest": f.manifest, "examples": f.examples}

    def test_hosted_export_returns_a_working_guard(self):
        r = hosted_call("vectocheck_export_tests", **self.texts(), language="python", project_path="contract",
                        tests_path="app/tests")
        self.assertFalse(r.get("isError"), r)
        d = r["structuredContent"]
        self.assertIn("contract/vectocheck.lock.json", d["guard_files"])
        self.assertIn(".github/workflows/vectocheck-expense-approver.yml", d["guard_files"])
        self.assertIn("app/tests/test_vectocheck_contract.py", d["generated"])
        self.assertIn("contract/vectocheck_guard.py || exit 1", d["pre_commit_hook"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, text in {**d["generated"], **d["guard_files"]}.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            for name, key in (("app.air", "contract"), ("vectocheck.json", "manifest"), ("examples.json", "examples")):
                (root / "contract" / name).write_text(self.texts()[key], encoding="utf-8")
            r2 = subprocess.run([sys.executable, "-I", str(root / "contract" / g.GUARD)], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stdout)
        # a second language keeps the first in the same lock
        lock = d["guard_files"]["contract/vectocheck.lock.json"]
        r = hosted_call("vectocheck_export_tests", **self.texts(), language="go", project_path="contract",
                        tests_path="app/go", lock=lock)
        self.assertFalse(r.get("isError"), r)
        new = json.loads(r["structuredContent"]["guard_files"]["contract/vectocheck.lock.json"])
        self.assertEqual(sorted(e["language"] for e in new["exports"]), ["go", "python"])
        self.assertIn("app/tests/test_vectocheck_contract.py", r["structuredContent"]["generated"])

    def test_hosted_paths_must_stay_in_the_repo(self):
        for bad in ("../outside", "/etc", "a/../../b"):
            r = hosted_call("vectocheck_export_tests", **self.texts(), language="python", project_path=bad)
            self.assertTrue(r["isError"], bad)
        r = hosted_call("vectocheck_export_tests", **self.texts(), language="python", test_command="x\ny")
        self.assertTrue(r["isError"])
        r = hosted_call("vectocheck_export_tests", **self.texts(), language="python", lock="{not json")
        self.assertTrue(r["isError"])


class TestGeneratedFiles(unittest.TestCase):
    def test_commands_per_language(self):
        self.assertEqual(g.default_command("rust", "crate/tests", ["vectocheck_contract.rs", "vectocheck/glue.rs"]),
                         "cargo test --manifest-path crate/Cargo.toml --test vectocheck_contract")
        self.assertEqual(g.default_command("go", "svc", []), "cd svc && go test ./...")
        self.assertIn("--experimental-strip-types", g.default_command("typescript", "t", ["vectocheck_contract.test.ts"]))
        self.assertIsNone(g.default_command("json", "x", []))
        self.assertEqual(g._q("my tests"), "'my tests'")

    def test_workflow_is_plain_and_read_only(self):
        e = g.entry("typescript", "t", "web/t", {"vectocheck_contract.test.ts": "x"}, "observed", "text", None, None)
        text = g.workflow("My App!", "rules", [e])
        self.assertIn("name: vectocheck-my-app", text)
        self.assertIn("contents: read", text)
        self.assertIn("actions/setup-node@v4", text)
        self.assertTrue(text.startswith(g.WORKFLOW_MARK))

    def test_guard_script_is_standard_library_only(self):
        import ast
        tree = ast.parse(g.GUARD_SCRIPT)
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        self.assertLessEqual(mods, {"hashlib", "json", "os", "sys"})


if __name__ == "__main__":
    unittest.main()
