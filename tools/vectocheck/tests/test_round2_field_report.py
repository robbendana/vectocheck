"""Round 2 of the VectoBots field report: "go or ask only, any card kind" (ok_kind), export and guard rough
edges (out-of-repo folders, stale CI steps, what --guard installs, Rust program crates), duplicate `says`."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vectocheck import export, guard as g, history, mcp_server as m
from vectocheck import native_tests as nt
from vectocheck.air import check_contract
from vectocheck.cli import main as cli
from vectocheck.corpus import CorpusError, run_corpus
from vectocheck.examples import expand_examples, run_example, run_examples
from vectocheck.mutate import mutation_check
from vectocheck.project import Project, validate
from vectocheck.testvectors import build
from _helpers import FORGE, TmpDir

ROOT = FORGE.parents[1]
KINDS = ROOT / "benchmark" / "tasks" / "vectobots-go-or-ask" / "reference"
SRC = (KINDS / "app.air").read_text(encoding="utf-8")
CHECKED, _ = check_contract(SRC)


def case(name, expect, entry="review"):
    return {"name": name, "entry": entry, "args": {"name": name}, "expect": expect}


class TestOkKind(unittest.TestCase):
    def test_any_card_kind_passes_and_the_wrong_outcome_fails(self):
        self.assertTrue(run_example(CHECKED, case("send_email", {"ok_kind": "Ask"})).passed)
        self.assertTrue(run_example(CHECKED, case("delete_item", {"ok_kind": "Ask"})).passed)
        self.assertTrue(run_example(CHECKED, case("get_items", {"ok_kind": "Go"})).passed)
        r = run_example(CHECKED, case("get_and_send_all", {"ok_kind": "Go"}))
        self.assertFalse(r.passed)
        self.assertIn("expected Go (any details), got", r.detail)
        self.assertFalse(run_example(CHECKED, case("get_items", {"ok_kind": "Ask"})).passed)
        # an err is not any kind of ok
        self.assertFalse(run_example(CHECKED, {**case("", {"ok_kind": "Ask"}), "args": {"name": ""}}).passed)

    def test_it_must_name_a_variant_of_the_result_union(self):
        r = run_example(CHECKED, case("x", {"ok_kind": "Maybe"}))
        self.assertFalse(r.passed)
        self.assertIn("must name one of Go, Ask", r.detail)
        r = run_example(CHECKED, case("x", {"ok_kind": 3}))
        self.assertIn("must name one of", r.detail)

    def test_it_needs_a_result_with_a_union(self):
        c, _ = check_contract('module t version "0.1.0"\nfn f(n: Int32) -> Result[Int32, String]\n  effects []\n{\n  return Ok(n)\n}\n')
        r = run_example(c, {"name": "a", "entry": "f", "args": {"n": 1}, "expect": {"ok_kind": "Go"}})
        self.assertFalse(r.passed)
        self.assertIn("needs a function that returns Result[<a Union type>", r.detail)

    def test_a_table_covers_every_card_kind_in_one_place(self):
        rows = [[n, {"ok_kind": "Ask"}] for n in ("send_email", "delete_item", "pay_order", "share_file", "whoami")]
        t = {"table": "all of these ask", "entry": "review", "says": "{name} asks", "columns": ["name", "expect"],
             "rows": rows}
        results, problems = run_examples(CHECKED, [t])
        self.assertEqual(problems, [])
        self.assertTrue(all(r.passed for r in results), [r.detail for r in results if not r.passed])
        self.assertEqual(len(results), 5)

    def test_the_benchmark_reference_verifies_and_is_fully_pinned(self):
        files = Project(KINDS).read()
        rep = validate(files)
        self.assertTrue(rep.ok, [p.render() for p in rep.problems[:3]])
        mut = mutation_check(files.contract, rep.checked, json.loads(files.examples))
        self.assertEqual(mut.survivors, [])
        self.assertEqual(mut.vacuous, [])
        self.assertGreater(len(mut.label_only), 0)         # label changes are not gaps, and are said so
        self.assertIn("not gaps", mut.render())

    def test_a_real_gap_is_still_a_survivor(self):
        # Only the Go rows: a send word that no example asks about can be dropped without anyone noticing.
        ex = [{"table": "reads", "entry": "review", "says": "{name} goes", "columns": ["name", "expect"],
               "rows": [["get_items", {"ok_kind": "Go"}], ["list_items", {"ok_kind": "Go"}]]}]
        mut = mutation_check(SRC, CHECKED, ex)
        self.assertGreater(len(mut.survivors), 0)

    def test_corpus_accepts_it(self):
        rep = run_corpus(CHECKED, "review", "name", ["send_email", "delete_item", "get_items"], expect={"ok_kind": "Ask"})
        self.assertEqual(rep.mismatches, ["get_items"])
        with self.assertRaises(CorpusError):
            run_corpus(CHECKED, "review", "name", ["x"], expect={"ok_kind": "Maybe"})

    def test_vectors_carry_it_and_conform_judges_it(self):
        v = build(Project(KINDS))
        kinds = [c["expect"] for c in v["cases"] if "ok_kind" in c["expect"]]
        self.assertGreater(len(kinds), 50)
        from vectocheck.conform import Caps, judge
        c = {"forbid_calls": [], "expect": {"ok_kind": "Ask"}, "observed_calls": [], "expect_calls": None}
        for got in ({"ok": "Ask"}, {"ok": {"tag": "Ask", "args": ["delete"]}}):
            self.assertIsNone(judge(c, got, Caps({}, {})))
        self.assertIn("any details", judge(c, {"ok": "Go"}, Caps({}, {})))
        self.assertIn("any details", judge(c, {"err": "no"}, Caps({}, {})))


# ------------------------------------------------------------------ the generated tests, in every language
def lookup(vectors: dict, flip: bool) -> dict:
    """name -> the result the 'real program' gives. flip: every Ask becomes Go, so the tests must fail."""
    out = {}
    for c in vectors["cases"]:
        res = c["observed_result"]
        if flip and isinstance(res, dict) and isinstance(res.get("ok"), dict) and res["ok"].get("tag") == "Ask":
            res = {"ok": "Go"}
        out[c["args"]["name"]] = res
    return out


def glue(lang: str, table: dict) -> str:
    j = json.dumps(table)
    if lang == "python":
        return f"import json\nT = json.loads({json.dumps(j)})\n\ndef run(entry, args, caps):\n    return T[args['name']]\n"
    if lang == "typescript":
        return (f"import type {{ Caps, Json }} from \"./vectocheck_contract.test.ts\";\nconst T: any = JSON.parse({json.dumps(j)});\n"
                "export function run(entry: string, args: { [k: string]: Json }, caps: Caps): Json {\n"
                "  return T[args.name as string];\n}\n")
    if lang == "go":
        pkg = "vectocheckdemo"
        return (f"package {pkg}\n\nimport \"encoding/json\"\n\nconst table = {json.dumps(j)}\n\n"
                "func VectoCheckRun(entry string, args map[string]any, caps *Caps) map[string]any {\n"
                "\tvar t map[string]map[string]any\n\t_ = json.Unmarshal([]byte(table), &t)\n"
                "\treturn t[args[\"name\"].(string)]\n}\n")
    arms = "\n".join(f"        {nt._rs_str(k)} => {nt._rs_val(v)}," for k, v in table.items())
    return (f"use super::{{obj, Caps, Value}};\n\npub fn run(_entry: &str, args: &Value, _caps: &mut Caps) -> Value {{\n"
            f"    match args.get(\"name\").and_then(|v| v.as_str()).unwrap_or(\"\") {{\n{arms}\n"
            "        _ => Value::err(Value::str(\"unknown\")),\n    }\n}\n")


def run_lang(lang: str, folder: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(folder), "GOFLAGS": "-mod=mod"}
    if lang == "python":
        return subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(folder), "-p", "test_*.py"],
                              capture_output=True, text=True, env=env, timeout=120)
    if lang == "typescript":
        return subprocess.run(["node", "--experimental-strip-types", "--test"], cwd=folder, capture_output=True,
                              text=True, timeout=120)
    if lang == "go":
        return subprocess.run(["go", "test", "./..."], cwd=folder, capture_output=True, text=True, timeout=300, env=env)
    return subprocess.run(["cargo", "test", "--quiet"], cwd=folder, capture_output=True, text=True, timeout=600)


class TestOkKindInEveryLanguage(unittest.TestCase):
    def check_lang(self, lang: str):
        v = build(Project(KINDS))
        for flip in (False, True):
            with TmpDir() as t:
                folder = Path(t)
                if lang == "go":
                    (folder / "go.mod").write_text("module vectocheckdemo\n\ngo 1.21\n", encoding="utf-8")
                if lang == "rust":
                    (folder / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n'
                                                       "publish = false\n[dependencies]\n", encoding="utf-8")
                    (folder / "src").mkdir()
                    (folder / "src" / "lib.rs").write_text("", encoding="utf-8")
                    out = folder / "tests"
                else:
                    out = folder
                gen, gl = nt.render(v, lang, nt.Options(go_package="vectocheckdemo"))
                for rel, text in gen.items():
                    (out / rel).parent.mkdir(parents=True, exist_ok=True)
                    (out / rel).write_text(text, encoding="utf-8")
                gname = next(iter(gl))
                (out / gname).parent.mkdir(parents=True, exist_ok=True)
                (out / gname).write_text(glue(lang, lookup(v, flip)), encoding="utf-8")
                r = run_lang(lang, folder)
                if flip:
                    self.assertNotEqual(r.returncode, 0, f"{lang}: Ask answered as Go must fail the tests")
                    self.assertIn("any details", r.stdout + r.stderr)
                else:
                    self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-3000:])

    def test_python(self):
        self.check_lang("python")

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_typescript(self):
        self.check_lang("typescript")

    @unittest.skipUnless(shutil.which("go"), "go not installed")
    def test_go(self):
        self.check_lang("go")

    @unittest.skipUnless(shutil.which("cargo"), "cargo not installed")
    def test_rust(self):
        self.check_lang("rust")


# ------------------------------------------------------------------ export and guard
def make_repo(tmp: str) -> tuple[Path, Path]:
    repo = Path(tmp) / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    p = repo / "rules"
    shutil.copytree(FORGE / "examples" / "expense_approver", p,
                    ignore=shutil.ignore_patterns(".vectocheck", "native", "vectocheck.tests.json", "target"))
    return repo, p


def exp(p: Path, out: Path, lang="python", **extra):
    return m.tool_export_tests({"project": str(p), "language": lang, "out": str(out), **extra})


class TestExportRoughEdges(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo, self.p = make_repo(self.tmp.name)
        self.outside = Path(self.tmp.name) / "elsewhere"

    def tearDown(self):
        self.tmp.cleanup()

    def lock(self):
        return json.loads((self.p / g.LOCK).read_text(encoding="utf-8"))

    def test_a_folder_outside_the_repo_is_written_but_never_recorded_in_the_lock_or_ci(self):
        t, d = exp(self.p, self.outside)
        self.assertTrue((self.outside / "test_vectocheck_contract.py").is_file())
        self.assertIn("outside this project's git repository", t)
        self.assertEqual(self.lock()["exports"], [])
        wf = (self.repo / ".github" / "workflows" / "vectocheck-expense-approver.yml").read_text(encoding="utf-8")
        self.assertNotIn(str(self.outside), wf)
        self.assertNotIn("elsewhere", wf)
        self.assertNotIn("..", wf)
        self.assertFalse((self.p / export.EXPORTS).exists() and "elsewhere" in (self.p / export.EXPORTS).read_text())
        ok, lines = g.check(self.p)
        self.assertTrue(ok, lines)

    def test_a_recorded_folder_that_later_leaves_the_repo_is_dropped_not_pointed_at(self):
        exp(self.p, self.repo / "tests" / "contract")
        rec = json.loads((self.p / export.EXPORTS).read_text(encoding="utf-8"))
        rec["exports"].append({**rec["exports"][0], "out": str(self.outside)})     # an older run recorded it
        (self.p / export.EXPORTS).write_text(json.dumps(rec), encoding="utf-8")
        self.outside.mkdir()
        (self.outside / "test_vectocheck_contract.py").write_text("x", encoding="utf-8")
        g_ = export.install_guard(Project(self.p))
        self.assertEqual([e["repo_dir"] for e in self.lock()["exports"]], ["tests/contract"])
        self.assertEqual(len(g_["skipped"]), 1)
        self.assertEqual(len(json.loads((self.p / export.EXPORTS).read_text())["exports"]), 1)

    def test_exporting_again_to_a_new_folder_replaces_the_old_ci_step(self):
        exp(self.p, self.repo / "tests" / "one")
        t, d = exp(self.p, self.repo / "tests" / "two")
        self.assertEqual([e["repo_dir"] for e in self.lock()["exports"]], ["tests/two"])
        wf = (self.repo / ".github" / "workflows" / "vectocheck-expense-approver.yml").read_text(encoding="utf-8")
        self.assertIn("tests/two", wf)
        self.assertNotIn("tests/one", wf)
        self.assertIn("no longer tracked", t)
        self.assertTrue((self.repo / "tests" / "one" / "test_vectocheck_contract.py").is_file())  # nothing deleted

    def test_add_keeps_both_folders(self):
        exp(self.p, self.repo / "tests" / "one")
        exp(self.p, self.repo / "tests" / "two", add=True)
        self.assertEqual(sorted(e["repo_dir"] for e in self.lock()["exports"]), ["tests/one", "tests/two"])

    def test_a_removed_folder_drops_out_of_the_lock(self):
        exp(self.p, self.repo / "tests" / "one")
        exp(self.p, self.repo / "tests" / "two", add=True)
        shutil.rmtree(self.repo / "tests" / "one")
        export.install_guard(Project(self.p))
        self.assertEqual([e["repo_dir"] for e in self.lock()["exports"]], ["tests/two"])

    def test_different_languages_are_not_replaced(self):
        exp(self.p, self.repo / "tests" / "py")
        exp(self.p, self.repo / "tests" / "ts", lang="typescript")
        self.assertEqual(sorted(e["language"] for e in self.lock()["exports"]), ["python", "typescript"])


class TestGuardSaysWhatItInstalls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo, self.p = make_repo(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_plan_is_plain_and_written_before_anything_is(self):
        plan = "\n".join(export.guard_plan(Project(self.p)))
        for word in ("vectocheck.lock.json", "vectocheck_guard.py", "pre-commit", "on every push"):
            self.assertIn(word, plan)
        self.assertIn("Say 'no commit check' to skip it", plan)
        self.assertFalse((self.repo / ".git" / "hooks" / "pre-commit").exists())
        self.assertFalse((self.p / g.LOCK).exists())

    def test_preview_writes_nothing(self):
        t, d = m.tool_export_tests({"project": str(self.p), "language": "python", "out": str(self.repo / "t"),
                                    "preview": True})
        self.assertTrue(d["preview"])
        self.assertIn("pre-commit", t)
        self.assertFalse((self.repo / "t").exists())
        self.assertFalse((self.repo / ".git" / "hooks" / "pre-commit").exists())

    def test_no_hook_means_no_hook(self):
        t, d = exp(self.p, self.repo / "t", hook=False)
        self.assertFalse((self.repo / ".git" / "hooks" / "pre-commit").exists())
        self.assertIn("not installed", d["guard"]["hook"])
        self.assertIn("No commit check", t)

    def test_an_existing_hook_is_named_as_left_alone(self):
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
        plan = "\n".join(export.guard_plan(Project(self.p)))
        self.assertIn("left exactly as it is", plan)

    def test_the_result_tells_the_person_what_was_added(self):
        t, d = exp(self.p, self.repo / "t")
        self.assertIn("What was added, in plain words", t)
        self.assertIn(".git/hooks/pre-commit", t)

    def test_cli_lists_first_then_installs_and_plan_only_writes_nothing(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli(["check", str(self.p)])
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli(["export-tests", str(self.p), "--lang", "python", "--out", str(self.repo / "t"), "--guard-plan"])
        self.assertEqual(code, 0)
        self.assertIn("Nothing was written", buf.getvalue())
        self.assertFalse((self.repo / "t").exists())
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli(["export-tests", str(self.p), "--lang", "python", "--out", str(self.repo / "t"), "--guard"])
        out = buf.getvalue()
        self.assertEqual(code, 0, out)
        self.assertLess(out.index("will add these"), out.index("drift guard:"))
        self.assertIn("CI runs", out)


# ------------------------------------------------------------------ Rust program crates
class TestRustCrates(unittest.TestCase):
    def test_commands(self):
        files = ["vectocheck_contract.rs", "vectocheck/glue.rs"]
        self.assertEqual(g.rust_command("crate/tests", files)[0],
                         "cargo test --manifest-path crate/Cargo.toml --test vectocheck_contract")
        cmd, note = g.rust_command("app/src", files, "app", "app", has_lib=False)
        self.assertEqual(cmd, "cargo test --manifest-path app/Cargo.toml --bin app vectocheck_contract::")
        self.assertIn("#[cfg(test)] mod vectocheck_contract;", note)
        self.assertIn("app/src/main.rs", note)
        cmd, _ = g.rust_command("app/src/checks", files, "app", "app", has_lib=False)
        self.assertEqual(cmd, "cargo test --manifest-path app/Cargo.toml --bin app checks::vectocheck_contract::")
        cmd, _ = g.rust_command("lib/src", files, "lib", "lib", has_lib=True)
        self.assertEqual(cmd, "cargo test --manifest-path lib/Cargo.toml --lib vectocheck_contract::")
        cmd, note = g.rust_command("tests", files, ".", "app", has_lib=False)
        self.assertEqual(cmd, "cargo test --manifest-path Cargo.toml --test vectocheck_contract")
        self.assertIn("program crate", note)
        cmd, note = g.rust_command("app/other", files, "app")
        self.assertIn("directly in app/tests", note)

    @unittest.skipUnless(shutil.which("cargo"), "cargo not installed")
    def test_a_program_crate_gets_a_command_that_runs_exactly_these_tests(self):
        with TmpDir() as t:
            repo = Path(t) / "repo"
            crate = repo / "bots"
            (crate / "src").mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "bots"\nversion = "0.1.0"\nedition = "2021"\n'
                                              "publish = false\n[dependencies]\n", encoding="utf-8")
            (crate / "src" / "main.rs").write_text(
                "fn main() {}\n\npub fn is_safe(name: &str) -> bool { name.starts_with(\"get\") }\n\n"
                "#[cfg(test)]\nmod vectocheck_contract;\n\n#[cfg(test)]\nmod other { #[test] fn unrelated() {} }\n",
                encoding="utf-8")
            proj = repo / "rules"
            shutil.copytree(KINDS, proj)
            res = export.export(Project(proj), "rust", crate / "src")
            self.assertTrue(any("cfg(test)" in n or "module" in n for n in res.notes) or res.notes == [], res.notes)
            export.install_guard(Project(proj))
            lock = json.loads((proj / g.LOCK).read_text(encoding="utf-8"))
            cmd = lock["exports"][0]["command"]
            self.assertEqual(cmd, "cargo test --manifest-path bots/Cargo.toml --bin bots vectocheck_contract::")
            wf = (repo / ".github" / "workflows" / "vectocheck-vectobots-go-or-ask.yml").read_text(encoding="utf-8")
            self.assertIn("--bin bots vectocheck_contract::", wf)
            glue_path = crate / "src" / "vectocheck" / "glue.rs"
            v = build(Project(proj))
            glue_path.write_text(glue("rust", lookup(v, False)), encoding="utf-8")
            r = subprocess.run(cmd.replace("cargo ", "cargo --quiet ", 1) + " -- --list", shell=True, cwd=repo,
                               capture_output=True, text=True, timeout=600)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            listed = [x for x in r.stdout.splitlines() if x.endswith(": test")]
            self.assertEqual(len(listed), len(v["cases"]))
            self.assertTrue(all("vectocheck_contract::" in x for x in listed))
            self.assertNotIn("unrelated", r.stdout)
            r = subprocess.run(cmd, shell=True, cwd=repo, capture_output=True, text=True, timeout=600)
            self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-1500:])
            self.assertIn(f"{len(v['cases'])} passed", r.stdout)


# ------------------------------------------------------------------ the changes list
class TestDuplicateSays(unittest.TestCase):
    def snap(self, items):
        return {"contract_sha256": "x", "promises": {n: {"says": s, "passed": True} for n, s in items},
                "capabilities": {}, "functions": {}}

    def test_a_shared_says_is_listed_once_with_a_count(self):
        old = self.snap([])
        new = self.snap([(f"t [row {i}]", "names are checked") for i in range(1, 4)] + [("a", "one thing")])
        summary, lines = history.diff(old | {"promises": {"z": {"says": "keep", "passed": True}}}, new)
        self.assertEqual(sum("names are checked" in x for x in lines), 1)
        self.assertIn("names are checked (3 cases)", "\n".join(lines))
        self.assertIn("one thing", "\n".join(lines))

    def test_inserting_a_row_does_not_report_everything_as_dropped_and_added(self):
        old = self.snap([("t [row 1]", "a"), ("t [row 2]", "b"), ("t [row 3]", "c")])
        new = self.snap([("t [row 1]", "a"), ("t [row 2]", "NEW"), ("t [row 3]", "b"), ("t [row 4]", "c")])
        summary, lines = history.diff(old, new)
        text = "\n".join(lines)
        self.assertIn("promises 1 added", summary)
        self.assertNotIn("dropped", summary)
        self.assertNotIn("reworded", summary)
        self.assertIn("NEW", text)

    def test_a_real_rewording_is_still_reported(self):
        old = self.snap([("t [row 1]", "a"), ("t [row 2]", "b")])
        new = self.snap([("t [row 1]", "a"), ("t [row 2]", "b2")])
        summary, lines = history.diff(old, new)
        self.assertIn("1 reworded", summary)
        self.assertIn("'b' is now 'b2'", "\n".join(lines))


if __name__ == "__main__":
    unittest.main()


class TestHostedExport(unittest.TestCase):
    def call(self, **extra):
        from vectocheck import hosted
        files = Project(KINDS).read()
        args = {"contract": files.contract, "manifest": files.manifest, "examples": files.examples, **extra}
        r = hosted.server().handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": "vectocheck_export_tests", "arguments": args}})["result"]
        return r

    def test_a_rust_program_crate_gets_the_bin_command_and_a_note(self):
        r = self.call(language="rust", tests_path="bots/src", crate_path="bots", bin_name="bots")
        self.assertFalse(r.get("isError"), r)
        d = r["structuredContent"]
        self.assertEqual(d["commands"], ["cargo test --manifest-path bots/Cargo.toml --bin bots vectocheck_contract::"])
        self.assertTrue(any("#[cfg(test)] mod vectocheck_contract;" in n for n in d["notes"]))
        lock = json.loads(d["guard_files"]["vectocheck/vectocheck.lock.json"])
        self.assertEqual(lock["exports"][0]["command"], d["commands"][0])
        self.assertIn("what you are adding", r["content"][0]["text"])

    def test_bad_names_are_refused(self):
        self.assertTrue(self.call(language="rust", bin_name="x; rm -rf /")["isError"])
        self.assertTrue(self.call(language="rust", crate_path="/etc")["isError"])
