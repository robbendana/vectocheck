"""Exported test vectors, native test generators, the conformance runner and their MCP tools."""
import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from vectocheck import conform, export, hooks, native_tests, testvectors
from vectocheck.examples import expand_examples
from vectocheck.mcp_server import Server
from vectocheck.project import Project
from _helpers import FORGE, TmpDir

EXAMPLES = sorted(p for p in (FORGE / "examples").iterdir() if (p / "app.air").is_file())
DEMO = FORGE / "examples" / "expense_approver"
NATIVE = DEMO / "native"

# A glue that runs the contract itself in the interpreter, calling capabilities through caps. Every
# worked example's generated Python tests must pass with it: that pins the generated replay rules
# to examples.run_example for every case we ship.
INTERPRETER_GLUE = textwrap.dedent('''
    import os, sys
    from vectocheck.air import Interpreter, check_contract
    from vectocheck.values import bind_args, from_json, to_json
    SRC = open(os.environ["VECTOCHECK_TEST_CONTRACT"], encoding="utf-8").read()
    CHECKED, _ = check_contract(SRC)
    M = CHECKED.module

    def run(entry, args, caps):
        def binding(name, decl):
            def cap(*a):
                answer = caps.call(name, *[to_json(x, t, M) for x, t in zip(a, decl.params)])
                return from_json(answer, decl.ret, M, name)
            return cap
        fn = M.functions[entry]
        res = Interpreter(CHECKED, {n: binding(n, d) for n, d in M.caps.items()}).call(entry, bind_args(fn, args, M))
        return to_json(res, fn.ret, M)
''')


def _copy(src: Path, tmp: str) -> Path:
    dst = Path(tmp) / src.name
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".vectocheck", "native", "vectocheck.tests.json", "target"))
    return dst


def _unittest(folder: Path, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(folder), env.get("PYTHONPATH", ""), str(FORGE)])
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(folder), "-p", "test_*.py"],
                          capture_output=True, text=True, env=env, timeout=120)


class TestVectors(unittest.TestCase):
    def test_every_worked_example_exports_one_case_per_example(self):
        for ex in EXAMPLES:
            with self.subTest(ex.name):
                v = testvectors.build(Project(ex))
                raw = json.loads((ex / "examples.json").read_text(encoding="utf-8"))
                self.assertEqual(v["format"], testvectors.FORMAT)
                cases, problems = expand_examples(raw)  # tables and properties expand to one case per row/value
                self.assertFalse(problems)
                self.assertEqual(len(v["cases"]), len(cases))
                self.assertEqual(v["source"], Project(ex).read().digest())
                for c in v["cases"]:
                    self.assertEqual(set(c["args"]), {p["name"] for p in v["entrypoints"][c["entry"]]["params"]})
                    for m in c["mocks"].values():
                        self.assertIn(m["mode"], ("sequence", "always"))
                # the export is deterministic, so regenerating never churns files
                self.assertEqual(testvectors.dumps(v), testvectors.dumps(testvectors.build(Project(ex))))

    def test_a_project_that_does_not_verify_cannot_export(self):
        with TmpDir() as t:
            p = _copy(DEMO, t)
            (p / "app.air").write_text("module broken version \"0\"\nfn f( {", encoding="utf-8")
            with self.assertRaises(testvectors.NotVerified):
                testvectors.build(Project(p))

    def test_judge_agrees_with_the_interpreter_on_every_case(self):
        for ex in EXAMPLES:
            v = testvectors.build(Project(ex))
            mc = {k: c["max_calls"] for k, c in v["capabilities"].items()}
            for c in v["cases"]:
                with self.subTest(f"{ex.name}: {c['name']}"):
                    caps = conform.Caps(c["mocks"], mc)
                    for name in c["observed_calls"]:
                        caps.call(name)
                    self.assertIsNone(conform.judge(c, c["observed_result"], caps))


class TestGenerators(unittest.TestCase):
    def test_generated_python_tests_pass_against_the_contract_itself(self):
        for ex in EXAMPLES:
            with self.subTest(ex.name), TmpDir() as t:
                p = _copy(ex, t)
                out = Path(t) / "py"
                export.export(Project(p), "python", out)
                (out / "vectocheck_glue.py").write_text(INTERPRETER_GLUE, encoding="utf-8")
                r = _unittest(out, {"VECTOCHECK_TEST_CONTRACT": str(p / "app.air")})
                self.assertEqual(r.returncode, 0, r.stderr[-3000:])

    def test_glue_is_written_once_and_generated_files_are_rewritten(self):
        with TmpDir() as t:
            p = _copy(DEMO, t)
            r = export.export(Project(p), "python", "tests")
            self.assertEqual(r.glue_created, ["vectocheck_glue.py"])
            glue = p / "tests" / "vectocheck_glue.py"
            glue.write_text("# mine\n", encoding="utf-8")
            r = export.export(Project(p), "python", "tests")
            self.assertEqual((r.glue_kept, r.unchanged), (["vectocheck_glue.py"], ["test_vectocheck_contract.py"]))
            self.assertEqual(glue.read_text(encoding="utf-8"), "# mine\n")
            rec = json.loads((p / export.EXPORTS).read_text(encoding="utf-8"))
            self.assertEqual(rec["exports"], [{"language": "python", "out": "tests", "calls": "observed", "errors": "text"}])

    def test_check_catches_tests_left_behind_by_a_changed_example(self):
        with TmpDir() as t:
            p = _copy(DEMO, t)
            export.export(Project(p), "rust", "native/tests")
            export.export(Project(p), "json", "vectors")
            self.assertFalse(any(r.stale for r in export.check_all(Project(p))))
            ex = json.loads((p / "examples.json").read_text(encoding="utf-8"))
            ex[0]["says"] += " (reworded)"
            (p / "examples.json").write_text(json.dumps(ex), encoding="utf-8")
            stale = {r.lang: r.stale for r in export.check_all(Project(p))}
            self.assertEqual(stale, {"json": ["vectocheck_vectors.json"], "rust": ["vectocheck_contract.rs"]})
            self.assertEqual(hooks._stale_exports(Project(p)) != [], True)

    def test_options_are_applied(self):
        v = testvectors.build(Project(DEMO))
        gen, _ = native_tests.render(v, "py", native_tests.Options(calls="declared", errors="any"))
        data = gen["test_vectocheck_contract.py"]
        self.assertIn('\\"err_contains\\":\\"\\"', data)
        with self.assertRaises(ValueError):
            native_tests.render(v, "cobol")
        with self.assertRaises(ValueError):
            native_tests.render(v, "go", native_tests.Options(go_package="Bad-Name"))

    def test_hostile_strings_stay_data_in_every_language(self):
        v = testvectors.build(Project(DEMO))
        evil = 'x"); panic!("pwned"); `${process.exit(1)}` \\ \n  \U0001F600 */ \'\'\' """'
        v["cases"][0]["name"] = v["cases"][0]["says"] = evil
        for lang in native_tests.LANGS:
            gen, _ = native_tests.render(v, lang)
            text = next(iter(gen.values()))
            self.assertNotIn('panic!("pwned")', text.replace('\\"', ""), lang)


class TestDemoInEveryLanguage(unittest.TestCase):
    """The hand-written expense approver in native/ keeps every promise, in each language we have a toolchain for."""

    def test_demo_exports_are_current(self):
        self.assertFalse([r.out for r in export.check_all(Project(DEMO)) if r.stale])

    def test_python(self):
        r = _unittest(NATIVE / "python")
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])

    def test_a_planted_bug_is_caught(self):
        with TmpDir() as t:
            dst = Path(t) / "python"
            shutil.copytree(NATIVE / "python", dst)
            src = (dst / "expenses.py").read_text(encoding="utf-8")
            (dst / "expenses.py").write_text(src.replace("amount > APPROVAL_OVER", "amount >= APPROVAL_OVER"),
                                             encoding="utf-8")
            r = _unittest(dst)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("exactly_500_needs_no_approval", r.stderr)
            self.assertIn("forbidden capabilities ['boss.approve']", r.stderr)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_typescript(self):
        r = subprocess.run(["node", "--version"], capture_output=True, text=True)
        major, minor = (int(x) for x in r.stdout.strip().lstrip("v").split(".")[:2])
        if (major, minor) < (22, 6):
            self.skipTest("node 22.6+ runs .ts directly")
        flags = [] if (major, minor) >= (22, 18) else ["--experimental-strip-types"]
        r = subprocess.run(["node", *flags, "--test"], cwd=NATIVE / "typescript", capture_output=True, text=True,
                           timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])

    @unittest.skipUnless(shutil.which("go"), "go not installed")
    def test_go(self):
        with tempfile.TemporaryDirectory() as cache:
            import os
            env = {**os.environ, "GOFLAGS": "-mod=mod", "GOCACHE": os.environ.get("GOCACHE", cache)}
            r = subprocess.run(["go", "test", "./..."], cwd=NATIVE / "go", capture_output=True, text=True,
                               timeout=300, env=env)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])

    @unittest.skipUnless(shutil.which("cargo"), "cargo not installed")
    def test_rust(self):
        r = subprocess.run(["cargo", "test", "--quiet"], cwd=NATIVE / "rust", capture_output=True, text=True,
                           timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])


class TestConform(unittest.TestCase):
    def setUp(self):
        self.vectors = testvectors.build(Project(DEMO))

    def _script(self, t: str, body: str) -> list[str]:
        p = Path(t) / "prog.py"
        p.write_text(textwrap.dedent(body), encoding="utf-8")
        return [sys.executable, str(p)]

    def test_real_program_passes(self):
        res = conform.run_all(self.vectors, [sys.executable, str(NATIVE / "python" / "conform_adapter.py")])
        self.assertTrue(all(r.passed for r in res), [r.as_dict() for r in res if not r.passed])

    def test_misbehaving_programs_fail_with_a_reason(self):
        with TmpDir() as t:
            cases = {
                "stdout must be protocol JSON": "print('hello')\n",
                "exited without sending a result": "import sys; sys.stdin.readline()\n",
                "no answer within": "import time, sys; sys.stdin.readline(); time.sleep(5)\n",
                "does not declare": """
                    import json, sys
                    sys.stdin.readline()
                    print(json.dumps({"type": "cap", "name": "shell.exec", "args": ["rm"]}), flush=True)
                    sys.stdin.readline()
                    print(json.dumps({"type": "result", "result": {"ok": 1}}), flush=True)
                """,
            }
            for want, body in cases.items():
                with self.subTest(want):
                    r = conform.run_case(self._script(t, body), self.vectors["cases"][0],
                                         {k: c["max_calls"] for k, c in self.vectors["capabilities"].items()},
                                         timeout=1.5)
                    self.assertFalse(r.passed)
                    self.assertIn(want, r.detail)
            r = conform.run_case(["/definitely/not/a/program"], self.vectors["cases"][0], {}, timeout=1)
            self.assertIn("could not start", r.detail)

    def test_cli_splits_the_program_command_after_double_dash(self):
        from vectocheck.cli import main
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["conform", str(DEMO), "--case", "denied expense is never saved", "--",
                         sys.executable, str(NATIVE / "python" / "conform_adapter.py")])
        self.assertEqual(code, 0, buf.getvalue())
        self.assertIn("1 of 1 examples hold", buf.getvalue())


class TestMcpTools(unittest.TestCase):
    def call(self, name, **args):
        r = Server().handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": name, "arguments": args}})
        return r["result"]

    def test_export_and_check_through_mcp(self):
        with TmpDir() as t:
            p = _copy(DEMO, t)
            r = self.call("vectocheck_export_tests", project=str(p), language="go", out="gotests")
            self.assertFalse(r.get("isError"), r)
            self.assertIn("vectocheck_glue_test.go", r["structuredContent"]["glue_created"])
            r = self.call("vectocheck_export_tests", project=str(p), check=True)
            self.assertFalse(r["structuredContent"]["stale"])
            self.assertTrue(self.call("vectocheck_export_tests", project=str(p), language="cobol", out="x")["isError"])

    def test_conform_through_mcp(self):
        r = self.call("vectocheck_conform", project=str(DEMO),
                      command=[sys.executable, str(NATIVE / "python" / "conform_adapter.py")])
        self.assertFalse(r.get("isError"), r)
        self.assertEqual(r["structuredContent"]["passed"], r["structuredContent"]["total"])
        self.assertTrue(self.call("vectocheck_conform", project=str(DEMO), command="python3 x.py")["isError"])


if __name__ == "__main__":
    unittest.main()
