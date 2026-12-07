import json
import unittest

from vectocheck.project import Files, Project, validate
from _helpers import EXAMPLE, TmpDir, copy_example


def example_files() -> Files:
    return Project(EXAMPLE).read()


def codes(rep):
    return [p.code for p in rep.problems]


class TestValidate(unittest.TestCase):
    def test_worked_example_verifies(self):
        rep = validate(example_files())
        self.assertTrue(rep.ok, [p.render() for p in rep.problems])
        self.assertEqual(len(rep.examples), 8)
        self.assertTrue(all(e.passed for e in rep.examples))

    def test_missing_effect_is_caught_by_the_checker(self):
        f = example_files()
        f.contract = f.contract.replace("effects [boss.approve, ledger.save, clock.today]", "effects [ledger.save, clock.today]")
        rep = validate(f)
        self.assertFalse(rep.ok)
        self.assertEqual(rep.problems[0].stage, "contract")
        self.assertIn(rep.problems[0].code, {"E_AMBIENT_AUTHORITY_VIOLATION"})

    def test_signature_mismatch_with_adapter(self):
        f = example_files()
        f.contract = f.contract.replace("cap boss.approve  : (String) -> Result[Bool, String]",
                                        "cap boss.approve  : (String, Int32) -> Result[Bool, String]")
        f.contract = f.contract.replace("boss.approve(concat(concat(\"Approve $\", int_to_string(amount)), concat(\" for \", note)))",
                                        "boss.approve(note, amount)")
        rep = validate(f)
        self.assertIn("M_SIGNATURE_MISMATCH", codes(rep))

    def test_unbound_and_extra_caps(self):
        f = example_files()
        m = json.loads(f.manifest)
        del m["capabilities"]["clock.today"]
        m["capabilities"]["net.fetch"] = {"adapter": "http.get_text", "config": {"allow_hosts": ["example.com"]}}
        f.manifest = json.dumps(m)
        self.assertEqual(sorted(codes(validate(f))), ["M_EXTRA_CAP", "M_UNBOUND_CAP"])

    def test_model_cannot_point_files_outside_project(self):
        f = example_files()
        f.contract = f.contract.replace("cap ledger.load   : (String) -> Result[Option[String], String]",
                                        "cap ledger.load   : (String) -> Result[String, String]")
        f.contract = f.contract.replace("fn lookup_expense(key: String) -> Result[Option[String], String]",
                                        "fn lookup_expense(key: String) -> Result[String, String]")
        m = json.loads(f.manifest)
        for root in ("/etc", "../secrets", "data/../../x"):
            m["capabilities"]["ledger.load"] = {"adapter": "fs.read_text", "config": {"root": root}}
            f.manifest = json.dumps(m)
            self.assertIn("M_CONFIG", codes(validate(f, from_model=True)), root)
        m["capabilities"]["ledger.load"] = {"adapter": "fs.read_text",
                                            "config": {"root": "/srv/data", "trusted_outside_project": True}}
        f.manifest = json.dumps(m)
        self.assertIn("M_CONFIG", codes(validate(f, from_model=True)))
        self.assertNotIn("M_CONFIG", codes(validate(f, from_model=False)))

    def test_wrong_example_is_reported_with_plain_detail(self):
        f = example_files()
        ex = json.loads(f.examples)
        ex[3]["expect"] = {"ok": {"tag": "Denied", "args": ["train"]}}
        f.examples = json.dumps(ex)
        rep = validate(f)
        self.assertEqual(codes(rep), ["X_FAILED"])
        self.assertIn("exactly $500", rep.problems[0].where)

    def test_forbidden_call_is_enforced(self):
        f = example_files()
        f.contract = f.contract.replace("if not approved {\n      return Ok(Denied(note))\n    }",
                                        "if not approved {\n      ledger.save(\"denied\", note) ?\n      return Ok(Denied(note))\n    }")
        rep = validate(f)
        self.assertTrue(rep.checked is not None)
        details = " ".join(p.message for p in rep.problems)
        self.assertIn("forbidden", details)

    def test_safety_regression_in_logic_is_caught(self):
        # Off-by-one in the threshold: the contract still verifies, but the examples catch it.
        f = example_files()
        f.contract = f.contract.replace("return Ok(amount > 500)", "return Ok(amount >= 500)")
        f.contract = f.contract.replace("Ok(b) => b == (amount > 500)", "Ok(b) => b == (amount >= 500)")
        rep = validate(f)
        self.assertIsNotNone(rep.checked)
        self.assertIn("X_FAILED", codes(rep))

    def test_ensures_catches_logic_that_breaks_its_promise(self):
        f = example_files()
        f.contract = f.contract.replace("return Ok(amount > 500)", "return Ok(amount > 5000)")
        rep = validate(f)
        self.assertTrue(any("EnsuresViolated" in p.message for p in rep.problems))

    def test_uncovered_entrypoint(self):
        f = example_files()
        ex = [e for e in json.loads(f.examples) if e["entry"] != "lookup_expense"]
        f.examples = json.dumps(ex)
        self.assertEqual(codes(validate(f)), ["X_UNCOVERED_ENTRYPOINT"])

    def test_mock_left_over_and_missing(self):
        f = example_files()
        ex = json.loads(f.examples)
        del ex[0]["mocks"]["clock.today"]
        f.examples = json.dumps(ex)
        rep = validate(f)
        self.assertIn("no mock", rep.problems[0].message)

    def test_examples_enforce_manifest_call_budgets(self):
        # The runtime enforces max_calls; examples must too, or a project could pass and then fail for real.
        f = example_files()
        m = json.loads(f.manifest)
        m["capabilities"]["clock.today"]["config"] = {"max_calls": 1}
        f.contract = f.contract.replace("let day = clock.today() ?", "let day0 = clock.today() ?\n  let day = clock.today() ?")
        f.manifest = json.dumps(m)
        rep = validate(f)
        self.assertIn("X_FAILED", codes(rep))
        self.assertIn("max_calls", " ".join(p.message for p in rep.problems))

    def test_bad_json(self):
        f = example_files()
        f.manifest = "{not json"
        self.assertEqual(codes(validate(f)), ["J_INVALID_JSON"])


class TestStamp(unittest.TestCase):
    def test_stamp_tracks_exact_files(self):
        with TmpDir() as tmp:
            p = Project(copy_example(tmp))
            files = p.read()
            self.assertFalse(p.stamp_matches(files))
            p.stamp(files)
            self.assertTrue(p.stamp_matches(p.read()))
            (p.root / "app.air").write_text(files.contract + "\n// edited\n", encoding="utf-8")
            self.assertFalse(p.stamp_matches(p.read()))


if __name__ == "__main__":
    unittest.main()
