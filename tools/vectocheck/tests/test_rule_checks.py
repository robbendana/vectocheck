"""Two checker upgrades: every `return` must be reached by an example, and every rule must be seen failing."""
import io
import json
import shutil
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from vectocheck.air import Interpreter, check_contract
from vectocheck.cli import main as cli
from vectocheck.examples import _mock_bindings, expand_examples, return_sites, run_example
from vectocheck.mutate import mutation_check
from vectocheck.project import Project, validate
from _helpers import FORGE, TmpDir, copy_example

PAY = '''module m.pay version "1"
cap ledger.paid : (String) -> Result[Bool, String]
cap card.charge : (String) -> Result[Unit, String]
type Outcome = Union { Paid, AlreadyPaid }

fn pay(order: String) -> Result[Outcome, String]
  effects [ledger.paid, card.charge]
  requires len(order) > 0
{
  let done = ledger.paid(order) ?
  if done {
    return Ok(AlreadyPaid)
  }
  card.charge(order) ?
  return Ok(Paid)
}
'''


ALREADY = {"name": "a paid order is not charged again", "entry": "pay", "args": {"order": "A1"},
           "mocks": {"ledger.paid": {"ok": True}}, "expect": {"ok": "AlreadyPaid"}, "forbid_calls": ["card.charge"]}
FIRST = {"name": "a new order is charged once", "entry": "pay", "args": {"order": "A2"},
         "mocks": {"ledger.paid": {"ok": False}, "card.charge": [{"ok": None}]}, "expect": {"ok": "Paid"},
         "expect_calls": ["ledger.paid", "card.charge"]}


class Reachability(unittest.TestCase):
    def _validate_pay(self, examples):
        checked, prob = check_contract(PAY)
        self.assertIsNone(prob)
        from vectocheck.examples import run_examples
        from vectocheck.project import unreached_branches
        results, probs = run_examples(checked, examples)
        self.assertEqual(probs, [])
        return unreached_branches(PAY, checked.module, results)

    def test_never_paid_twice_with_no_paying_example_is_flagged(self):
        # "never charged twice" passes, but only because no example can get to the charging branch.
        probs = self._validate_pay([ALREADY])
        self.assertEqual([p.code for p in probs], ["X_UNREACHED_BRANCH"])
        self.assertIn("return Ok(Paid)", probs[0].message)
        self.assertEqual(probs[0].line, PAY.splitlines().index("  return Ok(Paid)") + 1)
        self.assertEqual(probs[0].where, "pay")

    def test_every_branch_reached_passes(self):
        self.assertEqual(self._validate_pay([ALREADY, FIRST]), [])

    def test_return_sites_walk_if_and_match(self):
        checked, _ = check_contract(PAY)
        self.assertEqual(len(return_sites(checked.module)), 2)
        src = (FORGE / "examples" / "launch_rsvp" / "app.air").read_text(encoding="utf-8")
        checked, _ = check_contract(src)
        lines = src.splitlines()
        sites = return_sites(checked.module)
        self.assertEqual(len(sites), 6)
        self.assertTrue(all(lines[ln - 1].strip().startswith("return") for _, ln in sites))

    def test_check_fails_when_an_example_set_skips_a_branch(self):
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            ex = json.loads((proj / "examples.json").read_text(encoding="utf-8"))
            ex = [e for e in ex if e.get("name") != "denied expense is never saved"]
            (proj / "examples.json").write_text(json.dumps(ex), encoding="utf-8")
            rep = validate(Project(proj).read())
            self.assertFalse(rep.ok)
            self.assertEqual([p.code for p in rep.problems], ["X_UNREACHED_BRANCH"])
            self.assertIn("Denied", rep.problems[0].message)
            self.assertIn("Add an example", rep.problems[0].render())

    def test_every_shipped_project_reaches_every_branch(self):
        for d in sorted((FORGE / "examples").iterdir()):
            if (d / "app.air").is_file():
                rep = validate(Project(d).read())
                self.assertTrue(rep.ok, f"{d.name}: {[p.render() for p in rep.problems]}")

    def test_tracing_does_not_change_any_result(self):
        # The tracer only observes: every case gives the interpreter's exact value and calls.
        for d in sorted((FORGE / "examples").iterdir()):
            if not (d / "app.air").is_file():
                continue
            files = Project(d).read()
            checked, _ = check_contract(files.contract)
            cases, _ = expand_examples(json.loads(files.examples))
            for c in cases:
                r = run_example(checked, c)
                calls, faults = [], []
                plain = Interpreter(checked, _mock_bindings(checked.module, c.get("mocks") or {}, calls, faults))
                fn = checked.module.functions[c["entry"]]
                from vectocheck.values import bind_args, to_json
                got = to_json(plain.call(c["entry"], bind_args(fn, c.get("args", []), checked.module)), fn.ret,
                              checked.module)
                self.assertEqual((r.result, r.calls), (got, calls), f"{d.name}: {c['name']}")


class VacuousRules(unittest.TestCase):
    def _mutate(self, folder: Path):
        files = Project(folder).read()
        rep = validate(files)
        self.assertTrue(rep.ok, [p.render() for p in rep.problems])
        return mutation_check(files.contract, rep.checked, json.loads(files.examples))

    def test_rules_seen_failing_on_an_example_or_a_mutant(self):
        out = self._mutate(FORGE / "examples" / "launch_rsvp")
        seen = {r.rid: r.seen_failing for r in out.rules}
        self.assertEqual(set(seen), {"requires rsvp 1", "ensures spots_left 1"})
        self.assertTrue(seen["requires rsvp 1"].startswith("example "))     # an example sends an empty email
        self.assertTrue(seen["ensures spots_left 1"].startswith("mutant "))  # only a wrong contract breaks it
        self.assertEqual(out.vacuous, [])

    def test_an_ensures_no_mutant_breaks_is_vacuous(self):
        out = self._mutate(FORGE / "examples" / "tip_splitter")
        self.assertEqual([r.rid for r in out.vacuous], ["ensures share 1"])
        self.assertIn("leftover < people", out.vacuous[0].text)    # the whole clause, not just its first line
        text = out.render()
        self.assertIn("Rules: 0 of 1 seen failing", text)
        self.assertIn("Vacuous", text)
        self.assertEqual(out.as_dict()["vacuous"], ["ensures share 1"])

    def test_a_property_nothing_breaks_is_vacuous_and_one_a_mutant_breaks_is_not(self):
        with TmpDir() as tmp:
            proj = copy_example(tmp)
            ex = json.loads((proj / "examples.json").read_text(encoding="utf-8"))
            ex.append({"property": "lookups pass the ledger's answer through", "entry": "lookup_expense",
                       "for_each": {"key": ["a", "b"]}, "mocks": {"ledger.load": {"ok": None}},
                       "expect": {"ok": None}})
            ex.append({"property": "unknown categories are rejected", "entry": "submit_expense",
                       "args": {"amount": 50, "note": "x"}, "for_each": {"category": ["gifts"]},
                       "expect": {"ok": {"tag": "Rejected", "args": ["unknown category: gifts"]}}})
            (proj / "examples.json").write_text(json.dumps(ex), encoding="utf-8")
            out = self._mutate(proj)
            vac = [r.rid for r in out.vacuous]
            self.assertIn("property lookups pass the ledger's answer through", vac)
            self.assertNotIn("property unknown categories are rejected", vac)

    def test_strict_fails_on_a_vacuous_rule(self):
        with TmpDir() as tmp:
            dst = Path(tmp) / "tips"
            shutil.copytree(FORGE / "examples" / "tip_splitter", dst, ignore=shutil.ignore_patterns(".vectocheck"))
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli(["mutate", str(dst), "--strict", "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(buf.getvalue())["vacuous"], ["ensures share 1"])


if __name__ == "__main__":
    unittest.main()
