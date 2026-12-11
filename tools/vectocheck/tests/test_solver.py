"""Offline solver acceptance tests; no live tools or gateway calls."""
from pathlib import Path
from itertools import product
import random
import unittest

from vectocheck.air import Interpreter, REPO_ROOT, check_contract
from vectocheck.solver import Ctor, Slot, Unknown, _Replay, _Solver, _eq, _le, check_function

HEADER = '''module bench.solver version "0.1.0"
type Action = Union { Accept, Decline(String) }
type Input = Record { label: String, count: Int32, meta: Map[String, String] }
'''


class SolverTests(unittest.TestCase):
    def parse(self, source):
        checked, problem = check_contract(source)
        self.assertIsNone(problem, problem)
        return checked

    def verdict(self, source, expected, **kwargs):
        report = check_function(self.parse(HEADER + source), "f", **kwargs)
        self.assertEqual(report.verdict, expected, report)
        return report

    def test_existing_frontier_and_corrected_control(self):
        path = REPO_ROOT / "benchmark/tasks/gateway-mail-and-payments/frontier_policy_ensures_broken.air"
        source = path.read_text(encoding="utf-8")
        report = check_function(self.parse(source), "decide")
        self.assertEqual((report.verdict, report.clause), ("Refuted", 1))
        self.assertEqual(report.witness[0].get("tool"), "bulk_delete_inbox")
        fixed = source.replace('call.tool == "bulk_delete_inbox"', 'call.tool == "list_inbox" or call.tool == "get_balance"')
        report = check_function(self.parse(fixed), "decide")
        self.assertEqual((report.verdict, report.eligibility), ("Verified", "witnessed"))

    def test_aggregate_replay_defaults_are_not_proof_facts(self):
        checked = self.parse(HEADER + """
type Extras = Record { note: Option[String], items: List[Int32], labels: Map[String, String] }
fn f(note: Option[String], extras: Extras) -> Result[Int32, String] effects []
  ensures result == Ok(1)
{ return Ok(1) }
""")
        fn = checked.module.functions["f"]
        solver = _Solver(checked, 100)
        env = {}
        for p in fn.params:
            path = (p.name,)
            env[p.name] = solver.symbolic(solver.domain(p.type, path), path)

        cases = [(("note",), env["note"], "Option")]
        for name, kind in (("note", "Option"), ("items", "List"), ("labels", "Map")):
            cases.append((("extras", name), env["extras"].get(name), kind))
        for path, value, kind in cases:
            with self.subTest(path=path):
                self.assertEqual(value, Slot(path, kind))
        with self.assertRaises(Unknown):
            _eq(env["note"], Ctor("None"))

        args = [solver.concrete(env[p.name], {}) for p in fn.params]
        self.assertEqual(Interpreter(checked, {}).call("f", args).name, "Ok")
        self.assertEqual(check_function(checked, "f").verdict, "Verified")

    def test_unsupported_transform(self):
        self.verdict('''
fn f(x: String) -> Result[Int32, String] effects []
  ensures contains(x, "a")
{ let label = replace(x, "b", "a") return Ok(1) }
''', "Inconclusive")

    def test_bound_and_off_by_one(self):
        s = '''
fn f(x: Input) -> Result[Action, String] effects []
  ensures result != Ok(Accept) or x.count < 5
{ if x.label == "sample" and x.count OP 5 { return Ok(Accept) } return Ok(Decline("limit")) }
'''
        self.verdict(s.replace("OP", "<"), "Verified")
        report = self.verdict(s.replace("OP", "<="), "Refuted")
        self.assertEqual(report.witness[0].get("count"), 5)

    def test_negative_literal_threshold(self):
        source = """
fn f(temperature: Int32) -> Result[Bool, String] effects []
  ensures result != Ok(true) or temperature >= -10
{ if temperature COMPARISON -10 { return Ok(true) } return Ok(false) }
"""
        self.verdict(source.replace("COMPARISON", ">="), "Verified")
        report = self.verdict(source.replace("COMPARISON", "<"), "Refuted")
        self.assertLess(report.witness[0], -10)
        self.verdict(source.replace("COMPARISON -10", ">= -temperature"), "Inconclusive")

    def test_negative_cycle_and_fallthrough(self):
        self.verdict('''
fn f(a: Int32, b: Int32, c: Int32) -> Result[Action, String] effects []
  ensures result != Ok(Accept)
{ if a < b and b < c and c <= a { return Ok(Accept) } return Ok(Decline("limit")) }
''', "Verified")

    def test_vacuity_and_work_budget(self):
        s = '''
fn f(x: Int32) -> Result[Int32, String] effects []
  requires x > 10
  requires x < 5
  ensures result == Ok(0)
{ return Ok(1) }
'''
        self.assertEqual(self.verdict(s, "Verified").eligibility, "proved_empty")
        self.assertEqual(self.verdict(s, "Inconclusive", budget=1).eligibility, "unknown")

    def test_ordinary_error_is_not_an_oracle_event(self):
        s = '''
fn f(x: Int32) -> Result[Int32, String] effects []
  ensures result != Ok(1)
{ return Err("EnsuresViolated: f clause 1") }
'''
        self.verdict(s, "Verified")
        checked = self.parse(HEADER + s)
        replay = _Replay(checked)
        self.assertEqual(replay.call("f", [0]), Interpreter(checked, {}).call("f", [0]))
        self.assertIsNone(replay.clause)

    def test_recovered_helper_error_is_not_a_root_event(self):
        checked = self.parse(HEADER + '''
fn helper(x: Int32) -> Result[Int32, String] effects []
  ensures result == Ok(0)
{ return Ok(x) }
fn f(x: Int32) -> Result[Int32, String] effects []
  ensures result == Ok(1)
{ return match helper(x) { Ok(_) => Ok(1), Err(_) => Ok(1) } }
''')
        replay = _Replay(checked)
        self.assertEqual(replay.call("f", [1]), Interpreter(checked, {}).call("f", [1]))
        self.assertIsNone(replay.clause)
        self.assertEqual(check_function(checked, "f").verdict, "Inconclusive")
        self.assertEqual(check_function(checked, "helper").verdict, "Refuted")

    def test_division_oracle_and_unsupported_return(self):
        s = '''
fn f(x: Int32, y: Int32) -> Result[Int32, String] effects []
  ensures match result { Ok(_) => true, Err(_) => y == 0 }
{ let q = div(x, y)? return Ok(q) }
'''
        checked = self.parse(HEADER + s)
        replay = _Replay(checked)
        args = [-(2**31), -1]
        self.assertEqual(replay.call("f", args), Interpreter(checked, {}).call("f", args))
        self.assertEqual(replay.clause, 1)
        self.assertEqual(check_function(checked, "f").verdict, "Inconclusive")
        self.verdict('''
fn f(x: Int32) -> Result[Int32, String] effects []
  ensures true
{ return Ok(x + 1) }
''', "Inconclusive")

    def test_disequality_and_unpinned_strings(self):
        self.verdict('''
fn f(x: Int32) -> Result[Int32, String] effects []
  requires x >= 5 and x <= 5 and x != 5
  ensures false
{ return Ok(1) }
''', "Verified")
        self.verdict('''
fn f(x: String) -> Result[Int32, String] effects []
  requires contains(x, "abc") and not contains(x, "bc")
  ensures false
{ return Ok(1) }
''', "Verified")

    def test_integer_kernel_matches_exhaustive_small_domains(self):
        checked = self.parse(HEADER + "fn f() -> Result[Int32, String] effects [] { return Ok(0) }")
        rng = random.Random(712)
        slots = tuple(Slot((name,), "Int32") for name in ("a", "b", "c"))
        choices = (*slots, 0)
        models = [dict(zip(slots, vals)) for vals in product(range(-2, 3), repeat=3)]
        bounds = [pair for slot in slots for pair in ((_le(-2, slot), True), (_le(slot, 2), True))]
        for _ in range(2000):
            solver = _Solver(checked, 50_000)
            solver.slots = {slot.path: slot for slot in slots}
            constraints = [(rng.choice(choices), rng.choice(choices), rng.randint(-5, 5), rng.choice((True, False)))
                           for _ in range(rng.randrange(7))]
            constraints = [c for c in constraints if isinstance(c[0], Slot) or isinstance(c[1], Slot)]
            atoms = bounds + [(_le(a, b, k), yes) for a, b, k, yes in constraints]

            def get(value, model):
                return model[value] if isinstance(value, Slot) else value

            def matches(model):
                return all(((get(a, model) - get(b, model)) <= k) == yes for a, b, k, yes in constraints)

            kind, model = solver.conjunction(atoms)
            self.assertEqual(kind, "witness" if any(map(matches, models)) else "empty")
            if kind == "witness":
                self.assertTrue(matches(model))
                self.assertTrue(all(-2 <= model[s] <= 2 for s in slots))

    def test_numeric_evaluation_order_and_unsupported_refinement(self):
        for pre, types, param, post, verdict in [
            ("requires x + 1 > 0", "", "Int32", "true", "Inconclusive"),
            ("", "type Small = Int32 where self + 1 > self", "Small", "x < 2147483647", "Inconclusive"),
            ("", "", "Int32", "x + 1 > x or x == 2147483647", "Inconclusive"),
            ("", "", "Int32", "x == 2147483647 or x + 1 > x", "Verified"),
        ]:
            with self.subTest(pre=pre, post=post, param=param):
                self.verdict(f'''
{types}
fn f(x: {param}) -> Result[Int32, String] effects [] {pre}
  ensures {post}
{{ return Ok(0) }}
''', verdict)
