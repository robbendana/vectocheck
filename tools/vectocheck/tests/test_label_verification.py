"""Offline proof and replay for ordinary shipping-label rules."""
import unittest
from itertools import product

from vectocheck.air import Interpreter, check_contract
from vectocheck.proof_certificate import Close, Split, verify_certificate
from vectocheck.solver import check_function


def label_rule(requires, ensures, params="label: String"):
    return f"""module demo.labels version "0.1.0"
fn ship({params}) -> Result[Bool, String] effects []
  requires {requires}
  ensures {ensures}
{{ return Ok(true) }}
"""


PRE = ("requires", 0)
POST = ("body", 0, "ensures", 0)
KEY = ((), ("body", 0), 0)
HINT = {KEY: Split(PRE, Split(POST, Close("tautology"),
                             Close("str_conflict", (PRE, POST))), Close("off_spine"))}


class LabelTests(unittest.TestCase):
    def checked(self, source):
        air, problem = check_contract(source)
        self.assertIsNone(problem, problem)
        return air

    def test_literal_entailments(self):
        pairs = (
            ('starts_with(label, "cold-")', 'contains(label, "cold")'),
            ('ends_with(label, "-cold")', 'contains(label, "cold")'),
            ('starts_with(label, "cold-")', 'starts_with(label, "cold")'),
            ('ends_with(label, "-cold")', 'ends_with(label, "cold")'),
            ('label == "cold-box"', 'starts_with(label, "cold-")'),
            ('contains(label, "cold-box")', 'contains(label, "box")'),
        )
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                source = label_rule(a, b)
                self.assertEqual(check_function(self.checked(source), "ship").verdict, "Verified")
                self.assertEqual(verify_certificate(source, "ship", HINT).verdict, "Certified")

    def test_disjoint_prefixes_exclude_the_route(self):
        source = label_rule('starts_with(label, "cold-")', 'not starts_with(label, "warm-")')
        ref = (*POST, "arg")
        proof = {KEY: Split(PRE, Split(ref, Close("str_conflict", (PRE, ref)), Close("tautology")),
                            Close("off_spine"))}
        self.assertEqual(check_function(self.checked(source), "ship").verdict, "Verified")
        self.assertEqual(verify_certificate(source, "ship", proof).verdict, "Certified")

    def test_converse_is_false_and_confirmed_by_replay(self):
        source = label_rule('contains(label, "cold")', 'starts_with(label, "cold-")')
        air = self.checked(source)
        report = check_function(air, "ship")
        self.assertEqual(report.verdict, "Refuted", report)
        self.assertIn("EnsuresViolated", Interpreter(air, {}).call("ship", list(report.witness)).args[0])
        self.assertEqual(verify_certificate(source, "ship", HINT).verdict, "Rejected")

    def test_prefix_and_suffix_can_overlap(self):
        source = label_rule('starts_with(label, "ab") and ends_with(label, "ba")', 'label != "aba"')
        air = self.checked(source)
        report = check_function(air, "ship")
        self.assertEqual((report.verdict, report.witness), ("Refuted", ("aba",)), report)
        self.assertIn("EnsuresViolated", Interpreter(air, {}).call("ship", ["aba"]).args[0])
        a, b = (*PRE, "l"), (*PRE, "r")
        proof = {KEY: Split(a, Split(b, Close("str_conflict", (a, b)), Close("off_spine")),
                            Close("off_spine"))}
        self.assertEqual(verify_certificate(source, "ship", proof).verdict, "Rejected")

    def test_different_inputs_cannot_share_a_literal_fact(self):
        source = label_rule('starts_with(a, "cold-")', 'contains(b, "cold")', "a: String, b: String")
        self.assertEqual(check_function(self.checked(source), "ship").verdict, "Refuted")
        self.assertEqual(verify_certificate(source, "ship", HINT).verdict, "Rejected")

    def test_symbolic_needle_stays_outside_scope(self):
        for condition in ('contains("xaby", label)', 'starts_with("xaby", label)',
                          'starts_with(label, other)'):
            source = label_rule(condition, 'contains(label, "ab")', "label: String, other: String")
            self.assertEqual(check_function(self.checked(source), "ship").verdict, "Inconclusive")
            self.assertEqual(verify_certificate(source, "ship", HINT).verdict, "Inconclusive")

    def test_search_free_closures_against_a_bounded_string_oracle(self):
        from vectocheck._literal_text import contradicts

        def words(max_length):
            return ["".join(xs) for n in range(max_length + 1) for xs in product("ab-", repeat=n)]

        literals, candidates = words(2), words(4)
        # Use slicing in the oracle so it doesn't reuse the solver's evaluators.
        predicates = {
            "equal": lambda s, p: s == p,
            "starts_with": lambda s, p: s[:len(p)] == p,
            "ends_with": lambda s, p: s[len(s) - len(p):] == p if len(p) <= len(s) else False,
            "contains": lambda s, p: any(s[i:i + len(p)] == p for i in range(len(s) + 1)),
        }
        facts = list(product(predicates, literals, (True, False)))
        models = {
            fact: {s for s in candidates if predicates[fact[0]](s, fact[1]) == fact[2]}
            for fact in facts
        }
        closed = 0
        for a, b in product(facts, repeat=2):
            if contradicts(a, b):
                closed += 1
                self.assertTrue(models[a].isdisjoint(models[b]), (a, b))
        self.assertGreater(closed, 100)
