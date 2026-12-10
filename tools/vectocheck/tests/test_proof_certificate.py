"""Standalone proof checking on ordinary, offline delivery quotes."""
import unittest

from vectocheck.air import Interpreter, Record, check_contract
from vectocheck.proof_certificate import Close, Split, verify_certificate


QUOTE = '''module demo.quotes version "0.1.0"
type Quote = Record { weight: Int32, fee: Int32 }
fn quote(q: Quote) -> Result[Bool, String] effects []
  requires q.weight >= 0
  ensures result != Ok(true) or q.fee >= 500
{
  let floor = 500
  if q.fee < floor { return Ok(false) }
  if q.weight > 100 { let category = 1 }
  return Ok(true)
}
'''
FIRST = ("body", 1)
SECOND = ("body", 3)
THEN = (*FIRST, "then", 0)
GUARD = (*FIRST, "if")
PROMISE = (*SECOND, "ensures", 0, "r")
EARLY = (((FIRST, True),), THEN, 0)
FALLTHROUGH = (((FIRST, False),), SECOND, 0)

# The second return requires either a true promise or an impossible
# combination of the earlier branch outcome and a false promise.
PROOF = {
    EARLY: Close("tautology"),
    FALLTHROUGH: Split(GUARD, Close("off_spine"), Split(
        PROMISE, Close("tautology"),
        Close("neg_cycle", ((GUARD, "comparison"), (PROMISE, "comparison"))))),
}


class CertificateTests(unittest.TestCase):
    def test_delivery_quote_and_interpreter(self):
        self.assertEqual(verify_certificate(QUOTE, "quote", PROOF).verdict, "Certified")
        air, problem = check_contract(QUOTE)
        self.assertIsNone(problem)
        for weight, fee, accepted in ((0, 499, False), (0, 500, True), (101, 500, True)):
            with self.subTest(weight=weight, fee=fee):
                q = Record.make("Quote", {"weight": weight, "fee": fee})
                got = Interpreter(air, {}).call("quote", [q])
                self.assertEqual((got.name, got.args), ("Ok", (accepted,)))

    def test_missing_evidence_is_not_certified(self):
        self.assertEqual(verify_certificate(QUOTE, "quote", {EARLY: PROOF[EARLY]}).verdict,
                         "Rejected")

    def test_hint_cannot_recommend_an_unestablished_fact(self):
        proof = {**PROOF, FALLTHROUGH: Close("neg_cycle", ((PROMISE, "comparison"),))}
        self.assertEqual(verify_certificate(QUOTE, "quote", proof).verdict, "Rejected")

    def test_source_change_requires_new_proof(self):
        changed = QUOTE.replace("let floor = 500", "let floor = 499")
        self.assertEqual(verify_certificate(changed, "quote", PROOF).verdict, "Rejected")

    def test_unsupported_computation_and_budget(self):
        changed = QUOTE.replace("let floor = 500", "let floor = 250 + 250")
        outside = verify_certificate(changed, "quote", PROOF)
        self.assertEqual(outside.verdict, "Inconclusive")
        self.assertIn("unsupported expression", outside.reason)
        limited = verify_certificate(QUOTE, "quote", PROOF, budget=80)
        self.assertEqual(limited.verdict, "Inconclusive")
        self.assertIn("budget", limited.reason)

    def test_return_type_does_not_supply_an_input(self):
        proof = {**PROOF, EARLY: Split(("input", 0), Close("tautology"), Close("tautology"))}
        self.assertEqual(verify_certificate(QUOTE, "quote", proof).verdict, "Rejected")

    def test_long_route_is_outside_scope(self):
        body = " ".join(f"if n < {i} {{ return Ok(true) }}" for i in range(53))
        source = (
            'module demo.routes version "0.1.0" '
            'fn quote(n: Int32) -> Result[Bool, String] effects [] ensures true '
            '{ ' + body + ' return Ok(false) }'
        )
        report = verify_certificate(source, "quote", {})
        self.assertEqual((report.verdict, report.reason),
                         ("Inconclusive", "route length outside certificate scope"))

    def test_negative_temperature_threshold(self):
        source = QUOTE.replace("fee", "temperature").replace("500", "-10")
        report = verify_certificate(source, "quote", PROOF)
        self.assertEqual(report.verdict, "Certified", report.reason)
        air, problem = check_contract(source)
        self.assertIsNone(problem)
        for temperature, expected in ((-11, False), (-10, True), (-9, True)):
            quote = Record.make("Quote", {"weight": 1, "temperature": temperature})
            self.assertEqual(Interpreter(air, {}).call("quote", [quote]).args, (expected,))

    def test_equality_citation_chooses_direction(self):
        source = """module demo.equal version "0.1.0"
fn quote(x: Int32, y: Int32) -> Result[Bool, String] effects []
  requires x == y
  ensures x <= y
{ return Ok(true) }
"""
        ret, equality = ("body", 0), ("requires", 0)
        promise = (*ret, "ensures", 0)
        def proof(direction):
            return {((), ret, 0): Split(equality, Split(
                promise, Close("tautology"), Close("neg_cycle", (
                    (equality, direction), (promise, "comparison")))), Close("off_spine"))}

        self.assertEqual(verify_certificate(source, "quote", proof("eq_le")).verdict, "Certified")
        self.assertEqual(verify_certificate(source, "quote", proof("eq_ge")).verdict, "Rejected")

    def test_distinct_routes_that_share_a_final_return(self):
        source = '''module demo.local version "0.1.0"
fn quote(flag: Bool, n: Int32) -> Result[Int32, String] effects []
  ensures result == Ok(1) or n > 10
{
  if flag { if n > 10 { return Ok(2) } }
  return Ok(1)
}
'''
        outer, inner = ("body", 0), ("body", 0, "then", 0)
        ret, end = (*inner, "then", 0), ("body", 1)
        g, q = (*inner, "if"), (*ret, "ensures", 0, "r")
        proof = {
            (((outer, True), (inner, True)), ret, 0): Split(
                g, Split(q, Close("tautology"), Close("neg_cycle", (
                    (g, "comparison"), (q, "comparison")))), Close("off_spine")),
            (((outer, True), (inner, False)), end, 0): Close("tautology"),
            (((outer, False),), end, 0): Close("tautology"),
        }
        self.assertEqual(verify_certificate(source, "quote", proof).verdict, "Certified")
        del proof[(((outer, False),), end, 0)]
        self.assertEqual(verify_certificate(source, "quote", proof).verdict, "Rejected")


if __name__ == "__main__":
    unittest.main()
