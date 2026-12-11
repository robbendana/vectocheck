"""Independent proof checking for simple offline delivery arithmetic."""
import unittest

from vectocheck.air import check_contract
from vectocheck.proof_certificate import (
    Close, Split, _Checker, _Int, _Shift, verify_certificate,
)

SOURCE = '''
module demo.arithmetic version "0.1.0"
fn fee(x: Int32) -> Result[Int32, String] effects []
  requires x < 2147483647
  ensures true
{ return Ok(x + 1) }
'''
POSITION = ("body", 0)
SITE = (*POSITION, "value", "arg")
RANGE = ((), SITE, "hi")
POST = ((), POSITION, 0)
BOUND = ("requires", 0)
RANGE_REF = (*SITE, "hi")


def range_hint(assumption, claim):
    return Split(
        assumption,
        Split(claim, Close("tautology"),
              Close("neg_cycle", ((assumption, "comparison"), (claim, "comparison")))),
        Close("off_spine"),
    )


class ArithmeticCertificateTests(unittest.TestCase):
    def test_guarded_fee_requires_separate_range_evidence(self):
        proof = {RANGE: range_hint(BOUND, RANGE_REF), POST: Close("tautology")}
        self.assertEqual(verify_certificate(SOURCE, "fee", proof).verdict, "Certified")
        self.assertEqual(verify_certificate(SOURCE, "fee", {POST: proof[POST]}).verdict, "Rejected")
        self.assertEqual(verify_certificate(SOURCE, "fee", {**proof, RANGE: Close("tautology")}).verdict,
                         "Rejected")

    def test_later_bound_cannot_justify_an_earlier_operation(self):
        early = '''
module demo.arithmetic version "0.1.0"
fn fee(x: Int32) -> Result[Int32, String] effects []
  requires x < 2147483647
  requires x + 1 >= -2147483647
  ensures true
{ return Ok(1) }
'''
        site = ("requires", 1, "l")
        proof = {((), site, "hi"): range_hint(BOUND, (*site, "hi")), POST: Close("tautology")}
        self.assertEqual(verify_certificate(early, "fee", proof).verdict, "Certified")
        late = early.replace("requires x < 2147483647\n  requires x + 1 >= -2147483647",
                             "requires x + 1 >= -2147483647\n  requires x < 2147483647")
        site = ("requires", 0, "l")
        late_proof = {((), site, "hi"): range_hint(("requires", 1), (*site, "hi")),
                      POST: Close("tautology")}
        self.assertEqual(verify_certificate(late, "fee", late_proof).verdict, "Rejected")

    def test_lower_limit_and_reversed_shifted_equality(self):
        low = SOURCE.replace("x < 2147483647", "x > (-2147483647 - 1)").replace("x + 1", "x - 1")
        self.assertEqual(verify_certificate(low, "fee", {
            ((), SITE, "lo"): range_hint(BOUND, (*SITE, "lo")), POST: Close("tautology"),
        }).verdict, "Certified")
        checked, _ = check_contract(SOURCE)
        c = _Checker(checked, 100)
        x, y = _Int(("x",)), _Int(("y",))
        eq, bound = ("eq",), ("bound",)
        c.comparison("eq", _Shift(x, 1), y, 0, eq)
        c.comparison("le", x, y, -2, bound)
        cite = ((eq, "eq_ge"), (bound, "comparison"))
        self.assertTrue(c.cycle(cite, {eq: True, bound: True}))
        c.atoms.clear()
        c.comparison("eq", _Shift(x, 1), y, 0, eq)
        c.comparison("le", x, y, 0, bound)
        self.assertFalse(c.cycle(cite, {eq: True, bound: True}))

    def test_short_circuit_limits_where_the_rhs_runs(self):
        source = SOURCE.replace("requires x < 2147483647", "").replace(
            "return Ok(x + 1)", "let check = x >= 2147483647 or x + 1 > x return Ok(1)",
        )
        site = ("body", 0, "let", "r", "l")
        guard = ("body", 0, "let", "l")
        bound = (*site, "hi")
        proof = {
            ((), site, "hi"): Split(
                guard, Close("off_spine"),
                Split(bound, Close("tautology"),
                      Close("neg_cycle", ((guard, "comparison"), (bound, "comparison")))),
            ),
            ((), ("body", 1), 0): Close("tautology"),
        }
        self.assertEqual(verify_certificate(source, "fee", proof).verdict, "Certified")
        self.assertEqual(verify_certificate(source, "fee", {
            ((), ("body", 1), 0): Close("tautology"),
        }).verdict, "Rejected")

    def test_cancelled_shift_still_needs_intermediate_evidence(self):
        source = SOURCE.replace("x + 1", "(x + 1) - 1")
        intermediate = (*SITE, "l")
        self.assertEqual(verify_certificate(source, "fee", {
            ((), intermediate, "hi"): range_hint(BOUND, (*intermediate, "hi")),
            POST: Close("tautology"),
        }).verdict, "Certified")
        self.assertEqual(verify_certificate(source, "fee", {POST: Close("tautology")}).verdict,
                         "Rejected")

    def test_proves_the_amount_and_both_arithmetic_sites(self):
        for op, pre, rhs, endpoint in (
            ("+", "x < 2147483647", "1 + x", "hi"),
            ("-", "x > (-2147483647 - 1)", "x - 1", "lo"),
        ):
            with self.subTest(operation=op):
                source = SOURCE.replace("x < 2147483647", pre).replace(
                    "ensures true", f"ensures result == Ok(x {op} 1)",
                ).replace("return Ok(x + 1)", f"return Ok({rhs})")
                promised_site = (*POSITION, "ensures", 0, "r", "arg")
                promise_range = ((), promised_site, endpoint)
                proof = {
                    ((), SITE, endpoint): range_hint(BOUND, (*SITE, endpoint)),
                    promise_range: range_hint(BOUND, (*promised_site, endpoint)),
                    POST: Close("tautology"),
                }
                confirmed = verify_certificate(source, "fee", proof)
                self.assertEqual(confirmed.verdict, "Certified", confirmed)
                del proof[promise_range]
                omitted = verify_certificate(source, "fee", proof)
                self.assertEqual(omitted.verdict, "Rejected", omitted)
                self.assertEqual(omitted.reason, "missing proof obligation")
