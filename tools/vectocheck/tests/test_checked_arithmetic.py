"""Benign acceptance cases for offline Int32 arithmetic."""
import unittest

from vectocheck.air import check_contract
from vectocheck.solver import check_function


class CheckedArithmeticTests(unittest.TestCase):
    def verdict(self, body, expected, *, requires="", ensures="result == Ok(x + 1)"):
        source = f'''
module bench.arithmetic version "0.1.0"
fn f(x: Int32) -> Result[Int32, String] effects []
  {requires}
  ensures {ensures}
{{ {body} }}
'''
        checked, error = check_contract(source)
        self.assertIsNone(error, error)
        report = check_function(checked, "f")
        self.assertEqual(report.verdict, expected, report)
        return report

    def test_checked_fee_and_replay(self):
        req = "requires x < 2147483647"
        self.verdict("return Ok(1 + x)", "Verified", requires=req)
        report = self.verdict("return Ok(x)", "Refuted", requires=req)
        self.assertIsNotNone(report.witness)

    def test_unguarded_and_late_guard(self):
        self.verdict("return Ok(x + 1)", "Inconclusive")
        self.verdict(
            'let y = x + 1 if x < 2147483647 { return Ok(y) } return Err("limit")',
            "Inconclusive", ensures='result == Err("limit") or result == Ok(x + 1)',
        )
        self.verdict(
            'if x < 2147483647 { return Ok(x + 1) } return Err("limit")',
            "Verified", ensures='result == Err("limit") or result == Ok(x + 1)',
        )

    def test_debit_and_intermediate(self):
        req = "requires x > (-2147483647 - 1)"
        self.verdict("return Ok(x - 1)", "Verified", requires=req, ensures="result == Ok(x - 1)")
        self.verdict("return Ok((x + 1) - 1)", "Inconclusive", ensures="result == Ok(x)")
        self.verdict("return Ok(2147483647 + 1)", "Inconclusive", ensures="result == Ok(1)")

    def test_sequential_requires(self):
        self.verdict(
            "return Ok(x + 1)", "Verified", requires="requires x < 2147483647 requires x + 1 > 0"
        )
        self.verdict(
            "return Ok(x + 1)", "Inconclusive", requires="requires x + 1 > 0 requires x < 2147483647"
        )
