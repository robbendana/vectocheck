"""Check an ordinary delivery rule using both offline entry points."""
import unittest

from vectocheck.air import Interpreter, Record, Variant, check_contract
from vectocheck.proof_certificate import Close, Split, verify_certificate
from vectocheck.solver import check_function


QUOTE = """module demo.tiers version "0.1.0"
type Tier = Union { Standard, Express }
type Quote = Record { tier: Tier, fee: Int32 }
fn quote(q: Quote) -> Result[Bool, String] effects []
  ensures result != Ok(true) or q.tier != Standard or q.fee >= 500
  ensures result != Ok(true) or q.tier != Express or q.fee >= 1500
{
  match q.tier {
    Standard => { if q.fee < 500 { return Ok(false) } },
    Express => { if q.fee < 1500 { return Ok(false) } }
  }
  return Ok(true)
}
"""


def example_proof(order=("Standard", "Express"), exclude_express=False):
    proof = {}
    for index, tier in enumerate(order):
        clause = int(tier == "Express")
        branch = ("body", 0, "arm", index, 0)
        low_fee = (*branch, "if")
        early, final = (*branch, "then", 0), ("body", 1)
        floor = (*final, "ensures", clause, "r")
        if exclude_express and tier == "Express":
            proof[tier] = {
                (route, ret, j): Close("off_spine")
                for route, ret in [(((branch, True),), early), (((branch, False),), final)]
                for j in range(2)
            }
            continue
        proof[tier] = {
            (((branch, True),), early, j): Close("tautology") for j in range(2)
        }
        proof[tier][(((branch, False),), final, 1 - clause)] = Close("tautology")
        proof[tier][(((branch, False),), final, clause)] = Split(
            low_fee, Close("off_spine"), Split(
                floor, Close("tautology"), Close("neg_cycle", (
                    (low_fee, "comparison"), (floor, "comparison")))))
    return proof


class TierTests(unittest.TestCase):
    def checked(self, source):
        air, problem = check_contract(source)
        self.assertIsNone(problem, problem)
        return air

    def test_two_tiers_prove_their_own_floors(self):
        air = self.checked(QUOTE)
        report = check_function(air, "quote")
        self.assertEqual((report.verdict, report.eligibility), ("Verified", "witnessed"), report)
        cert = verify_certificate(QUOTE, "quote", example_proof())
        self.assertEqual(cert.verdict, "Certified", cert)
        for tier, accepted in (("Standard", True), ("Express", False)):
            q = Record.make("Quote", {"tier": Variant(tier, ()), "fee": 800})
            self.assertEqual(Interpreter(air, {}).call("quote", [q]).args, (accepted,))

    def test_one_dollar_express_mistake_replays(self):
        changed = QUOTE.replace("q.fee < 1500", "q.fee < 1499")
        air = self.checked(changed)
        report = check_function(air, "quote")
        q = Record.make("Quote", {"tier": Variant("Express", ()), "fee": 1499})
        self.assertEqual((report.verdict, report.witness), ("Refuted", (q,)), report)
        self.assertIn("EnsuresViolated", Interpreter(air, {}).call("quote", [q]).args[0])
        self.assertEqual(verify_certificate(changed, "quote", example_proof()).verdict, "Rejected")

    def test_omitting_a_declared_tier_is_rejected(self):
        proof = example_proof()
        del proof["Express"]
        self.assertEqual(verify_certificate(QUOTE, "quote", proof).verdict, "Rejected")

    def test_arm_order_does_not_change_the_rule(self):
        a, b = [line for line in QUOTE.splitlines() if "=>" in line]
        reversed_quote = QUOTE.replace(a + "\n" + b, b + ",\n" + a.rstrip(","))
        air = self.checked(reversed_quote)
        self.assertEqual(check_function(air, "quote").verdict, "Verified")
        cert = verify_certificate(reversed_quote, "quote", example_proof(("Express", "Standard")))
        self.assertEqual(cert.verdict, "Certified", cert)

    def test_same_tier_used_in_entry_checks_and_result(self):
        source = QUOTE.replace("  ensures", "  requires q.tier != Express\n  ensures", 1)
        # The otherwise-wrong tier is genuinely ineligible under the entry check.
        source = source.replace("q.fee < 1500", "q.fee < 1499")
        air = self.checked(source)
        report = check_function(air, "quote")
        self.assertEqual((report.verdict, report.eligibility), ("Verified", "witnessed"), report)
        cert = verify_certificate(source, "quote", example_proof(exclude_express=True))
        self.assertEqual(cert.verdict, "Certified", cert)

    def test_payload_union_is_outside_scope(self):
        source = QUOTE.replace("Standard, Express }", "Standard, Express(Int32) }")
        source = source.replace(" or q.tier != Express", "").replace("Express =>", "Express(n) =>")
        air = self.checked(source)
        self.assertEqual(check_function(air, "quote").verdict, "Inconclusive")
        self.assertEqual(verify_certificate(source, "quote", {}).verdict, "Inconclusive")

    def test_unknown_tier_rules_are_never_verified(self):
        sources = (
            QUOTE.replace("Express =>", "_ =>"),
            QUOTE.replace("fn quote(q: Quote)", "fn quote(q: Quote, other: Tier)"),
            QUOTE.replace("q.fee < 1500", "q.fee + 1 < 1500"),
        )
        for source in sources:
            with self.subTest(source=source):
                self.assertEqual(check_function(self.checked(source), "quote").verdict,
                                 "Inconclusive")
                self.assertEqual(verify_certificate(source, "quote", example_proof()).verdict,
                                 "Inconclusive")

    def test_neutral_shift_does_not_change_delivery_rule(self):
        source = QUOTE.replace("q.fee < 1500", "q.fee + 0 < 1500")
        self.assertEqual(check_function(self.checked(source), "quote").verdict, "Verified")
        self.assertEqual(verify_certificate(source, "quote", example_proof()).verdict, "Inconclusive")

    def test_budget_exhaustion_is_not_a_proof(self):
        air = self.checked(QUOTE)
        for result in (check_function(air, "quote", budget=35),
                       verify_certificate(QUOTE, "quote", example_proof(), budget=85)):
            self.assertEqual(result.verdict, "Inconclusive", result)
            self.assertIn("budget", result.reason)
