"""VectoCheck must work for everything it helps with, not only the project whose feedback shaped it.

Four unrelated projects (a calculation, a form check, a state machine, a money limit) go through the whole
pipeline here: verify, completeness, confirm, corpus, export with the drift guard, and the words used.
Nothing in what the person reads may sound like approval cards, tool names or connectors unless the
contract itself is about those. Added after the field reports all came from one project (approval rules).
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vectocheck import air  # noqa: F401  (puts the verifier on the path)
from vectocheck import confirm as cf
from vectocheck import corpus as corp
from vectocheck import testvectors
from vectocheck.mutate import mutation_check
from vectocheck.project import Project, validate
from vectocheck.workflow import triage

FORGE = Path(__file__).resolve().parents[1]
OTHER = ("order_lifecycle", "signup_form", "invoice_total", "refund_limit")
# Words that only make sense for the approval-rules world. None may reach a person reading about another app.
LEAK = re.compile(r"approv|\bcard\b|tool name|connector|ask(s)? the person first|go or ask|\bAsk\b|AlwaysAsk", re.I)
# ...except in the AI-facing preamble, which says "ask" in the ordinary sense of asking a person a question.
PREAMBLE = ("How to ask (for you", "No real list was given", "Nothing outside itself")


def read(name):
    return Project(FORGE / "examples" / name).read()


def person_text(name, corpus=None):
    files = read(name)
    rep = validate(files)
    ex = json.loads(files.examples)
    survivors = [m for m, _ in mutation_check(files.contract, rep.checked, ex, {}).survivors]
    qs = cf.build(files.contract, rep.checked, ex, {}, survivors, corpus)
    return qs, "\n".join(ln for ln in cf.render(qs, 100).splitlines() if not ln.startswith(PREAMBLE))


class TestFourKindsOfProject(unittest.TestCase):
    def test_each_verifies_and_is_pinned_down(self):
        for name in OTHER:
            with self.subTest(name):
                files = read(name)
                rep = validate(files)
                self.assertTrue(rep.ok, [p.render() for p in rep.problems])
                ex = json.loads(files.examples)
                m = mutation_check(files.contract, rep.checked, ex, {})
                self.assertEqual(m.survivors, [], name)
                self.assertEqual(m.vacuous, [], name)

    def test_nothing_the_person_reads_sounds_like_approvals(self):
        for name in OTHER:
            with self.subTest(name):
                _, text = person_text(name)
                self.assertEqual(LEAK.findall(text), [], text)

    def test_calculation_answers_read_as_numbers_not_json(self):
        qs, text = person_text("invoice_total")
        self.assertIn("discount 0, subtotal 3000, tax 0, total 3000", text)
        self.assertNotIn('{"discount"', text)

    def test_undecided_cases_never_offer_two_identical_choices(self):
        for name in OTHER:
            qs, _ = person_text(name)
            for q in qs.questions:
                if q.kind == "unpinned":
                    self.assertNotEqual(q.choices[0].replace(" (today)", ""), q.choices[1], q.choices)

    def test_a_real_list_of_events_for_a_state_machine(self):
        files = read("order_lifecycle")
        rep = validate(files)
        events = ["pay", "pack", "ship", "deliver", "cancel", "return", "refund", "reopen", "PAY"]
        c = corp.run_corpus(rep.checked, "next_state", "event", events, {"state": "paid"})
        text = c.render()
        self.assertIn("By kind: NotAllowed (7), Moved (2)", text)
        self.assertIn('Moved("packed")', text)
        corpus = {"entry": "next_state", "arg": "event", "values": events, "args": {"state": "paid"}, "mocks": {}}
        qs, text = person_text("order_lifecycle", corpus)
        self.assertEqual(LEAK.findall(text), [], text)
        self.assertNotIn("ask the person", qs.friction)
        self.assertIn("real events", qs.friction)

    def test_states_that_look_like_approval_words_are_only_states(self):
        for tag in ("Pending", "Review", "Hold", "Card", "CheckingOut", "OnHold"):
            self.assertEqual(cf.careful({"ok": {"tag": tag, "args": ["x"]}}), 0, tag)
            self.assertEqual(cf.careful({"ok": tag}), 0, tag)
        for tag in ("Ask", "AlwaysAsk", "NeedsApproval", "Escalate"):
            self.assertEqual(cf.careful({"ok": {"tag": tag, "args": []}}), 1, tag)
        self.assertEqual(cf.careful({"ok": {"tag": "Moved", "args": ["ask the manager"]}}), 0)
        self.assertEqual(cf.careful({"err": "no"}), 2)

    def test_exported_tests_pass_real_code_and_the_guard_notices_drift(self):
        with tempfile.TemporaryDirectory() as t:
            proj = Path(t) / "inv"
            shutil.copytree(FORGE / "examples" / "invoice_total", proj)
            out = proj / "native" / "python"
            run = lambda *a: subprocess.run([sys.executable, "-m", "vectocheck", *a], cwd=FORGE,  # noqa: E731
                                            capture_output=True, text=True)
            r = run("export-tests", str(proj), "--lang", "python", "--out", str(out), "--guard", "--no-hook")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            (out / "invoice.py").write_text(
                "class Refused(Exception):\n    pass\n\n"
                "def invoice_total(p, q, d, b):\n"
                "    if not (0 <= p <= 1000000 and 1 <= q <= 1000 and 0 <= d <= 100 and 0 <= b <= 10000):\n"
                "        raise Refused('out of range')\n"
                "    s = p * q\n    disc = s * d // 100\n    t = s - disc\n    tax = (t * b + 5000) // 10000\n"
                "    return {'subtotal': s, 'discount': disc, 'tax': tax, 'total': t + tax}\n", encoding="utf-8")
            (out / "vectocheck_glue.py").write_text(
                "import invoice\n\ndef run(entry, args, caps):\n    try:\n"
                "        return {'ok': invoice.invoice_total(args['unit_price'], args['qty'], args['discount_pct'], args['tax_bp'])}\n"
                "    except invoice.Refused as e:\n        return {'err': str(e)}\n", encoding="utf-8")
            unit = [sys.executable, "-m", "unittest", "discover", "-s", str(out), "-p", "test_vectocheck_contract.py"]
            ok = subprocess.run(unit, cwd=out, capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr[-1500:])   # refusals need no checker wording
            (out / "invoice.py").write_text((out / "invoice.py").read_text().replace("+ 5000", "+ 0"), encoding="utf-8")
            bad = subprocess.run(unit, cwd=out, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)                  # a rounding bug is caught
            self.assertEqual(run("guard", str(proj)).returncode, 0)
            (proj / "app.air").write_text((proj / "app.air").read_text().replace("+ 5000", "+ 4000"), encoding="utf-8")
            self.assertNotEqual(run("guard", str(proj)).returncode, 0)

    def test_checker_wording_is_not_demanded_of_real_code(self):
        files = read("invoice_total")
        v = testvectors.build(Project(FORGE / "examples" / "invoice_total"))
        refusals = [c for c in v["cases"] if "err_contains" in c["expect"]]
        self.assertTrue(refusals)
        self.assertTrue(all(c["expect"]["err_contains"] == "" for c in refusals))


class TestTriageOnOtherKindsOfWork(unittest.TestCase):
    def level(self, text):
        return triage(text)["level"]

    def test_rules_get_checked_and_looks_do_not(self):
        for text in ("order status can only go from paid to packed to shipped",
                     "reject sign-ups under 13 and passwords shorter than 8",
                     "round the invoice tax to the nearest cent, half up",
                     "users can't book two meetings at the same time",
                     "a loyalty points balance can't go negative",
                     "an event must not end before it starts (dates and time zones)"):
            self.assertIn(self.level(text), ("light", "full"), text)
        for text in ("fix typo in the footer", "add dark mode toggle", "rename the Submit button to Save"):
            self.assertEqual(self.level(text), "skip", text)
        self.assertEqual(self.level("limit refunds to 30 days and the amount paid"), "full")

    def test_plain_rules_are_called_rules(self):
        t = triage("order status can only go from paid to packed to shipped")
        self.assertTrue(any("rules or logic" in r for r in t["reasons"]), t)


if __name__ == "__main__":
    unittest.main()
