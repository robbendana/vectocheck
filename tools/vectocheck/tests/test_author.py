import json
import unittest

from vectocheck.author import author, parse_response, split_intent_doc
from vectocheck.llm import Completion
from vectocheck.project import Project
from _helpers import EXAMPLE, TmpDir

GOOD = {n: (EXAMPLE / n).read_text(encoding="utf-8") for n in ("app.air", "vectocheck.json", "examples.json")}


def answer(contract=GOOD["app.air"], manifest=GOOD["vectocheck.json"], examples=GOOD["examples.json"],
           assumptions="- Over $500 means strictly more than 500."):
    return (f"Here you go.\n<assumptions>\n{assumptions}\n</assumptions>\n<contract>\n```air\n{contract}```\n</contract>\n"
            f"<manifest>\n{manifest}</manifest>\n<examples>\n{examples}</examples>")


class FakeLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def complete(self, system, user):
        self.requests.append((system, user))
        return Completion(self.replies.pop(0))


class TestAuthorLoop(unittest.TestCase):
    def test_errors_are_fed_back_until_it_verifies(self):
        broken = GOOD["app.air"].replace("effects [boss.approve, ledger.save, clock.today]", "effects [ledger.save]")
        wrong_example = json.loads(GOOD["examples.json"])
        wrong_example[3]["expect"] = {"ok": {"tag": "Denied", "args": ["train"]}}
        llm = FakeLLM([answer(contract=broken), answer(examples=json.dumps(wrong_example)), answer()])
        with TmpDir() as tmp:
            proj = Project(tmp)
            res = author(llm, proj, "Track team expenses; over $500 needs my approval.")
            self.assertTrue(res.ok, res.error)
            self.assertEqual([len(r.problems) > 0 for r in res.rounds], [True, True, False])
            # Round 2 request carries the checker's error code and the offending source line.
            self.assertIn("E_AMBIENT_AUTHORITY_VIOLATION", llm.requests[1][1])
            self.assertIn("> ", llm.requests[1][1])
            self.assertIn("exactly $500 needs no approval", llm.requests[2][1])
            # The system prompt is identical every round (so it can be cached).
            self.assertEqual(len({r[0] for r in llm.requests}), 1)
            self.assertTrue(proj.stamp_matches(proj.read()))
            intent = proj.read().intent
            self.assertIn("over $500 needs my approval", intent)
            self.assertIn("strictly more than 500", intent)
            self.assertTrue((proj.state / "rounds" / "01" / "problems.txt").is_file())

    def test_gives_up_after_round_budget_without_stamping(self):
        broken = GOOD["app.air"].replace("return Ok(Saved(key))", "")
        llm = FakeLLM([answer(contract=broken)] * 2)
        with TmpDir() as tmp:
            proj = Project(tmp)
            res = author(llm, proj, "x", max_rounds=2)
            self.assertFalse(res.ok)
            self.assertFalse(proj.stamp_matches(proj.read()))

    def test_malformed_answer_is_retried(self):
        llm = FakeLLM(["I think you want an expense tool.", answer()])
        with TmpDir() as tmp:
            res = author(llm, Project(tmp), "expenses")
            self.assertTrue(res.ok)
            self.assertIn("F_MISSING_SECTIONS", llm.requests[1][1])

    def test_model_manifest_may_not_widen_file_access(self):
        m = json.loads(GOOD["vectocheck.json"])
        m["capabilities"]["ledger.save"] = {"adapter": "kv.put", "config": {"namespace": "ledger"}}
        bad = json.loads(GOOD["vectocheck.json"])
        bad["capabilities"]["clock.today"]["config"] = {"trusted_outside_project": True}
        llm = FakeLLM([answer(manifest=json.dumps(bad)), answer()])
        with TmpDir() as tmp:
            res = author(llm, Project(tmp), "expenses")
            self.assertTrue(res.ok)
            self.assertIn("M_CONFIG", llm.requests[1][1])

    def test_change_request_keeps_history(self):
        with TmpDir() as tmp:
            proj = Project(tmp)
            self.assertTrue(author(FakeLLM([answer()]), proj, "Track team expenses.").ok)
            llm = FakeLLM([answer(assumptions="- Threshold is now $1000.")])
            res = author(llm, proj, "", change="Raise the approval threshold to $1000.")
            self.assertTrue(res.ok)
            self.assertIn("Raise the approval threshold", llm.requests[0][1])
            self.assertIn("The current, verified project", llm.requests[0][1])
            intent, changes = split_intent_doc(proj.read().intent)
            self.assertEqual(intent, "Track team expenses.")
            self.assertEqual(changes, ["Raise the approval threshold to $1000."])

    def test_llm_failure_is_reported(self):
        class Boom:
            def complete(self, s, u):
                raise RuntimeError("no key")
        with TmpDir() as tmp:
            res = author(Boom(), Project(tmp), "x")
            self.assertFalse(res.ok)
            self.assertIn("no key", res.error)

    def test_parse_response(self):
        self.assertIsNone(parse_response("<contract>x</contract>"))
        p = parse_response(answer())
        self.assertTrue(p["contract"].startswith("module app.expenses"))


class TestSystemPrompt(unittest.TestCase):
    def test_prompt_teaches_the_language_and_catalog(self):
        from vectocheck.prompts import system_prompt
        s = system_prompt()
        for needle in ("effects", "human.approve", "fs.read_text", "<assumptions>", "module app.expenses",
                       "E_" if False else "Result["):
            self.assertIn(needle, s)


if __name__ == "__main__":
    unittest.main()
