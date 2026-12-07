"""Three problems the Vectobots A/B test exposed, fixed for every kind of app (here: a shipping-class rule over a
real list of product codes, and an expense checker), never for one project's words:

  1. confirm asked 173 questions for 288 names: look-alikes repeated, per server shape, and sloppy answers passed.
  2. export wrote tests into the wrong folder with no warning, and CI pointed at the wrong file.
  3. the saved record said "completeness: none" after a clean verify.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vectocheck import air  # noqa: F401  (puts the verifier on the path)
from vectocheck import confirm as cf
from vectocheck import export as ex
from vectocheck import guard as g
from vectocheck import workflow as wf
from vectocheck.mutate import mutation_check
from vectocheck.project import Files, Project, validate

from _helpers import EXAMPLE

HAZ = ["fuel", "acid", "bleach", "aerosol", "battery", "paint", "solvent", "propane", "ammo", "pesticide",
       "lighter", "flare"]
CONTRACT = '''module app.shipping version "0.1.0"
type Class = Union { Standard, Hazmat, Air }
fn ship_class(sku: String, zone: String) -> Result[Class, String]
  effects []
  requires len(sku) > 0
{
  if contains(%s, sku) {
    if zone == "intl" {
      return Ok(Air)
    }
    return Ok(Hazmat)
  }
  return Ok(Standard)
}
''' % json.dumps(HAZ)


def case(name, says, sku, zone, tag):
    return {"name": name, "says": says, "entry": "ship_class", "args": {"sku": sku, "zone": zone}, "mocks": {},
            "expect": {"ok": {"tag": tag, "args": []}}}


EXAMPLES = [case("fuel", "Fuel ships as hazmat.", "fuel", "domestic", "Hazmat"),
            case("mug", "A mug ships standard.", "mug", "domestic", "Standard"),
            case("fuel abroad", "Fuel abroad goes by air.", "fuel", "intl", "Air"),
            case("mug abroad", "A mug abroad ships standard.", "mug", "intl", "Standard")]
VALUES = HAZ + ["mug", "shirt", "lamp"] + [f"item{i}" for i in range(200)] + [h + "_x" for h in HAZ]
CORPUS = {"entry": "ship_class", "arg": "sku", "values": VALUES, "args": {"sku": "mug", "zone": "domestic"},
          "mocks": {}}


def build(examples):
    files = Files(contract=CONTRACT, manifest=json.dumps({"name": "shipping", "description": "x",
                                                          "entrypoints": ["ship_class"], "capabilities": {}}),
                  examples=json.dumps(examples))
    rep = validate(files)
    assert rep.ok, [p.render() for p in rep.problems]
    sv = [m for m, _ in mutation_check(CONTRACT, rep.checked, examples, {}).survivors]
    return rep, cf.build(CONTRACT, rep.checked, examples, {}, sv, CORPUS)


class TestFewerQuestions(unittest.TestCase):
    def test_look_alikes_are_one_decision_not_one_each(self):
        _, qs = build(EXAMPLES)
        unpinned = [q for q in qs.questions if q.kind == "unpinned"]
        self.assertGreaterEqual(len(unpinned), 8)             # many undecided values...
        self.assertLessEqual(len(qs.decisions), 6)            # ...a handful of decisions
        lead = next(q for q in qs.decisions if q.kind == "unpinned")
        self.assertGreaterEqual(len(lead.group), 8)
        self.assertIn("counts for all", lead.moment)

    def test_a_value_is_never_asked_twice_for_different_input_shapes(self):
        _, qs = build(EXAMPLES)
        values = [q.args["sku"] for q in qs.questions if q.kind == "unpinned"]
        self.assertEqual(len(values), len(set(values)), values)

    def test_one_answer_covers_the_group_and_nothing_is_asked_again(self):
        rep, qs = build(EXAMPLES)
        lead = next(q for q in qs.decisions if q.kind == "unpinned")
        n = len(lead.group)
        new, lines, contradictions = cf.record(
            EXAMPLES, qs, [{"id": lead.id, "agree": True, "person_said": "A, keep it as it is"}], rep.checked)
        self.assertEqual(len(lines), n)
        self.assertEqual(contradictions, [])
        _, again = build(new)
        left = {q.args["sku"] for q in again.questions if q.kind == "unpinned"}
        asked = {m.args["sku"] for m in qs.questions if m.id in lead.group}
        self.assertFalse(left & asked)

    def test_sloppy_answers_are_refused(self):
        rep, qs = build(EXAMPLES)
        q = next(x for x in qs.decisions if not x.alone)
        for said, agree in (("yes to all", True), ("idk", True), ("no, change it", True), ("yes", False), ("??", True)):
            with self.subTest(said):
                with self.assertRaises(cf.ConfirmError):
                    cf.record(EXAMPLES, qs, [{"id": q.id, "agree": agree, "person_said": said}], rep.checked)
        cf.record(EXAMPLES, qs, [{"id": q.id, "agree": True, "person_said": "yes, that is right"}], rep.checked)


class TestExportWhereYouMeant(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.p = self.repo / "rules"
        shutil.copytree(EXAMPLE, self.p, ignore=shutil.ignore_patterns(".vectocheck", "native", "vectocheck.tests.json"))
        (self.repo / "tests").mkdir()                 # the app's real tests folder, at the repo root

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_relative_folder_that_means_the_repo_one_fails_loudly(self):
        with self.assertRaises(ValueError) as e:
            ex.export(Project(self.p), "python", "tests")
        self.assertIn("Nothing was written", str(e.exception))
        self.assertFalse((self.p / "tests").exists())

    def test_full_path_and_existing_relative_folders_work(self):
        r = ex.export(Project(self.p), "python", self.repo / "tests" / "contract")
        self.assertTrue(r.recorded)
        (self.p / "mine").mkdir()
        self.assertEqual(ex.resolve_out(Project(self.p), "mine"), (self.p / "mine").resolve())

    def test_no_crate_means_no_guessed_command_and_a_warning(self):
        proj = Project(self.p)
        ex.export(proj, "rust", self.repo / "tests" / "rs")
        done = ex.install_guard(proj)
        self.assertTrue(any("CI will NOT run" in w for w in done["warnings"]), done["warnings"])
        wfile = next((self.repo / ".github" / "workflows").glob("*.yml")).read_text(encoding="utf-8")
        self.assertNotIn("cargo", wfile)

    def test_a_found_crate_gets_its_real_manifest(self):
        crate = self.repo / "app"
        (crate / "tests").mkdir(parents=True)
        (crate / "Cargo.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n', encoding="utf-8")
        (crate / "src").mkdir()
        (crate / "src" / "lib.rs").write_text("", encoding="utf-8")
        proj = Project(self.p)
        ex.export(proj, "rust", crate / "tests")
        done = ex.install_guard(proj)
        self.assertEqual(done["warnings"], [])
        self.assertIn("--manifest-path app/Cargo.toml", done["commands"][0])


class TestCoverageLabel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.p = self.repo / "rules"
        shutil.copytree(EXAMPLE.parent / "invoice_total", self.p, ignore=shutil.ignore_patterns(".vectocheck", "native", "vectocheck.tests.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def lock(self, **kw):
        proj = Project(self.p)
        ex.export(proj, "python", self.repo / "tests" / "c")
        ex.install_guard(proj, **kw)
        return json.loads((self.p / g.LOCK).read_text(encoding="utf-8"))

    def test_a_clean_verify_saves_a_real_label(self):
        lock = self.lock()
        self.assertEqual(lock["completeness"], 100)
        self.assertEqual(lock["coverage"], "100% of your key rules protected")
        out = subprocess.run([sys.executable, "-I", str(self.p / g.GUARD)], capture_output=True, text=True).stdout
        self.assertIn("100% of your key rules protected", out)

    def test_gaps_are_counted_in_the_label(self):
        (self.p / "examples.json").write_text(json.dumps(json.loads(
            (self.p / "examples.json").read_text(encoding="utf-8"))[:1]), encoding="utf-8")
        lock = self.lock()
        self.assertLess(lock["completeness"], 100)
        self.assertRegex(lock["coverage"], r"^\d+% of your key rules protected \(\d+ gaps? left to close\)$")

    def test_unmeasured_is_said_never_left_empty(self):
        lock = self.lock(budget=0)
        self.assertIsNone(lock["completeness"])
        self.assertTrue(lock["coverage"].startswith("Coverage not measured yet"), lock["coverage"])

    def test_label_with_gaps_and_without_a_measurement(self):
        self.assertEqual(wf.coverage_label({"measured": True, "complete": False, "percent": 80, "gaps_total": 2}),
                         "80% of your key rules protected (2 gaps left to close)")
        self.assertIn("not measured", wf.coverage_label(None))


if __name__ == "__main__":
    unittest.main()
