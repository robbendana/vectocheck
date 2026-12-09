"""A VectoCheck project is a folder:

  app.air         the contract: types, capabilities, logic, requires/ensures
  vectocheck.json      what each capability is allowed to touch
  examples.json   plain-English behaviours checked against the contract
  INTENT.md       what was asked for, and the assumptions Claude made
  .vectocheck/         verified.json stamp, audit.jsonl, kv.sqlite3, drafting rounds

`check` stamps the SHA-256 of the three source files. `run` and `serve` refuse to start unless
the files on disk are exactly the ones that passed, so what runs is what was verified.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .air import CHECKER, Problem, check_contract, sha256_text
from .examples import ExampleResult, return_sites, run_examples
from .manifest import validate_manifest

CONTRACT, MANIFEST, EXAMPLES, INTENT = "app.air", "vectocheck.json", "examples.json", "INTENT.md"
STATE = ".vectocheck"


@dataclass
class Files:
    contract: str
    manifest: str
    examples: str
    intent: str = ""

    def digest(self) -> dict[str, str]:
        return {CONTRACT: sha256_text(self.contract), MANIFEST: sha256_text(self.manifest),
                EXAMPLES: sha256_text(self.examples)}


@dataclass
class Report:
    checked: Any = None
    problems: list[Problem] = field(default_factory=list)
    examples: list[ExampleResult] = field(default_factory=list)
    manifest: Any = None

    @property
    def ok(self) -> bool:
        return self.checked is not None and not self.problems


def _parse_json(text: str, stage: str, name: str) -> tuple[Any, list[Problem]]:
    try:
        return json.loads(text), []
    except json.JSONDecodeError as e:
        return None, [Problem(stage, "J_INVALID_JSON", f"{name} is not valid JSON: {e.msg}", e.lineno)]


def validate(files: Files, from_model: bool = False) -> Report:
    """Contract -> manifest -> examples. Stops at the first stage that fails so feedback stays focused."""
    rep = Report()
    checked, prob = check_contract(files.contract)
    if prob:
        rep.problems.append(prob)
        return rep
    rep.checked = checked
    module = checked.module
    manifest, probs = _parse_json(files.manifest, "manifest", MANIFEST)
    rep.manifest = manifest
    if probs:
        rep.problems += probs
        return rep
    rep.problems += validate_manifest(manifest, module, from_model)
    if rep.problems:
        return rep
    examples, probs = _parse_json(files.examples, "examples", EXAMPLES)
    if probs:
        rep.problems += probs
        return rep
    from .adapters import DEFAULT_MAX_CALLS
    limits = {c: ((b.get("config") or {}).get("max_calls", DEFAULT_MAX_CALLS))
              for c, b in manifest.get("capabilities", {}).items()}
    rep.examples, probs = run_examples(checked, examples, limits)
    rep.problems += [_explain_refinement(p, files.contract, module) for p in probs]
    covered = {e.get("entry") for e in examples if isinstance(e, dict)} if isinstance(examples, list) else set()
    for ep in manifest.get("entrypoints", []):
        if ep not in covered:
            rep.problems.append(Problem("examples", "X_UNCOVERED_ENTRYPOINT",
                                        f"entrypoint '{ep}' has no example", 0, ep))
    if not rep.problems:
        rep.problems += unreached_branches(files.contract, module, rep.examples)
    if not rep.problems:
        from .falsify import falsify_ensures
        rep.problems += falsify_ensures(checked, examples)
    return rep


def unreached_branches(contract: str, module: Any, results: list[ExampleResult]) -> list[Problem]:
    """Every `return` must be reached by at least one example. A branch nothing reaches is never
    checked: "never paid twice" passes trivially if no example can get to the paying branch."""
    reached: set = set().union(*(r.reached for r in results)) if results else set()
    lines = contract.splitlines()
    out = []
    for (fn, line) in sorted(return_sites(module), key=lambda k: k[1]):
        if (fn, line) in reached:
            continue
        src = lines[line - 1].strip() if 0 < line <= len(lines) else "return"
        out.append(Problem("examples", "X_UNREACHED_BRANCH",
                           f"no example reaches `{src}` in '{fn}', so nothing checks that branch", line, fn))
    return out


_CONFORM = re.compile(r"does not conform to ([A-Za-z_][A-Za-z0-9_]*)")


def _explain_refinement(p: Problem, contract: str, module: Any) -> Problem:
    """"argument 'plus' does not conform to GuestCount" -> also say what GuestCount requires."""
    m = _CONFORM.search(p.message)
    td = module.types.get(m.group(1)) if m else None
    if td is None or not getattr(td, "line", 0):
        return p
    lines = contract.splitlines()
    rule = lines[td.line - 1].strip() if td.line <= len(lines) else ""
    if " where " not in rule:
        return p
    return Problem(p.stage, p.code, f"{p.message} (a {m.group(1)} must satisfy: {rule.split(' where ', 1)[1]})",
                   p.line, p.where)


class Project:
    def __init__(self, root: Path | str):
        self.root = Path(root).resolve()
        self.state = self.root / STATE

    def exists(self) -> bool:
        return (self.root / CONTRACT).is_file()

    def read(self) -> Files:
        def r(n: str, required: bool = True) -> str:
            p = self.root / n
            if not p.is_file():
                if required:
                    raise FileNotFoundError(f"{p} is missing")
                return ""
            return p.read_text(encoding="utf-8")
        return Files(r(CONTRACT), r(MANIFEST), r(EXAMPLES), r(INTENT, False))

    def write(self, files: Files) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        for n, t in ((CONTRACT, files.contract), (MANIFEST, files.manifest), (EXAMPLES, files.examples),
                     (INTENT, files.intent)):
            (self.root / n).write_text(t if t.endswith("\n") else t + "\n", encoding="utf-8", newline="\n")
        gi = self.root / ".gitignore"
        if not gi.exists():
            gi.write_text(".vectocheck/\n", encoding="utf-8", newline="\n")

    # ---------------------------------------------------------------- verification stamp
    def stamp(self, files: Files, rep: "Report | None" = None) -> None:
        """Marks these exact files as verified. With the report, also records the version for
        "what changed since the last verify"."""
        self.state.mkdir(parents=True, exist_ok=True)
        if rep is not None and rep.ok:
            from .history import record, snapshot
            record(self.state, snapshot(files, rep))
        data = {"checker": CHECKER, "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "sha256": files.digest()}
        (self.state / "verified.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")

    def changes(self, files: Files, rep: Report) -> tuple[str, list[str]]:
        """(summary line, details) comparing these files with the last verified version."""
        from .history import baseline, diff, snapshot
        snap = snapshot(files, rep)
        return diff(baseline(self.state, snap), snap)

    def clear_stamp(self) -> None:
        p = self.state / "verified.json"
        if p.exists():
            p.unlink()

    def stamp_matches(self, files: Files) -> bool:
        p = self.state / "verified.json"
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        return data.get("sha256") == files.digest()

    def save_round(self, n: int, files: Files, problems: list[Problem], raw: str) -> None:
        d = self.state / "rounds" / f"{n:02d}"
        d.mkdir(parents=True, exist_ok=True)
        (d / CONTRACT).write_text(files.contract, encoding="utf-8", newline="\n")
        (d / MANIFEST).write_text(files.manifest, encoding="utf-8", newline="\n")
        (d / EXAMPLES).write_text(files.examples, encoding="utf-8", newline="\n")
        (d / "problems.txt").write_text("\n".join(p.render() for p in problems) or "none\n", encoding="utf-8", newline="\n")
        (d / "response.txt").write_text(raw, encoding="utf-8", newline="\n")
