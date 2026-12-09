"""Write native tests (or the neutral vectors) for a verified project, and check they are current.

Every export is recorded in the project's vectocheck.tests.json, so `vectocheck export-tests <folder>
--check` (and the plugin's hook) can tell when the contract or examples changed but the exported
tests were not regenerated. Generated files are always rewritten; glue files are written once and
never overwritten, because they hold the person's own wiring.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from .native_tests import LANGS, Options, lang_of, render
from .project import Project
from .testvectors import build, dumps

EXPORTS = "vectocheck.tests.json"
VECTORS_FILE = "vectocheck_vectors.json"
TARGETS = ("json",) + LANGS


@dataclass
class ExportResult:
    lang: str
    out: Path
    written: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    glue_created: list[str] = field(default_factory=list)
    glue_kept: list[str] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)
    cases: int = 0
    recorded: bool = False
    replaced: list[str] = field(default_factory=list)   # earlier exports of this language, no longer tracked
    notes: list[str] = field(default_factory=list)      # plain-words things the person or AI should know

    def as_dict(self) -> dict:
        return {"language": self.lang, "out": str(self.out), "cases": self.cases, "written": self.written,
                "unchanged": self.unchanged, "glue_created": self.glue_created, "glue_kept": self.glue_kept,
                "stale": self.stale, "recorded": self.recorded, "replaced": self.replaced, "notes": self.notes}


def target_of(name: str) -> str:
    return "json" if name.lower() == "json" else lang_of(name)


def _go_package(out: Path) -> str:
    for p in sorted(out.glob("*.go")) if out.is_dir() else []:
        m = re.search(r"^package\s+([a-z_][a-z0-9_]*)", p.read_text(encoding="utf-8", errors="replace"), re.M)
        if m:
            return m.group(1)
    name = re.sub(r"[^a-z0-9_]", "_", out.name.lower()) or "main"
    return name if re.match(r"[a-z_]", name) else "main"


def _files(vectors: dict, target: str, out: Path, opts: Options) -> tuple[dict[str, str], dict[str, str]]:
    if target == "json":
        return {VECTORS_FILE: dumps(vectors)}, {}
    if target == "go" and not opts.go_package:
        opts = replace(opts, go_package=_go_package(out))
    return render(vectors, target, opts)


def _rel(proj: Project, out: Path) -> str:
    try:
        return os.path.relpath(out, proj.root).replace(os.sep, "/")
    except ValueError:  # different drive on Windows
        return str(out)


def load_exports(proj: Project) -> list[dict]:
    p = proj.root / EXPORTS
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [e for e in data.get("exports", []) if isinstance(e, dict) and "language" in e and "out" in e]


def _save_exports(proj: Project, exports: list[dict]) -> None:
    exports = sorted(exports, key=lambda e: (e["out"], e["language"]))
    (proj.root / EXPORTS).write_text(json.dumps({"exports": exports}, indent=2) + "\n", encoding="utf-8", newline="\n")


def _record(proj: Project, entry: dict, add: bool = False) -> list[str]:
    """Record one export. Unless `add`, it replaces earlier exports of the same language (the tests
    moved to a new folder), so the lock and CI never keep running a folder that is no longer used.
    Returns the folders it stopped tracking."""
    keep, dropped = [], []
    for e in load_exports(proj):
        if e["language"] == entry["language"] and (e["out"] == entry["out"] or not add):
            if e["out"] != entry["out"]:
                dropped.append(e["out"])
            continue
        keep.append(e)
    _save_exports(proj, keep + [entry])
    return dropped


def repo_root(proj: Project) -> Path | None:
    from .guard import git_root
    return git_root(proj.root)


def inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def resolve_out(proj: Project, out: Path | str) -> Path:
    """Where a tests folder really is. An absolute path is used as given. A relative one is relative to the
    project folder, and that is the one place it can be: but when the person (or the AI) probably meant the
    same words relative to the repository, and a folder with that name
    already exists there, say so and stop, instead of quietly writing into a second, new folder."""
    p = Path(out).expanduser()
    if p.is_absolute():
        return p.resolve()
    here = (proj.root / p).resolve()
    if here.exists():
        return here
    others = []
    for base in (repo_root(proj),):
        if base is not None:
            cand = (base / p).resolve()
            if cand != here and cand.is_dir() and cand not in others:
                others.append(cand)
    if others:
        raise ValueError(
            f"`{out}` is relative, so it means {here} (inside the project folder {proj.root}), which does not "
            f"exist yet. But a folder with that name already exists at {others[0]}. Nothing was written. Pass the "
            "full path of the tests folder you want, so the tests land where the app can run them.")
    return here


def _generated_names(target: str) -> list[str]:
    return {"json": [VECTORS_FILE], "python": ["test_vectocheck_contract.py"],
            "typescript": ["vectocheck_contract.test.ts"], "go": ["vectocheck_contract_test.go"],
            "rust": ["vectocheck_contract.rs"]}.get(target, [])


def _gone(proj: Project, e: dict) -> bool:
    """True when none of a recorded export's generated files exist any more (the folder was removed)."""
    out = proj.root / e["out"]
    names = _generated_names(e.get("language", ""))
    return bool(names) and not any((out / n).is_file() for n in names)


def rust_default(proj: Project, out: Path, files: list[str]) -> tuple[str | None, str | None]:
    """The command that runs Rust tests exported into `out`, read from the crate's Cargo.toml, and a note."""
    from . import guard as g
    git = repo_root(proj)
    base = git or proj.root
    found = g.find_crate(out, git)
    if found is None:
        return None, ("No Cargo.toml was found above the tests folder, so no test command was written; "
                      "export into a crate's tests/ or src/ folder, or pass the command that runs them.")
    crate, bin_name, has_lib = found
    rel = lambda p: _posix_rel(p, base) if inside(p, base) else str(p)  # noqa: E731
    return g.rust_command(rel(out), files, rel(crate), bin_name, has_lib)


def export(proj: Project, target: str, out: Path | str, opts: Options | None = None, check: bool = False,
           record: bool = True, command: str | None = None, add: bool = False) -> ExportResult:
    """Raises testvectors.NotVerified if the project does not verify.

    `add`: keep earlier exports of the same language as well (two crates, two test folders). By default
    an export replaces them, so a folder that is no longer used drops out of the lock and CI."""
    target = target_of(target)
    opts = opts or Options()
    out = resolve_out(proj, out)
    vectors = build(proj)
    generated, glue = _files(vectors, target, out, opts)
    res = ExportResult(target, out, cases=len(vectors["cases"]))
    for rel, text in generated.items():
        p = out / rel
        current = p.read_text(encoding="utf-8") if p.is_file() else None
        if current == text:
            res.unchanged.append(rel)
        elif check:
            res.stale.append(rel)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            res.written.append(rel)
    for rel, text in glue.items():
        p = out / rel
        if p.exists():
            res.glue_kept.append(rel)
        elif not check:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            res.glue_created.append(rel)
    if target == "rust" and not command:
        _, note = rust_default(proj, out, sorted(generated))
        if note:
            res.notes.append(note)
    git = repo_root(proj)
    if record and not check and git is not None and not inside(out, git):
        # Tests outside the repo can't be committed, so CI could never run them: export them, but keep
        # them out of the record, the lock and the CI workflow.
        res.notes.append(f"{out} is outside this project's git repository ({git}), so these tests were written "
                         "there but are not tracked: the drift guard and CI only cover test folders inside the "
                         "repository. Export into a folder inside it to have them run on every change.")
        record = False
    if record and not check:
        entry = {"language": target, "out": _rel(proj, out), "calls": opts.calls, "errors": opts.errors}
        if target == "go":
            entry["go_package"] = opts.go_package or _go_package(out)
        old = next((e for e in load_exports(proj) if e["language"] == target and e["out"] == entry["out"]), {})
        if command or old.get("command"):
            entry["command"] = command or old["command"]   # how the app runs these tests, for the CI workflow
        res.replaced = _record(proj, entry, add)
        res.recorded = True
        for r in res.replaced:
            res.notes.append(f"The earlier {target} tests in {r} are no longer tracked (this export replaces them), "
                             "so the lock and CI stop running them. Their files were left in place; delete them if "
                             "they are not needed. To keep both folders, export with add.")
    return res


def check_all(proj: Project) -> list[ExportResult]:
    """Re-render every recorded export and report which generated files no longer match."""
    results = []
    for e in load_exports(proj):
        opts = Options(calls=e.get("calls", "observed"), errors=e.get("errors", "text"),
                       go_package=e.get("go_package"))
        results.append(export(proj, e["language"], e["out"], opts, check=True, record=False))
    return results


# ------------------------------------------------------------------ the drift guard
LOCK_BUDGET = 1_000_000     # mutants x cases measured on the person's own computer when saving the lock


def pinned_and_confirmed(files, budget: int) -> tuple[int | None, int, str]:
    """How pinned down (completeness %), how many cases the person confirmed, and a plain coverage
    label, for the lock. The label is never empty."""
    from . import workflow as wf
    from .confirm import CONFIRMED
    from .examples import expand_examples
    from .project import validate
    rep = validate(files)
    try:
        examples = json.loads(files.examples)
    except (json.JSONDecodeError, RecursionError):
        examples = []
    cases, _ = expand_examples(examples)
    confirmed = sum(1 for c in cases if isinstance(c, dict) and str(c.get("name", "")).startswith(CONFIRMED))
    if not rep.ok:
        return None, confirmed, wf.coverage_label({"measured": False, "why": "the project does not verify"})
    caps = rep.manifest.get("capabilities", {}) if isinstance(rep.manifest, dict) else {}
    limits = {c: ((b.get("config") or {}).get("max_calls")) for c, b in caps.items() if isinstance(b, dict)}
    limits = {c: v for c, v in limits.items() if isinstance(v, int)}
    comp = wf.completeness(files.contract, rep.checked, examples, limits, budget)
    return comp.get("percent"), confirmed, wf.coverage_label(comp)


def guard_plan(proj: Project, hook: bool = True) -> list[str]:
    """What install_guard will put on the person's computer, in plain words, before anything is written.
    Nothing here asks a technical question: it says what will be added and how to say no."""
    from . import guard as g
    git = g.git_root(proj.root)
    base = git or proj.root
    pdir = _posix_rel(proj.root, base) if git else "."
    at = lambda f: f if pdir == "." else f"{pdir}/{f}"  # noqa: E731
    try:
        name = json.loads(proj.read().manifest).get("name") or proj.root.name
    except (OSError, ValueError, AttributeError):
        name = proj.root.name
    lines = [f"VectoCheck will add these to your project ({base}):",
             f"- {at(g.LOCK)}: a fingerprint of your rules as they were checked, so a later change that skips the "
             "check is noticed.",
             f"- {at(g.GUARD)}: a small check that compares the rules with that fingerprint. It only reads files "
             "and changes nothing."]
    if git is None:
        lines.append("- No git repository was found, so no automatic checks on save or on GitHub will be set up.")
        return lines
    lines.append(f"- .github/workflows/vectocheck-{g.slug(str(name))}.yml: makes GitHub run that check, and your "
                 "tests, on every push. It does nothing until the file is committed.")
    hook_file = git / ".git" / "hooks" / "pre-commit"
    if not hook:
        lines.append("- No commit check: you said not to add one.")
    elif not hook_file.exists():
        lines.append("- .git/hooks/pre-commit: a check that runs on this computer each time you save a version "
                     "(commit) and stops it if the rules changed without being checked again. It is not part of "
                     "the project files, so it only protects this computer. Say 'no commit check' to skip it.")
    else:
        cur = hook_file.read_text(encoding="utf-8", errors="replace")
        if g.HOOK_MARK in cur or g.GUARD in cur:
            lines.append("- The commit check on this computer is already set up; nothing to change.")
        else:
            lines.append("- You already have a commit check on this computer (.git/hooks/pre-commit). It will be "
                         "left exactly as it is; VectoCheck will tell you the one line to add if you want it.")
    for e in load_exports(proj):
        out = (proj.root / e["out"]).resolve()
        if not inside(out, git):
            lines.append(f"- Your {e['language']} tests in {out} are outside this repository, so they will not be "
                         "part of these checks.")
    return lines


def install_guard(proj: Project, budget: int = LOCK_BUDGET, hook: bool = True) -> dict:
    """Write the lock and guard script for every recorded export, and the CI workflow and pre-commit
    hook into the git repository that holds the project. Call after export()."""
    from . import guard as g
    files = proj.read()
    vectors = build(proj)
    plan = guard_plan(proj, hook)       # worked out before anything is written, so it says what was new
    git = g.git_root(proj.root)
    base = git or proj.root
    project_dir = _posix_rel(proj.root, base) if git else "."
    entries, skipped, kept, warnings = [], [], [], []
    for e in load_exports(proj):
        out = (proj.root / e["out"]).resolve()
        if git is not None and not inside(out, git):
            skipped.append(f"{e['language']} tests in {out}: outside the git repository, so CI can't run them")
            continue
        if _gone(proj, e):
            skipped.append(f"{e['language']} tests in {e['out']}: the folder no longer has them, so they were dropped")
            continue
        kept.append(e)
        opts = Options(calls=e.get("calls", "observed"), errors=e.get("errors", "text"), go_package=e.get("go_package"))
        generated, _ = _files(vectors, e["language"], out, opts)
        repo_dir = _posix_rel(out, base) if git else _rel(proj, out)
        default = rust_default(proj, out, sorted(generated))[0] if e["language"] == "rust" else None
        entries.append(g.entry(e["language"], e["out"], repo_dir, generated, opts.calls, opts.errors,
                               e.get("go_package"), e.get("command"), default))
        if e["language"] != "json" and not entries[-1].get("command"):
            warnings.append(f"WARNING: no command was found that runs the {e['language']} tests in {e['out']}, so "
                            "CI will NOT run them. Pass test_command (the one line that runs them from the "
                            "repository root) and export again.")
        else:
            warnings += _missing_targets(entries[-1].get("command"), base, e)
    if skipped:
        _save_exports(proj, kept)    # stale records go, so the next export doesn't bring them back
    pct, confirmed, label = pinned_and_confirmed(files, budget)
    name = (vectors.get("project") or proj.root.name)
    (proj.root / g.LOCK).write_text(g.lock_text(g.lock_data(name, files.digest(), entries, pct, confirmed,
                                                            len(vectors["cases"]), label)), encoding="utf-8", newline="\n")
    (proj.root / g.GUARD).write_text(g.GUARD_SCRIPT, encoding="utf-8", newline="\n")
    done = {"lock": g.LOCK, "guard": g.GUARD, "completeness": pct, "coverage": label, "confirmed": confirmed,
            "skipped": skipped, "warnings": warnings, "commands": [e.get("command") for e in entries if e.get("command")]}
    if git is None:
        done["workflow"] = None
        done["hook"] = "no git repository found above the project, so no CI workflow or hook was installed"
        done["workflow_text"] = g.workflow(name, ".", entries)
        done["plan"] = plan
        return done
    wpath = git / ".github" / "workflows" / f"vectocheck-{g.slug(name)}.yml"
    text = g.workflow(name, project_dir, entries)
    if wpath.exists() and g.WORKFLOW_MARK not in wpath.read_text(encoding="utf-8", errors="replace"):
        done["workflow"] = None
        done["workflow_note"] = f"{_posix_rel(wpath, git)} exists and was not written by VectoCheck; left alone"
        done["workflow_text"] = text
    else:
        wpath.parent.mkdir(parents=True, exist_ok=True)
        wpath.write_text(text, encoding="utf-8", newline="\n")
        done["workflow"] = _posix_rel(wpath, git)
    done["hook"] = g.install_hook(git, project_dir) if hook else "not installed (hook: false)"
    done["plan"] = plan
    return done


def _missing_targets(command: str | None, base: Path, e: dict) -> list[str]:
    """Warn when a CI command names a Cargo.toml that is not there (relative to the repository root)."""
    out = []
    for m in re.finditer(r"--manifest-path\s+'?([^\s']+)'?", command or ""):
        if not (base / m.group(1)).is_file():
            out.append(f"WARNING: the CI command for the {e['language']} tests names {m.group(1)}, which does not "
                       f"exist under {base}, so CI would fail for the wrong reason. Check the folder and export again.")
    return out


def _posix_rel(p: Path, base: Path) -> str:
    return os.path.relpath(p, base).replace(os.sep, "/")
