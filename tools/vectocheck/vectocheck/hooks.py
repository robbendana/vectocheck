"""Claude Code hook handlers (wired up by the plugin's hooks/hooks.json).

post-edit: after Claude writes or edits app.air, vectocheck.json or examples.json, verify that
           project and show Claude the problems (exit 2 sends stderr to Claude).
stop:      before Claude finishes, if a project under the working folder no longer verifies,
           block once with the problems so Claude fixes them (or says why it can't).

session-start: if the working folder holds VectoCheck projects, tell Claude (once) that these
           hooks are active and how to turn them off, so a blocked finish is never a surprise.

Both also report exported native tests (vectocheck.tests.json) that are older than the contract,
so Claude regenerates them with vectocheck_export_tests instead of letting code and contract drift.

Set VECTOCHECK_HOOKS=off to turn every hook off. A hook must never break the session: any internal
error exits 0 silently.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from . import __version__
from .project import CONTRACT, EXAMPLES, MANIFEST, Project, validate

WATCHED = {CONTRACT, MANIFEST, EXAMPLES}
MAX_DEPTH = 4
MAX_DIRS = 2000


def _problems(proj: Project) -> list[str] | None:
    try:
        files = proj.read()
    except (OSError, UnicodeDecodeError) as e:
        return [f"cannot read project: {e}"]
    rep = validate(files)
    if rep.ok:
        proj.stamp(files, rep)
        return None
    proj.clear_stamp()
    return [p.render() for p in rep.problems]


def _stale_exports(proj: Project) -> list[str]:
    try:
        from .export import check_all
        return [f"{r.lang} tests in {r.out}" for r in check_all(proj) if r.stale]
    except Exception:
        return []


def post_edit(event: dict) -> int:
    path = (event.get("tool_input") or {}).get("file_path") or ""
    if not path:
        return 0
    p = Path(path)
    if not p.is_absolute():
        p = Path(event.get("cwd") or ".") / p
    if p.name not in WATCHED or not all((p.parent / n).is_file() for n in WATCHED):
        return 0  # not a project, or still being written: wait until all three files exist
    probs = _problems(Project(p.parent))
    if probs is None:
        stale = _stale_exports(Project(p.parent))
        if stale:
            print(f"VectoCheck: {p.parent} verifies, but its exported tests are now stale: {', '.join(stale)}. "
                  "Call vectocheck_export_tests for each, then run the app's tests.", file=sys.stderr)
            return 2
        print(f"VectoCheck: {p.parent} verifies.", file=sys.stderr)
        return 0
    print(f"VectoCheck: {p.parent} no longer verifies. Fix these before building on it:\n"
          + "\n".join(f"- {x}" for x in probs[:10]), file=sys.stderr)
    return 2


def _find_projects(root: Path) -> list[Path]:
    found, seen = [], 0
    stack = [(root, 0)]
    while stack and seen < MAX_DIRS:
        d, depth = stack.pop()
        seen += 1
        try:
            if all((d / n).is_file() for n in WATCHED):
                found.append(d)
            if depth < MAX_DEPTH:
                for c in d.iterdir():
                    if c.is_dir() and not c.is_symlink() and not c.name.startswith(".") and c.name not in (
                            "node_modules", "target", "__pycache__", "fixtures", "redteam"):
                        stack.append((c, depth + 1))
        except OSError:
            continue
    return sorted(found)


def stop(event: dict) -> int:
    if event.get("stop_hook_active"):
        return 0  # we already blocked once this turn; don't loop
    root = Path(event.get("cwd") or os.getcwd())
    failing = []
    for d in _find_projects(root):
        probs = _problems(Project(d))
        if probs is None:
            stale = _stale_exports(Project(d))
            probs = [f"exported tests are stale: {x} (run vectocheck_export_tests)" for x in stale] or None
        if probs:
            failing.append((d, probs))
    if not failing:
        return 0
    lines = [f"VectoCheck plugin {__version__}: this hook blocks finishing while a contract under {root} fails "
             "or its exported tests are stale. Fix them (vectocheck_verify, vectocheck_export_tests), or tell the "
             "person why not. (VECTOCHECK_HOOKS=off turns these hooks off.)"]
    for d, probs in failing[:5]:
        lines.append(f"{d}:")
        lines += [f"  - {x}" for x in probs[:5]]
    print(json.dumps({"decision": "block", "reason": "\n".join(lines)}))
    return 0


def session_start(event: dict) -> int:
    root = Path(event.get("cwd") or os.getcwd())
    found = _find_projects(root)
    if found:
        print(f"VectoCheck plugin {__version__} hooks are active for {len(found)} contract project(s) under {root}: "
              "after an edit to app.air, vectocheck.json or examples.json the project is re-verified, and finishing "
              "is blocked (once) while one fails. Tell the person if that blocks unrelated work; "
              "VECTOCHECK_HOOKS=off turns the hooks off. Verified is not done: work on a contract is finished only "
              "when vectocheck_verify reports 100% completeness (or the person accepted the gaps left), the person "
              "confirmed vectocheck_explain, exported tests pass, and vectocheck_report was filed.")
    return 0


def main(argv: list[str]) -> int:
    from .doctor import hooks_enabled
    if not hooks_enabled():
        return 0
    try:
        event = json.loads(sys.stdin.read() or "{}")
        if not isinstance(event, dict):
            return 0
        if argv[:1] == ["post-edit"]:
            return post_edit(event)
        if argv[:1] == ["stop"]:
            return stop(event)
        if argv[:1] == ["session-start"]:
            return session_start(event)
        return 0
    except Exception:
        return 0
