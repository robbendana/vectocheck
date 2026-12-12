"""`vectocheck doctor`: a one-line install check.

Checks the Python version, that the verifier and the runtime load from this checkout, that a tiny
contract verifies and runs, that the plugin manifest and marketplace pin the same version as the
package, and whether the Claude Code hooks are on (they re-verify after edits and block finishing
while a contract under the working folder fails, which can surprise in other repositories).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from . import __version__

MIN_PYTHON = (3, 11)
PROBE = ('module doctor.probe version "1"\n'
         'fn ok(name: String) -> Result[Bool, String]\n  effects []\n'
         '{\n  return Ok(any(words(name), w => w == "send"))\n}\n')


def hooks_enabled() -> bool:
    return os.environ.get("VECTOCHECK_HOOKS", "on").strip().lower() not in ("off", "0", "false", "no")


def plugin_versions(repo: Path) -> dict[str, str]:
    out = {}
    for rel, pick in ((".claude-plugin/plugin.json", lambda d: d.get("version")),
                      (".claude-plugin/marketplace.json",
                       lambda d: next((p.get("version") for p in d.get("plugins", []) if p.get("name") == "vectocheck"), None))):
        try:
            v = pick(json.loads((repo / rel).read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError, AttributeError):
            v = None
        out[rel] = v or "missing"
    return out


def doctor(cwd: Path) -> tuple[bool, str, list[str]]:
    details: list[str] = []
    problems: list[str] = []
    py = sys.version_info[:3]
    details.append(f"Python {'.'.join(map(str, py))} at {sys.executable}")
    if py[:2] < MIN_PYTHON:
        problems.append(f"needs Python {'.'.join(map(str, MIN_PYTHON))}+")
    try:
        from .air import REPO_ROOT, Interpreter, check_contract
        checked, prob = check_contract(PROBE)
        if prob is not None:
            problems.append(f"verifier rejected the probe contract: {prob.render(False)}")
        else:
            res = Interpreter(checked, {}).call("ok", ["get_and_send_all"])
            if res.name != "Ok" or res.args[0] is not True:
                problems.append(f"runtime gave {res} for the probe")
        details.append(f"verifier and runtime from {REPO_ROOT}")
    except Exception as e:  # report, never crash
        problems.append(f"verifier/runtime failed to load: {type(e).__name__}: {e}")
        parents = Path(__file__).resolve().parents
        REPO_ROOT = parents[3] if len(parents) > 3 else parents[-1]
    pins = plugin_versions(REPO_ROOT) if (REPO_ROOT / ".claude-plugin").is_dir() else {}
    if not pins:
        details.append("installed package mode (repo plugin manifests not present)")
    for rel, v in pins.items():
        details.append(f"{rel} version {v}")
        if v != __version__:
            problems.append(f"{rel} pins {v}, package is {__version__}")
    if hooks_enabled():
        from .hooks import _find_projects
        n = len(_find_projects(cwd))
        hooks = (f"hooks ON ({n} project(s) under {cwd}): they re-verify after edits and block finishing while a "
                 "contract fails; set VECTOCHECK_HOOKS=off to disable")
    else:
        hooks = "hooks OFF (VECTOCHECK_HOOKS=off)"
    details.append(hooks)
    if problems:
        return False, f"VectoCheck {__version__}: NOT OK: " + "; ".join(problems), details
    pin_note = f", plugin pinned {__version__}" if pins else ", installed package"
    return True, (f"VectoCheck {__version__}: OK (Python {py[0]}.{py[1]}, verifier and runtime load{pin_note}); {hooks}."), details
