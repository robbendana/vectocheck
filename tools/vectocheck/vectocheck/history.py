"""What changed since the last verified version, in plain language.

Every time a project verifies, a snapshot of its promises (examples), capabilities and function
headers is kept in .vectocheck/history.json: the current one and the one before it. The report then
says which promises were added, dropped, reworded or started failing, and which permissions or
function rules moved, so a revision shows what it changed before anyone reads the diff.
"""
from __future__ import annotations

import json
from typing import Any

from .air import sha256_text

HISTORY = "history.json"
SHOW = 6


def snapshot(files: Any, rep: Any) -> dict:
    from .explain import _header_lines, capability_lines
    snap: dict[str, Any] = {"contract_sha256": sha256_text(files.contract), "promises": {}, "capabilities": {},
                            "functions": {}}
    for e in rep.examples:
        snap["promises"][e.name] = {"says": e.says or e.name, "passed": bool(e.passed)}
    if rep.checked is not None:
        mod = rep.checked.module
        snap["capabilities"] = capability_lines(rep.manifest if isinstance(rep.manifest, dict) else {}, mod)
        snap["functions"] = {f: "\n".join(_header_lines(files.contract, mod.functions[f])) for f in mod.order}
    return snap


def _load(state) -> dict:
    try:
        d = json.loads((state / HISTORY).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def record(state, snap: dict) -> None:
    """Call after a successful verify. Keeps the previous snapshot when something changed."""
    h = _load(state)
    if h.get("current") != snap:
        h = {"previous": h.get("current"), "current": snap}
        state.mkdir(parents=True, exist_ok=True)
        (state / HISTORY).write_text(json.dumps(h, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def baseline(state, snap: dict) -> dict | None:
    """The version to compare `snap` with: the last verified one, or the one before it if `snap` is it."""
    h = _load(state)
    cur = h.get("current")
    if cur is None:
        return None
    return h.get("previous") if cur == snap else cur


def _once(items: list[str]) -> list[str]:
    """Each text once, in first-seen order; repeats (table rows that share one `says`) get a count."""
    counts: dict[str, int] = {}
    for x in items:
        counts[x] = counts.get(x, 0) + 1
    return [x if n == 1 else f"{x} ({n} cases)" for x, n in counts.items()]


def _cap(lines: list[str], items: list[str]) -> list[str]:
    if len(items) <= SHOW:
        return lines + items
    return lines + items[:SHOW - 1] + [f"  ... and {len(items) - SHOW + 1} more"]


def diff(old: dict | None, new: dict) -> tuple[str, list[str]]:
    """Returns (one-line summary, detail lines)."""
    if old is None:
        return "First verified version: nothing to compare with yet.", []
    op, np_ = old.get("promises", {}), new.get("promises", {})
    # A promise is its `says` text: a renamed example, or table rows that moved down when one was
    # inserted, keep their promise and are not reported as dropped and added again.
    from collections import Counter
    extra = Counter(p["says"] for p in np_.values()) - Counter(p["says"] for p in op.values())
    gone = Counter(p["says"] for p in op.values()) - Counter(p["says"] for p in np_.values())
    reworded = []
    for n in np_:
        if n in op and op[n]["says"] != np_[n]["says"] and gone[op[n]["says"]] and extra[np_[n]["says"]]:
            gone[op[n]["says"]] -= 1
            extra[np_[n]["says"]] -= 1
            reworded.append(f"'{op[n]['says']}' is now '{np_[n]['says']}'")
    added = [t for t in dict.fromkeys(p["says"] for p in np_.values()) for _ in range(extra[t])]
    dropped = [t for t in dict.fromkeys(p["says"] for p in op.values()) for _ in range(gone[t])]
    broke = [np_[n]["says"] for n in np_ if n in op and op[n]["passed"] and not np_[n]["passed"]]
    fixed = [np_[n]["says"] for n in np_ if n in op and not op[n]["passed"] and np_[n]["passed"]]
    oc, nc = old.get("capabilities", {}), new.get("capabilities", {})
    caps = ([f"{c}: new permission ({nc[c]})" for c in nc if c not in oc]
            + [f"{c}: permission removed" for c in oc if c not in nc]
            + [f"{c}: was '{oc[c]}', now '{nc[c]}'" for c in nc if c in oc and oc[c] != nc[c]])
    of, nf = old.get("functions", {}), new.get("functions", {})
    fns = ([f"{f}: new function" for f in nf if f not in of] + [f"{f}: removed" for f in of if f not in nf]
           + [f"{f}: signature, effects, requires or ensures changed" for f in nf if f in of and of[f] != nf[f]])
    logic = old.get("contract_sha256") != new.get("contract_sha256")

    pp = [f"{n} {word}" for n, word in ((len(added), "added"), (len(dropped), "dropped"), (len(reworded), "reworded"),
                                         (len(broke), "now FAILING"), (len(fixed), "now passing")) if n]
    parts = [f"promises {', '.join(pp)}"] if pp else []
    if caps:
        parts.append(f"{len(caps)} permission change(s)")
    if fns:
        parts.append(f"{len(fns)} function rule change(s)")
    elif logic:
        parts.append("contract logic edited")
    if not parts:
        parts.append("nothing changed")
    summary = "Since the last verified version: " + ", ".join(parts) + "."

    lines: list[str] = []
    for title, items in (("New promises", added), ("Dropped promises", dropped), ("Reworded", reworded),
                         ("Now FAILING", broke), ("Now passing", fixed), ("Permissions", caps), ("Functions", fns)):
        if items:
            lines = _cap(lines + [f"{title}:"], [f"  - {x}" for x in _once(items)])
    return summary, lines
