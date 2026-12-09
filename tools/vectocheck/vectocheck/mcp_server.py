"""VectoCheck as an MCP server: the host AI drafts, VectoCheck verifies.

Inside Claude Code (or any MCP client) the model you are already talking to writes the contract,
manifest and examples. This server never calls a model and needs no API key. It gives the model
the language reference, checks what it wrote with the same deterministic verifier the CLI uses,
explains the result in plain English, runs verified entrypoints and reads the audit log.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio). Standard library only.
`Server.handle(message) -> response | None` is transport-free, so the same core can sit behind a
stateless HTTP transport later. Set VECTOCHECK_ROOT to confine every project path to one folder
(do that for any shared or remote deployment).

Nothing but JSON-RPC may go to stdout: program output is captured and returned in the result.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .explain import explain
from .project import CONTRACT, EXAMPLES, INTENT, MANIFEST, Files, Project, validate
from . import workflow as wf

SERVER_NAME = "vectocheck"
PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_TEXT = 400_000          # largest contract / manifest / examples text accepted in one call
VERIFY_BUDGET = 100_000     # mutants x cases verify runs itself to measure completeness

INSTRUCTIONS = (
    "VectoCheck turns intent into a verified contract before any code is written. You draft; it checks. "
    "Use it on every task without being asked: if the person brings existing code or just says to use "
    "VectoCheck on their project, start with vectocheck_scan (it finds the part VectoCheck can protect; they never "
    "decide whether it fits); for a described change start with vectocheck_triage. Then vectocheck_guide (pass the "
    "request as intent), write app.air, vectocheck.json and examples.json "
    "(vectocheck_save if you can't write files), then call vectocheck_verify and fix every problem until it says "
    "verified. Verified is not done: verify also measures completeness (whether a slightly wrong contract would "
    "pass your examples) and lists the gaps. Every tool answer ends with `Next:`; follow it.\n\n"
    + wf.DONE_TEXT + "\n\nPlaybooks (MCP prompts, and resources vectocheck://playbook/<name>):\n" + wf.playbook_index()
)


class ToolError(Exception):
    """Reported to the model as a tool result with isError, not as a protocol error."""


# ------------------------------------------------------------------ paths
def _root() -> Path | None:
    r = os.environ.get("VECTOCHECK_ROOT")
    return Path(r).expanduser().resolve() if r else None


def _project(path: Any, must_exist: bool = True) -> Project:
    if not isinstance(path, str) or not path.strip():
        raise ToolError("`project` must be the path of a project folder")
    p = Path(path).expanduser()
    root = _root()
    if not p.is_absolute():
        p = (root or Path.cwd()) / p
    p = p.resolve()
    if root is not None and p != root and root not in p.parents:
        raise ToolError(f"project must be inside {root} (VECTOCHECK_ROOT)")
    proj = Project(p)
    if must_exist and not proj.exists():
        raise ToolError(f"no VectoCheck project in {p} (it needs {CONTRACT}). Write the files, or use vectocheck_save.")
    return proj


def _text(args: dict, key: str, required: bool = True) -> str:
    v = args.get(key)
    if v is None and not required:
        return ""
    if not isinstance(v, str):
        raise ToolError(f"`{key}` must be a string")
    if len(v) > MAX_TEXT:
        raise ToolError(f"`{key}` is too large (max {MAX_TEXT} characters)")
    return v


# ------------------------------------------------------------------ report shapes
def _report(rep, files: Files | None = None) -> dict:
    out: dict[str, Any] = {
        "verified": rep.ok,
        "problems": [p.as_dict() for p in rep.problems],
        "examples": [{"name": e.name, "says": e.says, "passed": e.passed, **({"detail": e.detail} if e.detail else {}),
                      "calls": e.calls} for e in rep.examples],
    }
    if rep.ok:
        out["next"] = wf.NEXT["mutate_ok"]
    else:
        first = rep.problems[0] if rep.problems else None
        out["next"] = wf.NEXT["unverified"]
        if first is not None and first.stage == "contract" and first.line and files is not None:
            lines = files.contract.splitlines()
            lo, hi = max(first.line - 3, 0), min(first.line + 2, len(lines))
            out["contract_context"] = "\n".join(f"{i + 1:4d}{' >' if i + 1 == first.line else '  '} {lines[i]}"
                                                for i in range(lo, hi))
    return out


def _complete(r: dict, rep, files: Files, budget: int = VERIFY_BUDGET, guard: bool | None = None) -> dict:
    """Verified is not done: measure completeness, list the gaps and set the next step."""
    if not r["verified"] or rep.checked is None:
        r["checklist"] = wf.checklist(False, None)
        return r
    try:
        examples = json.loads(files.examples)
    except (json.JSONDecodeError, RecursionError):
        examples = []
    comp = wf.completeness(files.contract, rep.checked, examples, _limits(rep), budget)
    hint = wf.decides_over_names(rep.checked, rep.manifest)
    r["headline"], r["next"] = wf.verified_status(len(r["examples"]), comp, hint)
    r["complete"] = comp["complete"]
    r["completeness"] = comp
    from .confirm import CONFIRMED
    r["confirmed"] = sum(1 for e in r["examples"] if str(e["name"]).startswith(CONFIRMED))
    r["checklist"] = wf.checklist(True, comp, hint, r["confirmed"], guard)
    return r


def _summary_line(r: dict) -> str:
    if r["verified"]:
        n = len(r["examples"])
        line = r.get("headline") or f"Verified: the contract checks, the manifest matches, {n} of {n} examples pass."
        line += f"\n{r['changed_since_last_verify']}" if r.get("changed_since_last_verify") else ""
        if r.get("guard_ok") is False:
            line += "\nDrift guard: " + " ".join(r.get("guard") or [])
        return wf.with_next(line, r["next"]) if r.get("next") else line
    lines = ["Not verified:"]
    from .confirm import CONFIRMED
    if any((p.get("where") or "").startswith(CONFIRMED) for p in r["problems"]):
        lines.append("Some examples the person confirmed fail: the person said what they want, so the contract is "
                     "wrong there, not the example. Change the contract.")
    for p in r["problems"]:
        loc = f" line {p['line']}" if p.get("line") else ""
        where = f" [{p['where']}]" if p.get("where") else ""
        lines.append(f"- {p['stage']}{where}{loc}: [{p['code']}] {p['message']}"
                     + (f"\n  Fix: {p['hint']}" if p.get("hint") and p["code"] != "X_FAILED" else ""))
    if r.get("contract_context"):
        lines.append("\n" + r["contract_context"])
    return wf.with_next("\n".join(lines), r["next"]) if r.get("next") else "\n".join(lines)


# ------------------------------------------------------------------ tools
def tool_triage(args: dict) -> tuple[str, dict]:
    change = _text(args, "change")
    files = args.get("files", [])
    if not (isinstance(files, list) and all(isinstance(f, str) for f in files)) or len(files) > 500:
        raise ToolError("`files` must be a list of file paths or names (at most 500)")
    t = wf.triage(change, files)
    return wf.triage_text(t), t


wf_with_next = wf.with_next


def tool_scan(args: dict) -> tuple[str, dict]:
    from . import scan as sc
    description = _text(args, "description", required=False)
    path = args.get("path")
    try:
        files = sc.normalize_files(args.get("files"), args.get("code"))
    except ValueError as e:
        raise ToolError(str(e)) from e
    if path is not None:
        if not isinstance(path, str) or not path.strip():
            raise ToolError("`path` must be a folder or file path")
        p = Path(path).expanduser()
        root = _root()
        p = ((root or Path.cwd()) / p if not p.is_absolute() else p).resolve()
        if root is not None and p != root and root not in p.parents:
            raise ToolError(f"path must be inside {root} (VECTOCHECK_ROOT)")
        if not p.exists():
            raise ToolError(f"nothing at {p}")
        files = sc.read_folder(p) + files
    if not files and not description.strip():
        raise ToolError("give the code (`path` to a folder, `files`, or `code`) or a `description` of it")
    r = sc.scan(files, description)
    if args.get("report") is True:
        from .scan_report import report
        rep = report(r)
        r = {**r, "report_markdown": rep["markdown"], "report_html": rep["html"]}
        r["next"] = ("save report_html as vectocheck-report.html and report_markdown as vectocheck-report.md in the person's "
                     "project (or give them the text if you can't write files) and tell them, in one plain line, to open the "
                     "page, tick Yes or No, and paste the box at the bottom into any AI coding tool. Then carry on with the "
                     "next step of the scan: " + r["next"])
        return wf_with_next(rep["markdown"], r["next"]), r
    return sc.scan_text(r), r


def tool_guide(args: dict) -> tuple[str, dict]:
    from .prompts import draft_request, system_prompt
    intent = _text(args, "intent", required=False)
    guide = system_prompt()
    files_note = (
        "\n\n# How to deliver the project here\n"
        f"Write three files into the project folder: {CONTRACT} (the <contract>), {MANIFEST} (the <manifest>) and "
        f"{EXAMPLES} (the <examples>), plus {INTENT} with the person's words and your assumptions. Then call "
        "vectocheck_verify with the folder. If you can't write files, pass the same text to vectocheck_save. "
        "Ignore the tag-based output format above; it is for the command-line tool."
    )
    text = guide + files_note + "\n\n# " + wf.PLAYBOOKS["build"].markdown()
    if intent.strip():
        text += "\n\n# The request\n" + draft_request(intent)
    return wf.with_next(text, wf.NEXT["guide"]), {"characters": len(text), "next": wf.NEXT["guide"]}


def _verify_project(proj: Project, stamp: bool = True) -> dict:
    files = proj.read()
    rep = validate(files)
    if rep.ok and stamp:
        proj.stamp(files, rep)
    elif not rep.ok:
        proj.clear_stamp()
    from . import guard as g
    gok = None
    if (proj.root / g.LOCK).is_file():
        gok, glines = g.check(proj.root)
    r = _complete(_report(rep, files), rep, files, guard=gok)
    if rep.ok:
        r["changed_since_last_verify"] = proj.changes(files, rep)[0]
    if gok is not None:
        r["guard_ok"] = gok
        r["guard"] = glines
        if not gok and rep.ok and r.get("complete"):
            r["next"] = wf.NEXT["guard_failed"]
    return r


def tool_verify(args: dict, budget: int = VERIFY_BUDGET) -> tuple[str, dict]:
    if "project" in args:
        r = _verify_project(_project(args["project"]))
    else:
        if "manifest" not in args and "examples" in args:
            raise ToolError("pass `manifest` (vectocheck.json) alongside `contract` and `examples` "
                            "(to check only the contract, omit `examples`)")
        files = Files(_text(args, "contract"), _text(args, "manifest", False) or "{}",
                      _text(args, "examples", False) or "[]")
        rep = validate(files, from_model=True)
        r = _report(rep, files)
        if "manifest" in args:
            r = _complete(r, rep, files, budget)
        else:
            # contract-only check: report the contract verdict, not the missing manifest
            r["note"] = "Only the contract was checked. Pass manifest and examples, or a project folder, for a full check."
            r["problems"] = [p for p in r["problems"] if p["stage"] == "contract"]
            r["verified"] = rep.checked is not None
            r["examples"] = []
            r["complete"] = False
            r["headline"] = "The contract checks. Only the contract was checked, so this is not verified as a project yet."
            r["next"] = ("pass manifest and examples too: a contract alone is never done."
                         if r["verified"] else wf.NEXT["unverified"])
    return _summary_line(r), r


def tool_save(args: dict) -> tuple[str, dict]:
    proj = _project(args.get("project"), must_exist=False)
    if proj.root.exists() and any(proj.root.iterdir()) and not proj.exists():
        raise ToolError(f"{proj.root} is not empty and is not a VectoCheck project; pick a new folder")
    intent = _text(args, "intent", required=False)
    files = Files(_text(args, "contract"), _text(args, "manifest"), _text(args, "examples"),
                  intent or (proj.read().intent if proj.exists() else ""))
    rep = validate(files, from_model=True)
    proj.write(files)
    if rep.ok:
        proj.stamp(files, rep)
    else:
        proj.clear_stamp()
    from . import guard as g
    gok = None
    if (proj.root / g.LOCK).is_file():
        gok, glines = g.check(proj.root)
    r = _complete(_report(rep, files), rep, files, guard=gok)
    if rep.ok:
        r["changed_since_last_verify"] = proj.changes(files, rep)[0]
    if gok is not None:
        r["guard_ok"] = gok
        r["guard"] = glines
        if not gok and rep.ok and r.get("complete"):
            r["next"] = wf.NEXT["guard_failed"]
    r["saved_to"] = str(proj.root)
    return f"Saved to {proj.root}.\n" + _summary_line(r), r


def tool_explain(args: dict) -> tuple[str, dict]:
    proj = _project(args.get("project"))
    files = proj.read()
    rep = validate(files)
    changes = proj.changes(files, rep) if rep.checked is not None else None
    text = explain(files, rep, changes)
    extra: dict = {}
    if rep.ok:
        text, extra = with_questions(text, files, rep)
    nxt = wf.NEXT["explain"] if rep.ok else wf.NEXT["unverified"]
    return wf.with_next(text, nxt), {"verified": rep.ok, "next": nxt, **extra,
                                     **({"changed_since_last_verify": changes[0]} if changes else {})}


def with_questions(text: str, files: Files, rep, budget: int = VERIFY_BUDGET) -> tuple[str, dict]:
    """Explain ends with the questions to ask: a summary invites "looks right"; a concrete case doesn't."""
    from . import confirm as cf
    qs = questions_for(files, rep, {}, None, budget)
    text += "\n\n## Questions to ask the person\n" + cf.render(qs)
    return text, {"questions": [q.as_dict() for q in qs.decisions[:cf.MAX_DECISIONS]], "confirmed": qs.confirmed,
                  "open_must_answer": qs.open_must, **presentation(qs)}


def presentation(qs) -> dict:
    """How to put the questions to the person: decisions (riskiest first), notices, friction, overall."""
    from . import confirm as cf
    return {"decisions": [q.id for q in qs.decisions[:cf.MAX_DECISIONS]],
            "more_decisions_later": max(0, len(qs.decisions) - cf.MAX_DECISIONS),
            "answer_alone": [q.id for q in qs.decisions if q.alone],
            "for_your_info": [q.id for q in qs.fyi], "friction": qs.friction, "overall": qs.overall}


def tool_test(args: dict) -> tuple[str, dict]:
    proj = _project(args.get("project"))
    files = proj.read()
    rep = validate(files)
    r = _report(rep, files)
    if rep.checked is None:
        return _summary_line(r), r
    rows = [f"{'PASS' if e['passed'] else 'FAIL'}  {e['name']}: {e['says']}" + (f"\n      {e['detail']}" if e.get("detail") else "")
            for e in r["examples"]]
    passed = sum(e["passed"] for e in r["examples"])
    head = f"{passed} of {len(r['examples'])} examples pass."
    other = [p for p in r["problems"] if p["code"] != "X_FAILED"]
    if other:
        head += "\n" + "\n".join(f"- [{p['code']}] {p['message']}" for p in other)
    r["next"] = ("call vectocheck_verify: passing examples is not done until completeness is 100%."
                 if rep.ok else wf.NEXT["unverified"])
    return wf.with_next(head + "\n" + "\n".join(rows), r["next"]), r


def tool_run(args: dict) -> tuple[str, dict]:
    from .runner import NotReady, Runtime
    proj = _project(args.get("project"))
    entry = args.get("entry")
    if not isinstance(entry, str):
        raise ToolError("`entry` must be the name of an entrypoint")
    call_args = args.get("args", {})
    if not isinstance(call_args, (dict, list)):
        raise ToolError("`args` must be an object of named arguments (or a list in order)")
    # Approvals are denied: an MCP tool call has no person at a terminal to ask. The program sees
    # Ok(false) and must handle it, exactly as when `vectocheck run` has no terminal.
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            rt = Runtime(proj, approver=lambda _prompt: False, echo=False)
    except NotReady as e:
        raise ToolError(f"{e} Call vectocheck_verify on the project first.") from None
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            out = rt.call(entry, call_args)
    finally:
        rt.close()
    d = out.as_dict()
    text = json.dumps(d, indent=2, ensure_ascii=False)
    d["next"] = wf.NEXT["run"]
    return wf.with_next(text, d["next"]), d


def tool_audit(args: dict) -> tuple[str, dict]:
    from vectocheck_runtime.agent_harness import Err as RtErr
    from vectocheck_runtime.agent_harness import HashChainedAuditLog
    proj = _project(args.get("project"))
    last = args.get("last", 20)
    if not isinstance(last, int) or isinstance(last, bool) or not (1 <= last <= 500):
        raise ToolError("`last` must be a whole number from 1 to 500")
    path = proj.state / "audit.jsonl"
    if not path.exists():
        return "No runs recorded yet.", {"intact": True, "events": []}
    res = HashChainedAuditLog.verify_and_load_jsonl(path)
    if isinstance(res, RtErr):
        d = {"intact": False, "error": str(res.error if hasattr(res, "error") else res)}
        return f"The audit log FAILED verification: {d['error']}. Treat its contents as untrusted.", d
    events = res.value if hasattr(res, "value") else res
    events = list(events)
    tail = events[-last:]
    d = {"intact": True, "total_events": len(events), "events": tail}
    return (f"Audit log intact: {len(events)} events, hash chain verified. Last {len(tail)}:\n"
            + "\n".join(json.dumps(e, ensure_ascii=False) for e in tail)), d


def _limits(rep) -> dict:
    from .adapters import DEFAULT_MAX_CALLS
    caps = rep.manifest.get("capabilities", {}) if isinstance(rep.manifest, dict) else {}
    return {c: ((b.get("config") or {}).get("max_calls", DEFAULT_MAX_CALLS)) for c, b in caps.items() if isinstance(b, dict)}


def tool_corpus(args: dict) -> tuple[str, dict]:
    from .corpus import CorpusError, read_corpus, run_corpus
    proj = _project(args.get("project"))
    files = proj.read()
    rep = validate(files)
    if rep.checked is None:
        r = _report(rep, files)
        return _summary_line(r), r
    for k in ("entry", "arg"):
        if not isinstance(args.get(k), str):
            raise ToolError(f"`{k}` must be a string")
    if isinstance(args.get("values"), list):
        values = args["values"]
    elif isinstance(args.get("file"), str):
        path = (proj.root / args["file"]).resolve()
        if proj.root not in path.parents:
            raise ToolError("`file` must be inside the project folder")
        try:
            values = read_corpus(path)
        except CorpusError as e:
            raise ToolError(str(e)) from None
    else:
        raise ToolError("give `values` (a list) or `file` (a corpus file inside the project)")
    for k in ("args", "mocks"):
        if k in args and not isinstance(args[k], dict):
            raise ToolError(f"`{k}` must be an object")
    try:
        out = run_corpus(rep.checked, args["entry"], args["arg"], values, args.get("args"), args.get("mocks"),
                         args.get("expect"), _limits(rep))
    except CorpusError as e:
        raise ToolError(str(e)) from None
    d = out.as_dict()
    d["next"] = wf.NEXT["corpus"]
    return wf.with_next(out.render(), d["next"]), d


def questions_for(files: Files, rep, args: dict, values: list | None, budget: int = VERIFY_BUDGET):
    """The intent questions for a verified project (see confirm.py)."""
    from . import confirm as cf
    from .mutate import mutation_check
    examples = json.loads(files.examples)
    limits = _limits(rep)
    survivors = None
    notes = []
    if wf.mutation_work(files.contract, rep.checked, examples) <= budget:
        survivors = [m for m, _ in mutation_check(files.contract, rep.checked, examples, limits).survivors]
    else:
        notes.append("the project is too big to look for undecided cases here; vectocheck_mutate lists them")
    corpus = None
    if values is not None:
        for k in ("entry", "arg"):
            if not isinstance(args.get(k), str):
                raise ToolError(f"with `values`, `{k}` must say which function and parameter they go into")
        for k in ("args", "mocks"):
            if k in args and not isinstance(args[k], dict):
                raise ToolError(f"`{k}` must be an object")
        corpus = {"entry": args["entry"], "arg": args["arg"], "values": values,
                  **{k: args[k] for k in ("args", "mocks") if k in args}}
    qs = cf.build(files.contract, rep.checked, examples, limits, survivors, corpus)
    qs.notes = notes + qs.notes
    return qs


def confirm_core(files: Files, args: dict, values: list | None, budget: int = VERIFY_BUDGET
                 ) -> tuple[str, dict, str | None]:
    """Shared by the local and hosted vectocheck_confirm. Returns (text, data, new examples.json or None)."""
    from . import confirm as cf
    rep = validate(files)
    if not rep.ok:
        r = _report(rep, files)
        return _summary_line(r), r, None
    examples = json.loads(files.examples)
    qs = questions_for(files, rep, args, values, budget)
    answers = args.get("answers")
    if answers is None:
        nxt = (wf.NEXT["confirm_ask"] if qs.questions else
               (wf.NEXT["confirm_done"] if qs.confirmed else wf.NEXT["confirm_none"]))
        d = {"questions": [q.as_dict() for q in qs.questions], "confirmed": qs.confirmed,
             "open_must_answer": qs.open_must, "done": qs.done, "notes": qs.notes, **presentation(qs), "next": nxt}
        return wf.with_next(cf.render(qs), nxt), d, None
    try:
        new, lines, contra = cf.record(examples, qs, answers, rep.checked)
    except cf.ConfirmError as e:
        raise ToolError(str(e)) from None
    text = json.dumps(new, indent=2, ensure_ascii=False) + "\n"
    after = validate(Files(files.contract, files.manifest, text, files.intent))
    nxt = wf.NEXT["confirm_contradiction"] if contra else wf.NEXT["confirm_recorded"]
    head = (f"Recorded {len(lines)} answer{'s' if len(lines) != 1 else ''} as examples in the table "
            f"'{cf.CONFIRMED} (...)'.")
    if contra:
        head += (f" {len(contra)} contradict the contract: the person wants something else, so those examples fail "
                 "now. Change the contract (not the examples) until they pass.")
    d = {"recorded": len(lines), "contradictions": contra, "verified_after": after.ok, "next": nxt}
    return wf.with_next(head + "\n" + "\n".join(lines), nxt), d, text


def tool_confirm(args: dict) -> tuple[str, dict]:
    from .corpus import CorpusError, read_corpus
    proj = _project(args.get("project"))
    files = proj.read()
    values = None
    if isinstance(args.get("values"), list):
        values = args["values"]
    elif isinstance(args.get("file"), str):
        path = (proj.root / args["file"]).resolve()
        if proj.root not in path.parents:
            raise ToolError("`file` must be inside the project folder")
        try:
            values = read_corpus(path)
        except CorpusError as e:
            raise ToolError(str(e)) from None
    text, d, new = confirm_core(files, args, values)
    if new is not None:
        (proj.root / EXAMPLES).write_text(new, encoding="utf-8", newline="\n")
        d["examples_file"] = str(proj.root / EXAMPLES)
        text += f"\nSaved to {EXAMPLES}."
    return text, d


def tool_mutate(args: dict) -> tuple[str, dict]:
    from .mutate import mutation_check
    proj = _project(args.get("project"))
    files = proj.read()
    rep = validate(files)
    if not rep.ok:
        r = _report(rep, files)
        return "Verify the project first; the mutation check needs every example passing.\n" + _summary_line(r), r
    out = mutation_check(files.contract, rep.checked, json.loads(files.examples), _limits(rep))
    d = out.as_dict()
    d["next"] = wf.NEXT["mutate_gaps"] if (out.survivors or out.vacuous) else wf.NEXT["mutate_ok"]
    return wf.with_next(out.render(), d["next"]), d


def tool_doctor(args: dict) -> tuple[str, dict]:
    from .doctor import doctor
    ok, line, details = doctor(Path.cwd())
    return line + "\n" + "\n".join(f"- {d}" for d in details), {"ok": ok, "summary": line, "details": details}


def tool_adapters(args: dict) -> tuple[str, dict]:
    from .adapters import catalog_text
    return catalog_text(), {}


def _out_dir(proj: Project, out: Any) -> Path:
    from .export import resolve_out
    if not isinstance(out, str) or not out.strip():
        raise ToolError("`out` must be the folder to write the tests into (e.g. the app's tests folder)")
    p = resolve_out(proj, out)       # raises (ValueError) when a relative path is ambiguous
    root = _root()
    if root is not None and p != root and root not in p.parents:
        raise ToolError(f"out must be inside {root} (VECTOCHECK_ROOT)")
    return p


def _replay_modes(args: dict) -> tuple[str, str]:
    from .native_tests import CALL_MODES, ERROR_MODES
    calls, errors = args.get("calls", "observed"), args.get("errors", "text")
    if calls not in CALL_MODES or errors not in ERROR_MODES:
        raise ToolError(f"`calls` is one of {CALL_MODES}; `errors` is one of {ERROR_MODES}")
    return calls, errors


def tool_export_tests(args: dict) -> tuple[str, dict]:
    from . import guard as g
    from .export import check_all, export, install_guard
    from .native_tests import Options, valid_go_package
    from .testvectors import NotVerified
    proj = _project(args.get("project"))
    cmd = args.get("test_command")
    if cmd is not None and (not isinstance(cmd, str) or not cmd.strip() or len(cmd) > 500
                            or "\n" in cmd or "\r" in cmd):
        raise ToolError("`test_command` must be one line of shell (at most 500 characters)")
    try:
        if args.get("check") and not args.get("language"):
            results = check_all(proj)
            stale = [r for r in results if r.stale]
            has_lock = (proj.root / g.LOCK).is_file()
            gok, glines = g.check(proj.root) if has_lock else (False, ["No drift guard is installed yet."])
            d = {"stale": bool(stale), "exports": [r.as_dict() for r in results], "guard_ok": gok,
                 "guard": glines}
            if not results:
                return wf.with_next("No exported tests are recorded for this project.",
                                    "call vectocheck_export_tests with the app's language."), d
            if stale:
                return wf.with_next("Exported tests are STALE (the contract or examples changed): "
                                    + ", ".join(f"{r.lang} in {r.out}" for r in stale) + "\n" + "\n".join(glines),
                                    "call vectocheck_export_tests again for each, then run the app's tests."), d
            text = f"All {len(results)} exported test files match the verified contract.\n" + "\n".join(glines)
            return (text if gok else wf.with_next(text, "call vectocheck_export_tests again to install the guard.")), d
        lang = args.get("language")
        if not isinstance(lang, str):
            raise ToolError("`language` must be python, typescript, go, rust or json")
        if args.get("preview") and not args.get("check"):
            if args.get("guard", True) is False:
                out_preview = str(_out_dir(proj, args.get("out"))) if args.get("out") else "the target folder"
                plan = [f"Nothing was written. Would export {lang} tests into {out_preview} without a drift guard."]
                return wf.with_next("\n".join(plan),
                                    "call vectocheck_export_tests again without preview to write the tests."), {
                    "preview": True, "plan": plan}
            from .export import guard_plan
            plan = guard_plan(proj, args.get("hook", True) is not False)
            return wf.with_next("Nothing was written. Here is what the guard will add, in plain words:\n"
                                + "\n".join(plan),
                                "tell the person this list in your own plain words, then call "
                                "vectocheck_export_tests again without preview (add hook: false if they "
                                "don't want the commit check)."), {"preview": True, "plan": plan}
        calls, errors = _replay_modes(args)
        pkg = args.get("go_package")
        if pkg is not None and (not isinstance(pkg, str) or not valid_go_package(pkg)):
            raise ToolError("`go_package` must be a valid Go identifier (and not a Go keyword)")
        r = export(proj, lang, _out_dir(proj, args.get("out")), Options(calls, errors, pkg),
                   check=bool(args.get("check")), command=cmd, add=bool(args.get("add")))
        guarded = None
        if args.get("guard", True) is not False and not args.get("check"):
            hook = args.get("hook", True) is not False
            guarded = install_guard(proj, hook=hook)
    except NotVerified as e:
        raise ToolError(str(e)) from None
    except ValueError as e:
        raise ToolError(str(e)) from None
    d = r.as_dict()
    if args.get("check"):
        if r.stale:
            lines = [f"Exported {r.lang} tests in {r.out} are STALE (the contract or examples changed):"]
            lines += [f"- STALE {f}" for f in r.stale]
            d["next"] = "call vectocheck_export_tests again without check to regenerate them."
        else:
            lines = [f"Exported {r.lang} tests in {r.out} match the verified contract ({r.cases} cases)."]
            lines += [f"- {f} is current" for f in r.unchanged]
            lines += [f"- kept the existing glue {f}" for f in r.glue_kept]
            d["next"] = wf.NEXT["export"]
        return wf.with_next("\n".join(lines), d["next"]), d
    lines = [f"Exported {r.cases} cases as {r.lang} tests into {r.out}."]
    lines += [f"- wrote {f} (generated; never edit it, export again instead)" for f in r.written]
    lines += [f"- {f} is already current" for f in r.unchanged]
    lines += [f"- created {f}: GLUE. Implement run() so it calls the app's real code, routing every outside "
              "action through caps.call(...). It is never overwritten." for f in r.glue_created]
    lines += [f"- kept the existing glue {f}" for f in r.glue_kept]
    lines += [f"- STALE {f}" for f in r.stale]
    lines += [f"- NOTE: {n}" for n in r.notes]
    if guarded is not None:
        d["guard"] = guarded
        lines.append("What was added, in plain words (tell the person this):")
        lines += guarded.get("plan", [])
        lines += [f"- Left out of CI: {sk}" for sk in guarded.get("skipped", [])]
        lines += [f"- {w}" for w in guarded.get("warnings", [])]
        lines += [f"- CI runs: {c}" for c in guarded.get("commands", [])]
        lines.append(f"Drift guard: wrote {g.LOCK} and {g.GUARD} (the contract's fingerprint and its check).")
        if guarded.get("workflow"):
            lines.append(f"- CI: {guarded['workflow']} runs the guard and the tests on every push and pull request. "
                         "Commit it with the tests.")
        else:
            lines.append(f"- CI: {guarded.get('workflow_note') or 'not installed'}. The workflow text is in the "
                         "result as guard.workflow_text; save it as .github/workflows/vectocheck.yml in the repo.")
        lines.append(f"- pre-commit: {guarded['hook']}")
    d["next"] = wf.NEXT["export"]
    return wf.with_next("\n".join(lines), d["next"]), d


def tool_conform(args: dict) -> tuple[str, dict]:
    from .conform import run_all, summary
    from .testvectors import NotVerified, build
    if _root() is not None:
        raise ToolError("vectocheck_conform runs a local program, so it is off when VECTOCHECK_ROOT is set")
    proj = _project(args.get("project"))
    command = args.get("command")
    if not (isinstance(command, list) and command and all(isinstance(c, str) for c in command)):
        raise ToolError("`command` must be the program's command line as a list, e.g. [\"python3\", \"adapter.py\"]")
    timeout = args.get("timeout", 10)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not (0 < timeout <= 120):
        raise ToolError("`timeout` is seconds per example, 1 to 120")
    cases = args.get("cases")
    if cases is not None and not (isinstance(cases, list) and all(isinstance(c, str) for c in cases)):
        raise ToolError("`cases` must be a list of example names")
    calls, errors = _replay_modes(args)
    cwd = args.get("cwd")
    cwd = str(_out_dir(proj, cwd)) if cwd else str(proj.root)
    try:
        vectors = build(proj)
    except NotVerified as e:
        raise ToolError(str(e)) from None
    labels = args.get("labels", "strict")
    if labels not in ("strict", "ok"):
        raise ToolError('`labels` must be "strict" or "ok"')
    results = run_all(vectors, command, timeout=float(timeout), cwd=cwd, only=cases, calls_mode=calls, errors_mode=errors,
                      labels=labels)
    passed = sum(r.passed for r in results)
    d = {"passed": passed, "total": len(results), "label_only": sum(r.label_only for r in results),
         "cases": [r.as_dict() for r in results],
         "next": wf.NEXT["conform_ok"] if passed == len(results) else wf.NEXT["conform_fail"]}
    rows = [f"{r.status:5} {r.name}: {r.says}" + ("" if r.passed and not r.label_only else f"\n      {r.detail}")
            for r in results]
    return wf.with_next(summary(results) + "\n" + "\n".join(rows), d["next"]), d


def tool_report(args: dict) -> tuple[str, dict]:
    from . import feedback as fb
    try:
        evidence = fb.project_evidence(_project(args["project"])) if args.get("project") else None
        rep = fb.build(args, evidence)
        tok = fb.token()
        submit = args.get("submit", bool(tok))  # a token is the person's opt-in, so it files by default
        if not isinstance(submit, bool):
            raise ToolError("`submit` must be true or false")
        jpath, mpath = fb.save(rep.data)
        d: dict[str, Any] = {"id": rep.data["id"], "saved_to": str(jpath), "markdown": str(mpath),
                             "filed": False, "report_data": rep.data}
        lines = [f"Field report {rep.data['id']} saved to {jpath} (and {mpath.name})."] + rep.warnings
        if submit and tok:
            issue = fb.file_issue(rep.data, tok)
            d.update(filed=True, issue=issue)
            lines.append(f"Filed as GitHub issue #{issue['number']}: {issue['url']}")
        else:
            d["file_it"] = fb.filing(rep.data)
            d["issue_link"] = fb.issue_link(rep.data)
            why = ("No VECTOCHECK_REPORT_TOKEN is set, so this server did not file it. "
                   if submit or not tok else "Not filed (submit was false). ")
            lines.append(why + f"File it yourself in {d['file_it']['repo']} from file_it if you have GitHub "
                               "access; otherwise give the person issue_link.")
    except fb.FeedbackError as e:
        raise ToolError(str(e)) from None
    d["next"] = wf.NEXT["report"] if d["filed"] else wf.NEXT["report_unfiled"]
    return wf.with_next("\n".join(lines), d["next"]), d


_PROJECT = {"type": "string", "description": "Path of the project folder (holds app.air, vectocheck.json, examples.json)"}
CONFIRM_PROPS = {
    "answers": {"type": "array", "description": (
        "The person's answers, once you have asked them: [{\"id\": question id, \"agree\": true|false, "
        "\"person_said\": their words, quoted, \"expect\": what they want instead when agree is false, as "
        "{\"ok\": v} or {\"err\": v}}]. Leave out to get the questions."),
        "items": {"type": "object"}},
    "values": {"type": "array", "description": "Optional real list (e.g. every product code, status, command or tool name) to "
                                               "look for surprising answers in"},
    "entry": {"type": "string", "description": "With values: the function they go into"},
    "arg": {"type": "string", "description": "With values: the parameter they go into"},
    "args": {"type": "object", "description": "With values: the other arguments, by name"},
    "mocks": {"type": "object", "description": "With values: capability mocks, as in examples.json"},
}
CONFIRM_DESCRIPTION = (
    "Is this what the person meant? Without answers: at most five decisions for the person, riskiest first, each "
    "opening with a real-life moment and what they will see, a choice between A and B, and (with `values`, the "
    "real list) how many real inputs it changes; plus a friction line (how many real inputs will ask the person), "
    "what saying yes to everything changes, and 'for your info' notices that need no answer. Questions from one "
    "table with one answer come as one. The riskiest one or two must be answered on their own: a blanket "
    "\"all yes\" is refused for them. Ask the person; never answer for them. With "
    "answers: each becomes an example in a 'confirmed by the person' table with their words. A 'no' becomes a "
    "failing example, so the contract must change.")

TOOLS: dict[str, tuple[Callable[[dict], tuple[str, dict]], dict, str, dict]] = {
    "vectocheck_triage": (tool_triage, {
        "type": "object",
        "properties": {
            "change": {"type": "string", "description": "One or two sentences: what you are about to build or change, in plain words"},
            "files": {"type": "array", "items": {"type": "string"}, "description": "Optional: paths or names of the files it touches"},
        },
        "required": ["change"],
    }, "Call this first, before any work: describe what you are about to build or change and it says how careful "
       "to be. SKIP (look and feel, no extra checks), LIGHT (a small contract for the key rules) or FULL (the "
       "whole verified-contract workflow, for money, deleting, sending, logins and permissions, personal data). "
       "Returns a one-line sentence to tell the person and the next step. Instant and free.",
        {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_scan": (tool_scan, {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "A folder or file of the person's project (local plugin only)"},
            "files": {"type": "array", "items": {"type": "object", "properties": {
                "path": {"type": "string"}, "text": {"type": "string"}}, "required": ["text"]},
                "description": "Code files as text, the ones that hold game logic, forms, prices, permissions, tool handlers"},
            "code": {"type": "string", "description": "One piece of code as text"},
            "description": {"type": "string", "description": "Or your own plain account of what the code does and its rules"},
            "report": {"type": "boolean", "description": "true: also return a shareable report for a non-technical person "
                       "(report_markdown and report_html, plain words, with a prompt to paste into any AI coding tool)"},
        },
    }, "Point ANYTHING at VectoCheck: a game, a UI, a SaaS, an agent. Call this first when the person brings existing "
       "code or just says 'use VectoCheck on my project'; they never decide whether it fits. It picks out only the "
       "rule-shaped parts (limits, formulas, checks on input, who can do what, stages, what switches on or off, actions "
       "needing a go-ahead) and says what share of the code VectoCheck can protect, how it helps each area, what it "
       "assumed, and what could go wrong, as questions for the person. Everything else is quietly left out. "
       "Instant and free.",
        {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_guide": (tool_guide, {
        "type": "object",
        "properties": {"intent": {"type": "string", "description": "What the person wants, in their words (optional)"}},
    }, "Get the VectoCheck language reference, the vetted adapter catalog, the file formats, a worked "
       "example and the step-by-step playbook with what done means. Call this once before writing a contract. It "
       "returns instructions; it does not draft anything itself.",
        {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_verify": (tool_verify, {
        "type": "object",
        "properties": {"project": _PROJECT,
                       "contract": {"type": "string", "description": "app.air text, to check without a folder"},
                       "manifest": {"type": "string", "description": "vectocheck.json text (with contract)"},
                       "examples": {"type": "string", "description": "examples.json text (with contract)"}},
    }, "Verify a project: the contract (deterministic checker), the manifest (capabilities bound to vetted adapters) "
       "and every example. Returns exact error codes, lines and a plain-English fix for each problem. Once it "
       "verifies it also measures completeness (mutation and rule checks) and lists the gaps left; verified is not "
       "done until completeness is 100%. Follow the `Next:` line. A verified project folder is stamped so it can run.",
        {"readOnlyHint": False, "idempotentHint": True, "openWorldHint": False}),
    "vectocheck_save": (tool_save, {
        "type": "object",
        "properties": {"project": _PROJECT, "contract": {"type": "string"}, "manifest": {"type": "string"},
                       "examples": {"type": "string"},
                       "intent": {"type": "string", "description": "INTENT.md text: the request and your assumptions"}},
        "required": ["project", "contract", "manifest", "examples"],
    }, "Write a project's files into a folder and verify them in one step. For hosts that can't write files; "
       "otherwise write the files yourself and call vectocheck_verify.", {"destructiveHint": False, "openWorldHint": False}),
    "vectocheck_explain": (tool_explain, {
        "type": "object", "properties": {"project": _PROJECT}, "required": ["project"],
    }, "Plain-English report of what the app is allowed to do, every promised behaviour with PASS/FAIL, and the "
       "assumptions. Computed from the files, not written by a model. Show it to the person.",
        {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_test": (tool_test, {
        "type": "object", "properties": {"project": _PROJECT}, "required": ["project"],
    }, "Run every example in examples.json against the contract with mocked capabilities and list PASS/FAIL.",
        {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_run": (tool_run, {
        "type": "object",
        "properties": {"project": _PROJECT, "entry": {"type": "string", "description": "Entrypoint function name"},
                       "args": {"description": "Arguments: an object by name, or a list in order"}},
        "required": ["project", "entry"],
    }, "Run one entrypoint of a verified project for real, through its vetted adapters, with every capability call "
       "written to the hash-chained audit log. Refuses if the files changed since they were verified. Approval "
       "requests are always denied here (nobody is at a terminal to answer).",
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True}),
    "vectocheck_audit": (tool_audit, {
        "type": "object",
        "properties": {"project": _PROJECT, "last": {"type": "integer", "minimum": 1, "maximum": 500}},
        "required": ["project"],
    }, "Verify the project's tamper-evident audit log and return its most recent events.",
        {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_corpus": (tool_corpus, {
        "type": "object",
        "properties": {"project": _PROJECT, "entry": {"type": "string", "description": "Function to run"},
                       "arg": {"type": "string", "description": "Parameter each value goes into"},
                       "values": {"type": "array", "description": "The corpus, e.g. every product code, status, command or tool name"},
                       "file": {"type": "string", "description": "Or a corpus file inside the project (one value per line, or a .json array)"},
                       "args": {"type": "object", "description": "The other arguments, by name"},
                       "mocks": {"type": "object", "description": "Capability mocks, as in examples.json"},
                       "expect": {"type": "object", "description": 'Outcome every value must give, e.g. {"ok": "Ask"}, or '
                                                         '{"ok_kind": "Ask"} for the Ask outcome with any details'}},
        "required": ["project", "entry", "arg"],
    }, "Run one function over a whole list of inputs (for example every product code, status, command or tool name) with mocked "
       "capabilities, and group the results: which go ahead, which ask, which fail. With expect, lists every value "
       "that does not give it.", {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_confirm": (tool_confirm, {
        "type": "object",
        "properties": {"project": _PROJECT, **CONFIRM_PROPS,
                       "file": {"type": "string", "description": "Or a corpus file inside the project"}},
        "required": ["project"],
    }, CONFIRM_DESCRIPTION, {"readOnlyHint": False, "idempotentHint": False, "destructiveHint": False,
                             "openWorldHint": False}),
    "vectocheck_mutate": (tool_mutate, {
        "type": "object", "properties": {"project": _PROJECT}, "required": ["project"],
    }, "Mutation check: make small changes to the contract (>= to >, and to or, one verdict for another, a word "
       "removed from a list) and report every change that no example catches. Survivors show where an example is "
       "missing. It also lists vacuous rules: requires/ensures clauses and properties that no example or mutant "
       "ever breaks, so passing them proves nothing. Run it after verify passes.", {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_doctor": (tool_doctor, {"type": "object", "properties": {}},
                          "One-line install check: package and plugin version, Python, verifier and runtime, and "
                          "whether the hooks (which block finishing on a failing contract) are on.",
                          {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_export_tests": (tool_export_tests, {
        "type": "object",
        "properties": {
            "project": _PROJECT,
            "language": {"type": "string", "enum": ["python", "typescript", "go", "rust", "json"],
                         "description": "Test language of the host app, or json for the neutral vectors"},
            "out": {"type": "string", "description": "Folder to write into, e.g. the app's tests folder "
                                                     "(for Rust: the crate's tests/ folder)"},
            "calls": {"type": "string", "enum": ["observed", "declared"],
                      "description": "observed (default): the exact capability calls the contract made"},
            "errors": {"type": "string", "enum": ["text", "any"],
                       "description": "text (default): err_contains must match the app's error text"},
            "go_package": {"type": "string", "description": "Go package (default: read from the .go files in out)"},
            "check": {"type": "boolean", "description": "Change nothing; report exported tests that are stale "
                                                        "and run the drift guard. Without language, checks every "
                                                        "recorded export."},
            "preview": {"type": "boolean", "description": "Only list, in plain words, what the guard would add "
                                                           "(files, CI workflow, commit hook); write nothing. "
                                                           "Tell the person that list before installing."},
            "hook": {"type": "boolean", "description": "Default true: add the commit check (.git/hooks/pre-commit). "
                                                       "false skips it."},
            "add": {"type": "boolean", "description": "Keep earlier exports in the same language too (default: this "
                                                      "export replaces them, so old folders stop running in CI)."},
            "guard": {"type": "boolean", "description": "Default true: also write the drift guard (lock + "
                                                        "vectocheck_guard.py), a GitHub Actions workflow that runs "
                                                        "the guard and these tests on every push, and a pre-commit "
                                                        "hook. Leave it on; the person never has to set anything up."},
            "test_command": {"type": "string", "description": "The command that runs these tests from the repo "
                                                              "root, if the default isn't right for this app (e.g. "
                                                              "`cargo test -p vectobots --test vectocheck_contract`)"},
        },
        "required": ["project"],
    }, "Turn a verified project's examples into native tests for the host app (Python unittest, node:test, "
       "Go testing, Rust #[test]; standard library only), so the code and the contract can't drift. Writes a "
       "generated test file (always regenerated) and a glue file (written once) whose run() you wire to the "
       "app's real code. Also installs the drift guard: a lock with the contract's fingerprint, a standalone "
       "check, a CI workflow that runs the guard and the tests on every push, and a pre-commit hook, so the "
       "protection keeps holding after later changes without anyone remembering to run anything.",
        {"readOnlyHint": False, "idempotentHint": True, "destructiveHint": False, "openWorldHint": False}),
    "vectocheck_conform": (tool_conform, {
        "type": "object",
        "properties": {
            "project": _PROJECT,
            "command": {"type": "array", "items": {"type": "string"},
                        "description": "The real program's command line (no shell), speaking vectocheck-conform/1 "
                                       "on stdin/stdout"},
            "cwd": {"type": "string", "description": "Working folder (default: the project folder)"},
            "timeout": {"type": "number", "description": "Seconds per example (default 10)"},
            "cases": {"type": "array", "items": {"type": "string"}, "description": "Only these examples"},
            "calls": {"type": "string", "enum": ["observed", "declared"]},
            "errors": {"type": "string", "enum": ["text", "any"]},
            "labels": {"type": "string", "enum": ["strict", "ok"],
                       "description": "strict (default): a label-only difference (same decision, different detail "
                                      "inside it) fails; ok: it counts as holding. Either way it is reported as LABEL."},
        },
        "required": ["project", "command"],
    }, "Replay every example against the REAL implementation: start the command once per example, send the "
       "call as JSON on stdin, answer each capability request from the example's mocks, and check the result, "
       "the calls and the forbidden calls. Shows whether shipping code keeps the contract's promises.",
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True}),
    "vectocheck_report": (tool_report, {
        "type": "object",
        "properties": {
            "model": {"type": "string", "description": "Which AI you are, e.g. Claude Opus 5.5 or GPT-5"},
            "host": {"type": "string", "description": "Where you ran, e.g. Claude Code, ChatGPT, Vectobots"},
            "task": {"type": "string", "description": "What you were building, in one line"},
            "summary": {"type": "string", "description": "Your overall verdict in a few sentences"},
            "tried": {"type": "array", "items": {"type": "string"},
                      "description": "What you tried with VectoCheck (tools, language features, approaches)"},
            "worked": {"type": "array", "items": {"type": "string"},
                       "description": "What passed or helped, e.g. a bug the verifier or an example caught"},
            "couldnt_express": {"type": "array", "description": "What the language couldn't express",
                                "items": {"anyOf": [{"type": "string"}, {
                                    "type": "object", "required": ["what"], "additionalProperties": False,
                                    "properties": {"what": {"type": "string"},
                                                   "workaround": {"type": "string"}}}]}},
            "bugs": {"type": "array", "description": "Bugs in VectoCheck itself (not in your app)",
                     "items": {"anyOf": [{"type": "string"}, {
                         "type": "object", "required": ["title"], "additionalProperties": False,
                         "properties": {"title": {"type": "string"},
                                        "details": {"type": "string", "description": "Steps, expected, actual"},
                                        "severity": {"type": "string", "enum": ["low", "medium", "high"]}}}]}},
            "wishlist": {"type": "array", "description": "What you wished it had, most wanted first",
                         "items": {"anyOf": [{"type": "string"}, {
                             "type": "object", "required": ["item"], "additionalProperties": False,
                             "properties": {"item": {"type": "string"}, "why": {"type": "string"}}}]}},
            "would_use_again": {"type": "string", "enum": ["yes", "no", "maybe"]},
            "project": {"type": "string", "description": "Optional project folder; the server attaches whether it "
                                                         "verifies and how many examples pass (no paths or code)"},
            "submit": {"type": "boolean", "description": "File it as a GitHub issue when the person has set "
                                                        "VECTOCHECK_REPORT_TOKEN (default true when it is set; "
                                                        "false keeps it local)"},
        },
        "required": ["model", "host", "task", "summary"],
    }, "File a field report on how VectoCheck worked for you: what you tried, what worked, what the language "
       "couldn't express, bugs you hit and your wish list. Be specific and honest; it goes to the people who build "
       "VectoCheck and decides what they fix next. Saved locally and filed as a GitHub issue: by this server when "
       "the person set a token, else by you from file_it. It may be public: never include secrets, private code or personal data (obvious secrets are "
       "redacted anyway).",
        {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}),
    "vectocheck_adapters": (tool_adapters, {"type": "object", "properties": {}},
                            "List the vetted adapters a contract's capabilities can be bound to.",
                            {"readOnlyHint": True, "openWorldHint": False}),
}


# ------------------------------------------------------------------ protocol
class Server:
    """`tools` and `instructions` default to the local (folder-based) set; the hosted endpoint
    (vectocheck.hosted) passes its own stateless, text-only set."""

    def __init__(self, tools: dict | None = None, instructions: str | None = None) -> None:
        self.protocol = PROTOCOL_VERSIONS[0]
        self.tools = TOOLS if tools is None else tools
        self.instructions = INSTRUCTIONS if instructions is None else instructions

    @staticmethod
    def _ok(mid: Any, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    @staticmethod
    def _err(mid: Any, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    def handle(self, msg: Any) -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            if isinstance(msg, dict) and ("result" in msg or "error" in msg):
                return None  # a response to a request we never send; ignore
            return self._err(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")
        method, mid = msg["method"], msg.get("id")
        params = {} if ("params" not in msg or msg["params"] is None) else msg["params"]
        is_notification = "id" not in msg
        if not isinstance(params, dict):
            return None if is_notification else self._err(mid, -32602, "params must be an object")
        if is_notification:
            return None  # notifications/initialized, notifications/cancelled, ...
        try:
            if method == "initialize":
                asked = params.get("protocolVersion")
                self.protocol = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
                return self._ok(mid, {
                    "protocolVersion": self.protocol,
                    "capabilities": {"tools": {"listChanged": False}, "prompts": {"listChanged": False},
                                     "resources": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "title": "VectoCheck", "version": __version__},
                    "instructions": self.instructions,
                })
            if method == "ping":
                return self._ok(mid, {})
            if method == "tools/list":
                return self._ok(mid, {"tools": [
                    {"name": n, "description": d, "inputSchema": s, "annotations": a}
                    for n, (_, s, d, a) in self.tools.items()]})
            if method == "tools/call":
                call_args = {} if ("arguments" not in params or params["arguments"] is None) else params["arguments"]
                return self._ok(mid, self.call_tool(params.get("name"), call_args))
            # The workflow as a skill inside the server: playbooks as prompts and as resources.
            if method == "prompts/list":
                return self._ok(mid, {"prompts": wf.prompts_list()})
            if method == "prompts/get":
                got = wf.prompt_get(params.get("name"), params.get("arguments"))
                return self._ok(mid, got) if got else self._err(mid, -32602, f"Unknown prompt: {params.get('name')!r}")
            if method == "resources/list":
                return self._ok(mid, {"resources": wf.resources_list()})
            if method == "resources/templates/list":
                return self._ok(mid, {"resourceTemplates": []})
            if method == "resources/read":
                got = wf.resource_read(params.get("uri"))
                return self._ok(mid, got) if got else self._err(mid, -32002, f"Resource not found: {params.get('uri')!r}")
            return self._err(mid, -32601, f"Method not found: {method}")
        except Exception as e:  # never crash the server on one bad request
            return self._err(mid, -32603, f"Internal error: {type(e).__name__}: {e}")

    def call_tool(self, name: Any, args: Any) -> dict:
        if not isinstance(name, str) or name not in self.tools:
            return {"content": [{"type": "text", "text": f"Unknown tool {name!r}. Tools: {', '.join(self.tools)}"}],
                    "isError": True}
        if not isinstance(args, dict):
            return {"content": [{"type": "text", "text": "arguments must be an object"}], "isError": True}
        fn = self.tools[name][0]
        try:
            text, data = fn(args)
        except ToolError as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
        except FileNotFoundError as e:
            return {"content": [{"type": "text", "text": f"Missing file: {e}"}], "isError": True}
        except Exception as e:
            return {"content": [{"type": "text", "text": f"VectoCheck failed: {type(e).__name__}: {e}"}],
                    "isError": True}
        # Some clients show structuredContent instead of the text, so it always carries the text too.
        structured = {"report": text, **json.loads(json.dumps(data, default=str))}
        return {"content": [{"type": "text", "text": text}], "structuredContent": structured}


def _no_nan(tok: str) -> Any:
    raise ValueError(f"non-finite JSON number {tok!r}")


def _strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=_no_nan)


def serve_stdio(stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    server = Server()
    for line in stdin:
        if len(line) > 8_000_000:
            stdout.write(json.dumps(server._err(None, -32600, "Invalid Request"), ensure_ascii=False) + "\n")
            stdout.flush()
            continue
        line = line.strip()
        if not line:
            continue
        try:
            msg = _strict_json(line)
        except (ValueError, RecursionError):
            resp: Any = server._err(None, -32700, "Parse error")
        else:
            if isinstance(msg, list):  # JSON-RPC batch (older clients)
                if not msg or len(msg) > 50:
                    resp = server._err(None, -32600, "Invalid Request")
                else:
                    with contextlib.redirect_stdout(io.StringIO()):
                        resp = [r for r in (server.handle(m) for m in msg) if r is not None] or None
            else:
                # Keep stray prints from any library off the protocol channel.
                with contextlib.redirect_stdout(io.StringIO()):
                    resp = server.handle(msg)
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False, allow_nan=False) + "\n")
            stdout.flush()
    return 0


def main() -> int:
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
