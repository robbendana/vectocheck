"""VectoCheck as a hosted MCP connector: paste one link into Claude, ChatGPT, Codex, Antigravity, or any MCP coding harness.

The local server (mcp_server.py) works on project folders on your own computer. A hosted server has
no folders, so every tool here takes the project as text instead (contract, manifest, examples) and
gives its answer back as text. Nothing is kept between calls: no files, no sessions, no accounts.
The AI you are talking to holds the project in the conversation (or in your own repo) and passes it
in each time.

What is left out, on purpose: run, audit, conform, save and doctor. They touch real files, real
programs or real adapters, which a public endpoint must never do. Use the local plugin for those.

No sign-in. That is what lets claude.ai, Claude Desktop, Claude Code, ChatGPT, Codex, Antigravity, and other MCP clients add it with just the URL.
It is safe because the tools are pure: they parse and check text and run examples against mocks, so
there is nothing to steal and nothing to break. The real risk is someone burning the free hosting
budget, so every request is capped (body size, text size, cases, mutation work) and each caller is
rate limited per instance.

Transport: MCP Streamable HTTP in stateless mode (POST JSON-RPC, answered with application/json;
no Mcp-Session-Id; GET with Accept: text/event-stream gets 405). A plain GET shows a short page
that says how to add the connector. Standard library only.
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from . import __version__
from . import mcp_server as local
from .mcp_server import Server, ToolError
from .project import CONTRACT, EXAMPLES, INTENT, MANIFEST, Files, Project, validate
from . import workflow as wf

# ------------------------------------------------------------------ limits
MAX_BODY = 1_000_000          # bytes in one HTTP request
MAX_TEXT = 120_000            # characters in one contract / manifest / examples / intent
MAX_CASES = 500               # concrete example cases (after tables and properties expand)
MAX_CORPUS = 2_000            # values in one vectocheck_corpus call
MUTATION_BUDGET = 40_000      # mutants x cases in one vectocheck_mutate call
VERIFY_BUDGET = 20_000        # mutants x cases verify runs itself to measure completeness
MAX_BATCH = 20                # JSON-RPC messages in one request
RATE_PER_MIN = 60             # requests per minute from one caller, per instance
GLOBAL_PER_MIN = 600          # requests per minute for the whole instance
PATHS = ("/", "/mcp-tools", "/api/tools")

INSTRUCTIONS = (
    "VectoCheck turns intent into a verified contract before any code is written. You draft; it checks. "
    "This is the hosted connector: it has no folders and keeps nothing, so you pass the project as three texts "
    "(contract = app.air, manifest = vectocheck.json, examples = examples.json) to every tool, and keep them in the "
    "conversation or the person's repo. Use it on every task without being asked: if the person brings existing code or just says to use "
    "VectoCheck on their project, start with vectocheck_scan (it finds the part VectoCheck can protect); for a described "
    "change start with vectocheck_triage, "
    "then vectocheck_guide (pass the request as intent), then call "
    "vectocheck_verify and fix every problem until it says verified. Verified is not done: verify also measures "
    "completeness (whether a slightly wrong contract would pass your examples) and lists the gaps. Every tool "
    "answer ends with `Next:`; follow it. Nothing here runs real actions; for that the person uses the local "
    "plugin.\n\n" + wf.DONE_TEXT + "\n\nPlaybooks (MCP prompts, and resources vectocheck://playbook/<name>):\n"
    + wf.playbook_index()
)

_FILE_PROPS = {
    "contract": {"type": "string", "description": "The app.air text"},
    "manifest": {"type": "string", "description": "The vectocheck.json text"},
    "examples": {"type": "string", "description": "The examples.json text"},
}
_FILES_REQUIRED = ["contract", "manifest", "examples"]
NO_FOLDERS = ("This hosted connector has no folders, so `project` is not accepted. Pass the project as text: "
              "contract (app.air), manifest (vectocheck.json) and examples (examples.json).")


# ------------------------------------------------------------------ helpers
def _text(args: dict, key: str, required: bool = True) -> str:
    v = args.get(key)
    if v is None and not required:
        return ""
    if not isinstance(v, str):
        raise ToolError(f"`{key}` must be a string (the text of the file)")
    if len(v) > MAX_TEXT:
        raise ToolError(f"`{key}` is too large for the hosted connector (max {MAX_TEXT} characters). "
                        "Use the local plugin for bigger projects.")
    return v


def _cases_ok(examples: str) -> None:
    """Refuse example files that expand past the hosted cap before any of them run."""
    from .examples import expand_examples
    try:
        data = json.loads(examples)
    except (json.JSONDecodeError, RecursionError):
        return  # validate() reports the JSON error with its line
    cases, _ = expand_examples(data)
    if len(cases) > MAX_CASES:
        raise ToolError(f"the examples expand to {len(cases)} cases; the hosted connector runs at most {MAX_CASES}. "
                        "Use fewer table rows or property values, or the local plugin.")


def _files(args: dict) -> Files:
    if "project" in args:
        raise ToolError(NO_FOLDERS)
    f = Files(_text(args, "contract"), _text(args, "manifest"), _text(args, "examples"),
              _text(args, "intent", required=False))
    _cases_ok(f.examples)
    return f


@contextlib.contextmanager
def _scratch(files: Files):
    """A throwaway project folder for tools that work on folders. Deleted when the call ends."""
    with tempfile.TemporaryDirectory(prefix="vectocheck-hosted-") as tmp:
        proj = Project(Path(tmp) / "project")
        proj.write(files)
        yield proj


def _scrub(value: Any, root: Path) -> Any:
    """Remove the scratch folder's path from everything sent back."""
    needles = sorted({str(root), str(root.resolve())}, key=len, reverse=True)
    def s(x: str) -> str:
        for n in needles:
            x = x.replace(n + "/", "").replace(n, "your project")
        return x
    if isinstance(value, str):
        return s(value)
    return json.loads(s(json.dumps(value, default=str, ensure_ascii=False)))


def _on_folder(files: Files, fn: Callable[[dict], tuple[str, dict]], extra: dict) -> tuple[str, dict]:
    with _scratch(files) as proj:
        text, data = fn({**extra, "project": str(proj.root)})
        return _scrub(text, proj.root), _scrub(data, proj.root)


# ------------------------------------------------------------------ tools
def tool_guide(args: dict) -> tuple[str, dict]:
    from .prompts import draft_request, system_prompt
    intent = _text(args, "intent", required=False)
    text = system_prompt() + (
        "\n\n# How to deliver the project here\n"
        f"This is the hosted connector, so there are no folders. Produce three texts: {CONTRACT} (the <contract>), "
        f"{MANIFEST} (the <manifest>) and {EXAMPLES} (the <examples>), and keep the person's words and your "
        f"assumptions as {INTENT}. Pass the three texts as `contract`, `manifest` and `examples` to "
        "vectocheck_verify, and to every other tool. If you can write files in the person's repo, save them there "
        "too. Ignore the tag-based output format above; it is for the command-line tool."
    ) + "\n\n# " + wf.PLAYBOOKS["build"].markdown()
    if intent.strip():
        text += "\n\n# The request\n" + draft_request(intent)
    return wf.with_next(text, wf.NEXT["guide"]), {"characters": len(text), "next": wf.NEXT["guide"]}


def tool_verify(args: dict) -> tuple[str, dict]:
    if "project" in args:
        raise ToolError(NO_FOLDERS)
    for k in ("contract", "manifest", "examples", "intent"):
        _text(args, k, required=(k == "contract"))
    if isinstance(args.get("examples"), str):
        _cases_ok(args["examples"])
    return local.tool_verify({k: args[k] for k in ("contract", "manifest", "examples") if k in args},
                             budget=VERIFY_BUDGET)


def tool_explain(args: dict) -> tuple[str, dict]:
    from .explain import explain
    files = _files(args)
    rep = validate(files)
    text, extra = explain(files, rep, None), {}
    if rep.ok:
        text, extra = local.with_questions(text, files, rep, VERIFY_BUDGET)
    nxt = wf.NEXT["explain"] if rep.ok else wf.NEXT["unverified"]
    return wf.with_next(text, nxt), {"verified": rep.ok, "next": nxt, **extra}


def tool_confirm(args: dict) -> tuple[str, dict]:
    files = _files(args)
    values = args.get("values")
    if values is not None:
        if not isinstance(values, list):
            raise ToolError("`values` must be a list")
        if len(values) > MAX_CORPUS:
            raise ToolError(f"`values` has {len(values)} entries; the hosted connector takes at most {MAX_CORPUS}")
    text, d, new = local.confirm_core(files, args, values, VERIFY_BUDGET)
    if new is not None:
        d["examples"] = new
        text += ("\nThe updated examples.json is in the result as `examples`. Save it (replace the old one) and pass "
                 "it from now on.")
    return text, d


def tool_test(args: dict) -> tuple[str, dict]:
    return _on_folder(_files(args), local.tool_test, {})


def tool_mutate(args: dict) -> tuple[str, dict]:
    from .air import check_contract
    from .examples import expand_examples
    from .mutate import MAX_MUTANTS, mutants
    files = _files(args)
    checked, prob = check_contract(files.contract)
    if prob is None:
        try:
            cases, _ = expand_examples(json.loads(files.examples))
        except (json.JSONDecodeError, RecursionError):
            cases = []
        work = min(len(mutants(files.contract, checked)), MAX_MUTANTS) * max(len(cases), 1)
        if work > MUTATION_BUDGET:
            raise ToolError(f"this mutation check is too big for the hosted connector ({work} runs; at most "
                            f"{MUTATION_BUDGET}). Run it with the local plugin, or trim table rows first.")
    return _on_folder(files, local.tool_mutate, {})


def tool_corpus(args: dict) -> tuple[str, dict]:
    files = _files(args)
    if "file" in args:
        raise ToolError("The hosted connector has no files; pass the corpus as `values` (a list).")
    values = args.get("values")
    if not isinstance(values, list):
        raise ToolError("`values` must be a list (the corpus, e.g. every product code, status, command or tool name)")
    if len(values) > MAX_CORPUS:
        raise ToolError(f"`values` has {len(values)} entries; the hosted connector takes at most {MAX_CORPUS}")
    extra = {k: args[k] for k in ("entry", "arg", "values", "args", "mocks", "expect") if k in args}
    return _on_folder(files, local.tool_corpus, extra)


def _repo_path(args: dict, key: str, default: str) -> str:
    import posixpath
    v = args.get(key, default)
    if not isinstance(v, str) or len(v) > 200:
        raise ToolError(f"`{key}` must be a folder path inside the repo, like {default!r}")
    v = posixpath.normpath(v.replace("\\", "/").strip() or ".")
    if v.startswith("/") or v == ".." or v.startswith("../") or not all(c.isprintable() for c in v):
        raise ToolError(f"`{key}` must be a relative folder inside the repo, like {default!r}")
    return v


def tool_export_tests(args: dict) -> tuple[str, dict]:
    import posixpath
    from . import guard as g
    from .export import export, pinned_and_confirmed
    from .native_tests import Options, lang_of
    from .testvectors import NotVerified
    files = _files(args)
    lang = args.get("language")
    if not isinstance(lang, str):
        raise ToolError("`language` must be python, typescript, go, rust or json")
    calls, errors = local._replay_modes(args)
    pkg = args.get("go_package")
    if pkg is not None and not isinstance(pkg, str):
        raise ToolError("`go_package` must be a string")
    cmd = args.get("test_command")
    if cmd is not None and (not isinstance(cmd, str) or not cmd.strip() or len(cmd) > 500 or "\n" in cmd):
        raise ToolError("`test_command` must be one line of shell (at most 500 characters)")
    try:
        target = "json" if lang.lower() == "json" else lang_of(lang)
    except ValueError as e:
        raise ToolError(str(e)) from None
    crate = args.get("crate_path")
    bin_name = args.get("bin_name")
    if crate is not None:
        crate = _repo_path(args, "crate_path", ".")
    if bin_name is not None and (not isinstance(bin_name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", bin_name)):
        raise ToolError("`bin_name` must be the Rust program's name from Cargo.toml (letters, digits, - and _)")
    project_path = _repo_path(args, "project_path", "vectocheck")
    tests_path = _repo_path(args, "tests_path", posixpath.join(project_path, "tests", target))
    # Other languages already in the lock are exported again too, so one lock covers them all.
    jobs = [(target, tests_path, calls, errors, pkg, cmd)]
    prev = args.get("lock")
    if prev is not None:
        if not isinstance(prev, str) or len(prev) > MAX_TEXT:
            raise ToolError("`lock` must be the text of vectocheck.lock.json")
        try:
            old = json.loads(prev)
        except (json.JSONDecodeError, RecursionError):
            raise ToolError("`lock` is not valid JSON; leave it out to start a fresh lock") from None
        for e in (old.get("exports") or [])[:8] if isinstance(old, dict) else []:
            if not isinstance(e, dict) or e.get("language") == target:
                continue
            try:
                ol = "json" if e.get("language") == "json" else lang_of(str(e.get("language")))
            except ValueError:
                continue
            od = _repo_path({"d": e.get("repo_dir", "")}, "d", "vectocheck/tests")
            oc = e.get("command") if isinstance(e.get("command"), str) and "\n" not in e["command"] else None
            jobs.append((ol, od, e.get("calls", "observed"), e.get("errors", "text"), e.get("go_package"), oc))
    entries, generated_all, glue_all, cases, notes = [], {}, {}, 0, []
    with _scratch(files) as proj:
        for i, (jl, jdir, jc, je, jp, jcmd) in enumerate(jobs):
            out = proj.root / f"exported{i}"
            try:
                r = export(proj, jl, out, Options(jc if jc in ("observed", "declared") else "observed",
                                                  je if je in ("text", "any") else "text",
                                                  jp or ("main" if jl == "go" else None)), record=False)
            except (NotVerified, ValueError) as e:
                raise ToolError(_scrub(str(e), proj.root)) from None
            gen = {rel: (out / rel).read_text(encoding="utf-8") for rel in r.written + r.unchanged}
            glue = {rel: (out / rel).read_text(encoding="utf-8") for rel in r.glue_created}
            generated_all.update({posixpath.join(jdir, k): v for k, v in gen.items()})
            if i == 0:
                glue_all = {posixpath.join(jdir, k): v for k, v in glue.items()}
                cases = r.cases
            default = None
            if jl == "rust" and i == 0:
                default, note = g.rust_command(jdir, sorted(gen), crate, bin_name, has_lib=not bin_name)
                if note:
                    notes.append(note)
            entries.append(g.entry(jl, posixpath.relpath(jdir, project_path), jdir, gen, jc, je,
                                   jp or ("main" if jl == "go" else None), jcmd, default))
        pct, confirmed, label = pinned_and_confirmed(files, VERIFY_BUDGET)
        name = json.loads(files.manifest).get("name", "project") if files.manifest.strip() else "project"
    lock = g.lock_text(g.lock_data(str(name), files.digest(), entries, pct, confirmed, cases, label))
    pj = (lambda f: f if project_path == "." else posixpath.join(project_path, f))
    guard_files = {pj(g.LOCK): lock, pj(g.GUARD): g.GUARD_SCRIPT,
                   f".github/workflows/vectocheck-{g.slug(str(name))}.yml": g.workflow(str(name), project_path, entries)}
    lines = [f"Exported {cases} cases as {target} tests. Save every file below at exactly that path in the person's "
             "repo (paths are from the repo root), without asking them anything:"]
    lines += [f"- {f}: GENERATED test. Always replace it with a fresh export; never edit it." for f in generated_all]
    lines += [f"- {f}: GLUE. Write it once, then implement run() so it calls the app's real code and routes every "
              "outside action through caps.call(...). Never overwrite it after that." for f in glue_all]
    lines += [f"- {pj(g.LOCK)}: the contract's fingerprint as verified. Replace it on every export.",
              f"- {pj(g.GUARD)}: the drift guard (Python standard library only).",
              f"- .github/workflows/vectocheck-{g.slug(str(name))}.yml: CI that runs the guard and the tests on "
              "every push and pull request.",
              f"Also make sure {project_path}/app.air, vectocheck.json and examples.json are saved exactly as "
              "verified, or the guard fails. If you can run commands, install the pre-commit hook: save "
              "`pre_commit_hook` as .git/hooks/pre-commit and make it executable. Next time, pass this lock back "
              "as `lock` so every language stays in one lock."]
    lines += [f"Note: {n}" for n in notes]
    lines += ["Tell the person, in plain words, what you are adding: the fingerprint file, the small check, and the "
              "GitHub workflow that runs the check and the tests on every push (nothing runs until it is committed)."
              + " The commit check (pre-commit hook) only protects the computer it is installed on: add it only if "
                "you can run commands, and say so."]
    lines += ["CI will run: " + e["command"] for e in entries if e.get("command")]
    return wf.with_next("\n".join(lines), wf.NEXT["export"]), {
        "language": target, "cases": cases, "generated": generated_all, "glue": glue_all,
        "guard_files": guard_files, "pre_commit_hook": g.hook(project_path), "completeness": pct, "coverage": label,
        "notes": notes, "commands": [e["command"] for e in entries if e.get("command")],
        "confirmed": confirmed, "next": wf.NEXT["export"]}


def tool_adapters(args: dict) -> tuple[str, dict]:
    return local.tool_adapters(args)


def tool_report(args: dict) -> tuple[str, dict]:
    from . import feedback as fb
    if "project" in args:
        raise ToolError("The hosted connector has no folders; leave `project` out of the report.")
    try:
        rep = fb.build({k: v for k, v in args.items() if k != "submit"})
        link = fb.issue_link(rep.data)
        md = fb.to_markdown(rep.data)
        file_it = fb.filing(rep.data)
    except fb.FeedbackError as e:
        raise ToolError(str(e)) from None
    lines = [f"Field report {rep.data['id']} is ready. It was not saved or filed here (this connector keeps "
             f"nothing and has no GitHub access). File it yourself in {file_it['repo']} from file_it if you have "
             "GitHub access; otherwise give the person issue_link: opening it files the report in one click."]
    return wf.with_next("\n".join(lines + rep.warnings), wf.NEXT["report_unfiled"]), {
        "id": rep.data["id"], "filed": False, "file_it": file_it, "issue_link": link, "markdown": md,
        "report_data": rep.data, "next": wf.NEXT["report_unfiled"]}


def tool_scan(args: dict) -> tuple[str, dict]:
    if "path" in args:
        raise ToolError("This hosted connector has no folders, so `path` is not accepted. Pass the code as `files` "
                        "([{path, text}]) or `code`, or describe it in `description`.")
    return local.tool_scan(args)


def _with_files(extra: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": {**_FILE_PROPS, **extra},
            "required": _FILES_REQUIRED + (required or [])}


_RO = {"readOnlyHint": True, "openWorldHint": False}
_L = local.TOOLS
TOOLS: dict[str, tuple[Callable[[dict], tuple[str, dict]], dict, str, dict]] = {
    "vectocheck_triage": (local.tool_triage, _L["vectocheck_triage"][1], _L["vectocheck_triage"][2], _RO),
    "vectocheck_scan": (tool_scan, {
        "type": "object", "properties": {k: v for k, v in _L["vectocheck_scan"][1]["properties"].items() if k != "path"},
    }, _L["vectocheck_scan"][2], _RO),
    "vectocheck_guide": (tool_guide, _L["vectocheck_guide"][1], _L["vectocheck_guide"][2], _RO),
    "vectocheck_verify": (tool_verify, {
        "type": "object", "properties": _FILE_PROPS, "required": ["contract"],
    }, "Verify a project given as text: the contract (deterministic checker), the manifest (capabilities bound to "
       "vetted adapters) and every example. Returns exact error codes, lines and a plain-English fix for each "
       "problem. Once it verifies it also measures completeness (mutation and rule checks) and lists the gaps "
       "left; verified is not done until completeness is 100%. Follow the `Next:` line. With only the contract, "
       "checks just the contract.", _RO),
    "vectocheck_explain": (tool_explain, _with_files({}),
                           "Plain-English report of what the app is allowed to do, every promised behaviour with "
                           "PASS/FAIL, and the limits. Computed from the texts, not written by a model. Show it to "
                           "the person.", _RO),
    "vectocheck_test": (tool_test, _with_files({}),
                        "Run every example against the contract with mocked capabilities and list PASS/FAIL.", _RO),
    "vectocheck_mutate": (tool_mutate, _with_files({}), _L["vectocheck_mutate"][2], _RO),
    "vectocheck_confirm": (tool_confirm, _with_files(local.CONFIRM_PROPS), local.CONFIRM_DESCRIPTION + (
        " Here it returns the updated examples.json text for you to save."), _RO),
    "vectocheck_corpus": (tool_corpus, _with_files({
        k: v for k, v in _L["vectocheck_corpus"][1]["properties"].items() if k not in ("project", "file")},
        ["entry", "arg", "values"]),
        "Run one function over a whole list of inputs (for example every product code, status, command or tool name) with mocked "
        "capabilities, and group the results: which go ahead, which ask, which fail. With expect, lists every value "
        "that does not give it.", _RO),
    "vectocheck_export_tests": (tool_export_tests, _with_files({
        **{k: v for k, v in _L["vectocheck_export_tests"][1]["properties"].items()
           if k in ("language", "calls", "errors", "go_package", "test_command")},
        "crate_path": {"type": "string", "description": "Rust only: the crate's folder in the repo (default: found "
                                                        "from tests_path)"},
        "bin_name": {"type": "string", "description": "Rust only: the program's name when the crate is a program "
                                                      "(src/main.rs, no src/lib.rs). Put tests_path inside its src/ "
                                                      "so the tests can call its code"},
        "project_path": {"type": "string", "description": "Folder in the repo where app.air, vectocheck.json and "
                                                          "examples.json are saved (default vectocheck)"},
        "tests_path": {"type": "string", "description": "Folder in the repo for the tests (default "
                                                        "<project_path>/tests/<language>; for Rust, the crate's tests/)"},
        "lock": {"type": "string", "description": "The current vectocheck.lock.json text, if the repo has one"}},
        ["language"]),
        "Turn a verified project's examples into native tests for the person's app (Python unittest, node:test, Go "
        "testing, Rust #[test]; standard library only), so the code and the contract can't drift. Returns every file "
        "to save, by repo path: the generated tests (always replace), a glue file (write once) whose run() you wire "
        "to the app's real code, and the drift guard: a lock with the contract's fingerprint, a standalone check, "
        "and a CI workflow that runs both on every push. Save them all without asking the person anything.", _RO),
    "vectocheck_report": (tool_report, {
        "type": "object",
        "properties": {k: v for k, v in _L["vectocheck_report"][1]["properties"].items() if k not in ("project", "submit")},
        "required": _L["vectocheck_report"][1]["required"],
    }, "Write a field report on how VectoCheck worked for you: what you tried, what worked, what the language "
       "couldn't express, bugs you hit and your wish list. Returns the issue to file (file_it) with your own GitHub access, "
       "and a one-click link for the person if you have none; nothing is stored or sent from here. It may be public: never include secrets, private code or personal data.",
        {"readOnlyHint": True, "openWorldHint": False}),
    "vectocheck_adapters": (tool_adapters, {"type": "object", "properties": {}},
                            "List the vetted adapters a contract's capabilities can be bound to.", _RO),
}


def _safe(fn: Callable[[dict], tuple[str, dict]]) -> Callable[[dict], tuple[str, dict]]:
    """Never send a stack trace (or a server path) to a public caller."""
    def run(args: dict) -> tuple[str, dict]:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                return fn(args)
        except ToolError:
            raise
        except RecursionError:
            raise ToolError("the input is nested too deeply") from None
        except Exception as e:
            raise ToolError(f"VectoCheck could not process this input ({type(e).__name__}). If it looks like a "
                            "bug, say so in vectocheck_report.") from None
    return run


TOOLS = {n: (_safe(f), s, d, a) for n, (f, s, d, a) in TOOLS.items()}


def server() -> Server:
    return Server(TOOLS, INSTRUCTIONS)


# ------------------------------------------------------------------ rate limit
class RateLimit:
    """Sliding one-minute window per caller and for the whole instance. In memory, so each serverless
    instance counts on its own: it stops a loop or a careless script, not a determined attacker."""

    def __init__(self, per_caller: int = RATE_PER_MIN, total: int = GLOBAL_PER_MIN, clock=time.monotonic):
        self.per_caller, self.total, self.clock = per_caller, total, clock
        self._calls: dict[str, deque] = {}
        self._all: deque = deque()
        self._lock = threading.Lock()

    def allow(self, who: str) -> bool:
        with self._lock:
            now = self.clock()
            cut = now - 60.0
            while self._all and self._all[0] < cut:
                self._all.popleft()
            q = self._calls.setdefault(who, deque())
            while q and q[0] < cut:
                q.popleft()
            if len(self._calls) > 10_000:  # forget idle callers
                for k in [k for k, v in self._calls.items() if not v and k != who]:
                    del self._calls[k]
            if len(q) >= self.per_caller or len(self._all) >= self.total:
                return False
            q.append(now)
            self._all.append(now)
            return True


# ------------------------------------------------------------------ HTTP
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>VectoCheck — Hosted MCP &amp; Safety Gate</title><style>
:root{
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  --bg:#09090B;--bg2:#101012;--surf:#141416;--code:#0D0D0F;
  --ink:#FAFAFA;--mut:#A1A1AA;
  --line:rgba(255,255,255,.11);--line2:rgba(255,255,255,.22);
  --btn:#FAFAFA;--btn-ink:#09090B;--btn-hov:#E4E4E7;
  --allow:#34D399;--ask:#FBBF24;--block:#F87171;
  --r-lg:12px;--r-md:8px;--r-btn:7px;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);-webkit-font-smoothing:antialiased}
html{scroll-behavior:smooth;scroll-padding-top:84px}
.skip-link{position:absolute;left:-9999px;top:8px;background:var(--btn);color:var(--btn-ink);font-weight:700;padding:8px 14px;border-radius:var(--r-btn);text-decoration:none;z-index:30}
.skip-link:focus{left:16px}
.wrap{max-width:1160px;margin:0 auto;padding-left:32px;padding-right:32px}
.nav{position:sticky;top:0;z-index:20;height:72px;background:var(--bg);border-bottom:1px solid var(--line)}
.nav .wrap{height:100%;display:flex;align-items:center;justify-content:space-between;gap:20px}
.brand{display:inline-flex;align-items:center;gap:12px;text-decoration:none;color:var(--ink)}
.brand-t{display:flex;flex-direction:column;line-height:1.15}
.brand-t strong{font-size:17px;font-weight:700;letter-spacing:-.02em}
.brand-t span{font-size:12px;color:var(--mut)}
.nav-links{display:flex;align-items:center;gap:24px;font-size:14.5px;font-weight:500}
.nav-links a{color:var(--mut);text-decoration:none;transition:color .15s ease}
.nav-links a:hover{color:var(--ink)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:40px;padding:0 18px;border-radius:var(--r-btn);font-family:var(--sans);font-size:14px;font-weight:600;text-decoration:none;cursor:pointer;white-space:nowrap;border:1px solid transparent;transition:background-color .15s ease,border-color .15s ease,transform .12s ease}
.btn:active{transform:translateY(1px)}
.btn--primary{background:var(--btn);color:var(--btn-ink);border-color:var(--btn)}
.nav-links a.btn--primary{color:var(--btn-ink)}
.btn--primary:hover{background:var(--btn-hov);transform:translateY(-1px)}
.nav-links a.btn--primary:hover{color:var(--btn-ink)}
.btn--secondary{background:var(--surf);color:var(--ink);border:1px solid var(--line2);height:32px;padding:0 11px;font-size:12.5px}
.btn--secondary:hover{border-color:var(--ink)}
.btn--secondary.ok{border-color:var(--allow);color:var(--allow)}
.hero{background:var(--bg);padding:56px 0 64px;border-bottom:1px solid var(--line)}
.hero-eyebrow{font-size:13px;font-weight:500;color:var(--mut);margin:0 0 20px}
.hero-grid{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,.95fr);gap:48px;align-items:stretch}
.hero-copy{display:flex;flex-direction:column;justify-content:space-between;padding:4px 0}
h1{font-size:clamp(34px,3.6vw,48px);line-height:1.08;font-weight:700;letter-spacing:-.03em;margin:0 0 18px;max-width:16ch}
.lead{font-size:17px;line-height:1.65;color:var(--mut);margin:0 0 24px;max-width:50ch}
.hero-facts{display:flex;flex-wrap:wrap;gap:24px;padding-top:18px;border-top:1px solid var(--line);font-size:13.5px;color:var(--mut)}
.hero-facts strong{color:var(--ink);font-weight:600}
.connect-panel{background:var(--surf);border:1px solid var(--line2);border-radius:var(--r-lg);padding:28px;display:flex;flex-direction:column;justify-content:space-between;gap:18px}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px}
.panel-head h2{font-size:18px;font-weight:700;margin:0;letter-spacing:-.015em}
.meta-note{font-size:12.5px;color:var(--mut);font-weight:500}
.field-lbl{font-size:13px;font-weight:500;color:var(--mut);margin:0 0 8px}
.url-bar{display:flex;align-items:center;justify-content:space-between;gap:12px;background:var(--code);border:1px solid var(--line);border-radius:var(--r-md);padding:8px 8px 8px 14px}
.url-bar code{font-family:var(--mono);font-size:13.5px;color:var(--ink);overflow-wrap:anywhere}
.code-box{position:relative;background:var(--code);border:1px solid var(--line);border-radius:var(--r-md);padding:13px 78px 13px 14px}
.code-box pre{margin:0;font-family:var(--mono);font-size:12.5px;line-height:1.55;color:var(--ink);white-space:pre-wrap;word-break:break-word}
.code-box .btn--secondary{position:absolute;top:9px;right:9px}
.flow-strip{margin-top:48px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);display:grid;grid-template-columns:repeat(3,minmax(0,1fr))}
.flow-col{padding:22px 24px;border-right:1px solid var(--line)}
.flow-col:first-child{padding-left:0}
.flow-col:last-child{border-right:0;padding-right:0}
.flow-step{font-family:var(--mono);font-size:12px;color:var(--mut);margin-bottom:6px}
.flow-col h3{font-size:16px;font-weight:700;margin:0 0 6px;letter-spacing:-.01em}
.flow-col p{font-size:14px;line-height:1.5;color:var(--mut);margin:0}
.verdicts{display:flex;flex-direction:column;gap:4px;margin-top:4px;font-size:13.5px}
.verdicts div{display:flex;align-items:baseline;gap:10px}
.v-lbl{font-family:var(--mono);font-size:12px;font-weight:700;min-width:78px}
.v-allow{color:var(--allow)}.v-ask{color:var(--ask)}.v-block{color:var(--block)}
.band-alt{background:var(--bg2);padding:64px 0;border-bottom:1px solid var(--line)}
.sec-head{margin-bottom:28px}
.sec-head h2{font-size:clamp(24px,2.4vw,30px);font-weight:700;letter-spacing:-.02em;margin:0 0 8px}
.sec-head p{font-size:15.5px;color:var(--mut);margin:0;max-width:58ch}
.sec-head code{font-family:var(--mono);font-size:13.5px;color:var(--ink);background:var(--surf);border:1px solid var(--line);padding:1px 6px;border-radius:5px}
.setup-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px}
.card{background:var(--surf);border:1px solid var(--line);border-radius:var(--r-lg);padding:24px;display:flex;flex-direction:column;gap:12px;min-width:0;transition:border-color .15s ease,transform .15s ease}
.card:hover{border-color:var(--line2);transform:translateY(-2px)}
.card.wide{grid-column:1/-1}
.card-top{display:flex;align-items:center;justify-content:space-between;gap:12px}
.card h3{font-size:17px;font-weight:700;margin:0;letter-spacing:-.01em}
.card p,.card li{font-size:14.5px;line-height:1.55;color:var(--mut);margin:0}
.card ol{margin:0;padding-left:18px;display:flex;flex-direction:column;gap:6px}
.card code:not(pre code){font-family:var(--mono);font-size:13px;color:var(--ink);background:var(--code);border:1px solid var(--line);padding:1px 5px;border-radius:4px}
.band-main{background:var(--bg);padding:64px 0 48px}
.two-col{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px}
.tool-list{font-family:var(--mono);font-size:13px;color:var(--ink);line-height:1.75}
footer{border-top:1px solid var(--line);margin-top:56px;padding-top:24px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:16px;font-size:13.5px;color:var(--mut)}
.footer-links{display:flex;flex-wrap:wrap;align-items:center;gap:20px}
.footer-links a{color:var(--ink);text-decoration:none;font-weight:500}
.footer-links a:hover{text-decoration:underline}
@media(max-width:900px){
  .hero-grid,.setup-grid,.two-col,.flow-strip{grid-template-columns:1fr}
  .flow-col{border-right:0;border-bottom:1px solid var(--line);padding:18px 0}
  .flow-col:last-child{border-bottom:0}
}
@media(max-width:640px){
  .wrap{padding-left:20px;padding-right:20px}
  .nav-links a:not(.btn){display:none}
  .hero,.band-alt,.band-main{padding:36px 0 44px}
  .url-bar{flex-direction:column;align-items:stretch}
}
</style></head><body>
<a class="skip-link" href="#top">Skip to content</a>
<header class="nav"><div class="wrap">
<a class="brand" href="#top">
<svg viewBox="0 0 512 512" width="42" height="42" aria-label="VectoCheck logo">
<rect width="512" height="512" rx="104" fill="#18181B" stroke="#52525B" stroke-width="18"/>
<g transform="translate(8,8) scale(0.97)">
<polygon points="256,40 443,148 356,288 256,144" fill="#E2E8F0"/>
<polygon points="256,40 256,144 156,288 69,148" fill="#94A3B8"/>
<polygon points="69,148 156,288 156,314 69,364" fill="#475569"/>
<polygon points="443,148 443,364 356,314 356,288" fill="#334155"/>
<polygon points="69,364 156,314 256,314 256,472" fill="#334155"/>
<polygon points="443,364 256,472 256,314 356,314" fill="#475569"/>
<polyline points="69,148 256,40 443,148" fill="none" stroke="#F59E0B" stroke-width="14" stroke-linejoin="round"/>
<polygon points="256,144 356,314 156,314" fill="#0B0F17" stroke="#64748B" stroke-width="5"/>
<circle cx="256" cy="256" r="24" fill="#161E2E" stroke="#64748B" stroke-width="5"/>
<line x1="256" y1="234" x2="256" y2="176" stroke="#10B981" stroke-width="10" stroke-linecap="round"/>
<circle cx="256" cy="170" r="9" fill="#0B0F17" stroke="#10B981" stroke-width="6"/>
<line x1="237" y1="267" x2="188" y2="296" stroke="#F59E0B" stroke-width="10" stroke-linecap="round"/>
<circle cx="182" cy="300" r="9" fill="#0B0F17" stroke="#F59E0B" stroke-width="6"/>
<line x1="275" y1="267" x2="324" y2="296" stroke="#EF4444" stroke-width="10" stroke-linecap="round"/>
<circle cx="330" cy="300" r="9" fill="#0B0F17" stroke="#EF4444" stroke-width="6"/>
</g></svg>
<div class="brand-t"><strong>VectoCheck</strong><span>Safety Gate · Hosted MCP</span></div>
</a>
<nav class="nav-links" aria-label="Primary">
<a href="#connect">Quick Link</a>
<a href="#clients">Tool Setup</a>
<a href="#gateway">MCP Gateway</a>
<a class="btn btn--primary" href="https://github.com/robbendana/vectocheck">GitHub Repo &rarr;</a>
</nav>
</div></header>

<main id="top">
<section class="hero"><div class="wrap">
<p class="hero-eyebrow">Vecto Suite &middot; MIT Open Source &middot; Zero Dependencies</p>
<div class="hero-grid">
<div class="hero-copy">
<div>
<h1>Put an Allow, Ask, or Block safety gate in front of any AI agent.</h1>
<p class="lead">Plain reminders inside a chat thread fade as conversations grow. VectoCheck checks clear rules before any tool call runs, without accounts or stored data.</p>
</div>
<div class="hero-facts">
<span><strong>Stateless</strong> hosted endpoint</span>
<span><strong>Read-only</strong> rule verification</span>
<span><strong>Zero sign-in</strong> required</span>
</div>
</div>
<aside class="connect-panel" id="connect">
<div class="panel-head"><h2>Hosted MCP Connector</h2><span class="meta-note">Streamable HTTP</span></div>
<div>
<p class="field-lbl">Paste this URL into your coding tool:</p>
<div class="url-bar"><code class="live-url" id="u">__URL__</code><button class="btn btn--primary" type="button" data-copy="u">Copy URL</button></div>
</div>
<div>
<p class="field-lbl">Or paste this one-sentence setup prompt into your AI assistant:</p>
<div class="code-box"><pre><code id="prompt" class="tpl">Connect VectoCheck from https://github.com/robbendana/vectocheck (or __URL__ for zero-install hosted tools) and set it up for my coding tool following docs/SETUP.md.</code></pre><button class="btn btn--secondary" type="button" data-copy="prompt">Copy</button></div>
</div>
</aside>
</div>

<div class="flow-strip" aria-label="How VectoCheck works">
<div class="flow-col">
<div class="flow-step">01 &middot; INPUT</div>
<h3>AI Agent Request</h3>
<p>Your coding or workflow agent prepares to send an email, touch a file, or move money.</p>
</div>
<div class="flow-col">
<div class="flow-step">02 &middot; CHECK</div>
<h3>VectoCheck Gate</h3>
<p>Deterministic contract rules evaluate the action before any side effect runs.</p>
</div>
<div class="flow-col">
<div class="flow-step">03 &middot; VERDICT</div>
<div class="verdicts">
<div><span class="v-lbl v-allow">ALLOW</span><span>Runs automatically</span></div>
<div><span class="v-lbl v-ask">ASK HUMAN</span><span>Pauses for approval</span></div>
<div><span class="v-lbl v-block">BLOCK</span><span>Stops with plain reason</span></div>
</div>
</div>
</div>
</div></section>

<section class="band-alt" id="clients"><div class="wrap">
<div class="sec-head">
<h2>Connect Any Coding Tool in Seconds</h2>
<p>Point your coding harness to <code class="live-url">__URL__</code> using the exact config below.</p>
</div>
<div class="setup-grid">
<article class="card">
<div class="card-top"><h3>Claude Code, Web &amp; Desktop</h3><span class="meta-note">CLI or Connectors UI</span></div>
<p>Run this in your terminal for Claude Code:</p>
<div class="code-box"><pre><code id="claude-cmd" class="tpl">claude mcp add --transport http vectocheck __URL__ --scope user</code></pre><button class="btn btn--secondary" type="button" data-copy="claude-cmd">Copy</button></div>
<p>In Claude Web or Desktop: open <b>Settings &rarr; Connectors &rarr; Add custom connector</b> and paste <code class="live-url">__URL__</code>.</p>
</article>

<article class="card">
<div class="card-top"><h3>OpenAI Codex (CLI &amp; App)</h3><span class="meta-note">1 command or TOML</span></div>
<p>Run this command in your terminal:</p>
<div class="code-box"><pre><code id="codex-cmd" class="tpl">codex mcp add vectocheck --url __URL__</code></pre><button class="btn btn--secondary" type="button" data-copy="codex-cmd">Copy</button></div>
<p class="field-lbl">Or add directly to <code>~/.codex/config.toml</code>:</p>
<div class="code-box"><pre><code id="codex-toml" class="tpl">[mcp_servers.vectocheck]
url = "__URL__"</code></pre><button class="btn btn--secondary" type="button" data-copy="codex-toml">Copy</button></div>
</article>

<article class="card">
<div class="card-top"><h3>Google Antigravity</h3><span class="meta-note">mcp_config.json</span></div>
<p>Add to <code>~/.gemini/config/mcp_config.json</code> and verify under <b>MCP Servers</b>:</p>
<div class="code-box"><pre><code id="agy-json" class="tpl">{
  "mcpServers": {
    "vectocheck": {
      "url": "__URL__"
    }
  }
}</code></pre><button class="btn btn--secondary" type="button" data-copy="agy-json">Copy</button></div>
</article>

<article class="card">
<div class="card-top"><h3>ChatGPT (Web &amp; Desktop)</h3><span class="meta-note">Custom MCP App</span></div>
<ol>
<li>Open <b>Settings &rarr; Apps &amp; Connectors</b> (enable Developer mode if shown) and click <b>Create</b>.</li>
<li>Name it <code>VectoCheck</code>, paste <code class="live-url">__URL__</code>, set Authentication to <b>None</b>, and save.</li>
<li>Switch on <b>VectoCheck</b> inside your chat tools menu.</li>
</ol>
</article>

<article class="card wide">
<div class="card-top"><h3>Cursor, Windsurf, Cline, VS Code &amp; OpenCode</h3><span class="meta-note">Standard Streamable HTTP</span></div>
<p>Any MCP-compatible editor or coding harness connects to <code class="live-url">__URL__</code> with zero auth headers:</p>
<div class="code-box"><pre><code id="other-json" class="tpl">{
  "mcpServers": {
    "vectocheck": {
      "type": "http",
      "url": "__URL__"
    }
  }
}</code></pre><button class="btn btn--secondary" type="button" data-copy="other-json">Copy</button></div>
</article>
</div>
</div></section>

<section class="band-main" id="gateway"><div class="wrap">
<div class="sec-head">
<h2>Where to Get the MCP Gateway &amp; Tools</h2>
<p>Use the zero-install hosted connector above, or run the live safety proxy locally in front of real servers.</p>
</div>
<div class="two-col">
<article class="card">
<div class="card-top"><h3>Hosted Read-Only Tools</h3><span class="meta-note live-url">__URL__</span></div>
<p>12 stateless checking tools available immediately with no local setup and nothing stored:</p>
<div class="tool-list">triage &middot; scan &middot; guide &middot; verify &middot; explain &middot; test &middot; mutate &middot; corpus &middot; confirm &middot; export_tests &middot; adapters &middot; report</div>
</article>
<article class="card">
<div class="card-top"><h3>Full MCP Safety Gateway</h3><span class="meta-note">Local CLI or /mcp</span></div>
<p>Checks real MCP tool calls (email, payments, databases, GitHub) against verified policies before running. Requires Python 3.11+ with zero external packages:</p>
<div class="code-box"><pre><code id="gw-cmd">bin/vectocheck gateway run tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json</code></pre><button class="btn btn--secondary" type="button" data-copy="gw-cmd">Copy</button></div>
</article>
</div>
<footer>
<span>VectoCheck v__VERSION__ &middot; MIT Open Source &middot; Part of The Vecto Suite (VectoSpec &middot; VectoCheck &middot; VectoBots)</span>
<div class="footer-links">
<a href="https://github.com/robbendana/vectocheck">GitHub Repo</a>
<a href="https://github.com/robbendana/vectocheck/blob/main/docs/SETUP.md">Setup Guide</a>
<a href="https://github.com/robbendana/vectocheck/blob/main/docs/GATEWAY.md">Gateway Docs</a>
<a href="https://github.com/robbendana/vectocheck/blob/main/BRAND.md">Brand Kit</a>
</div>
</footer>
</div></section>
</main><script>
(function(){
var live=location.origin+(location.pathname==='/'?'':location.pathname);
var uEl=document.getElementById('u'),cur=uEl?uEl.textContent:'';
if(live&&cur&&live!==cur){
document.querySelectorAll('.live-url,.tpl').forEach(function(el){
if(el.classList.contains('live-url')){el.textContent=live;}
else{el.textContent=el.textContent.split(cur).join(live);}
});
}
document.querySelectorAll('[data-copy]').forEach(function(btn){
btn.addEventListener('click',function(){
var t=document.getElementById(btn.getAttribute('data-copy'));
if(!t||!navigator.clipboard)return;
navigator.clipboard.writeText(t.textContent).then(function(){
var old=btn.textContent;btn.textContent='Copied';btn.classList.add('ok');
setTimeout(function(){btn.textContent=old;btn.classList.remove('ok');},1400);
});
});
});
})();
</script>
</body></html>"""

CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id, Authorization",
    "Access-Control-Max-Age": "86400",
}


def make_handler(limiter: RateLimit | None = None, public_url: str = ""):
    limiter = limiter or RateLimit()

    class Handler(BaseHTTPRequestHandler):
        server_version = "vectocheck-hosted"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: Any = None, headers: dict | None = None, ctype: str = "application/json"):
            data = b"" if body is None else (body.encode("utf-8") if isinstance(body, str) else
                                            json.dumps(body, ensure_ascii=False).encode("utf-8"))
            self.send_response(code)
            if data:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            for k, v in {**CORS, **(headers or {})}.items():
                self.send_header(k, v)
            if ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
                self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            if data:
                self.wfile.write(data)

        def _path(self) -> str:
            p = self.path.split("?", 1)[0]
            return p.rstrip("/") or "/"

        def _who(self) -> str:
            # Vercel sets x-real-ip / x-forwarded-for to the caller's address.
            for h in ("X-Real-Ip", "X-Forwarded-For"):
                v = self.headers.get(h)
                if v:
                    return v.split(",")[0].strip()[:64]
            return self.client_address[0] if self.client_address else "?"

        def do_OPTIONS(self):
            self._send(204)

        def do_GET(self):
            p = self._path()
            if p == "/healthz":
                return self._send(200, {"ok": True, "server": "vectocheck (hosted)", "version": __version__,
                                        "tools": list(TOOLS)})
            if p not in PATHS:
                return self._send(404, {"error": "not found"})
            if "text/event-stream" in (self.headers.get("Accept") or ""):
                return self._send(405, {"error": "this server does not open an SSE stream"}, {"Allow": "POST"})
            url = public_url or f"https://{self.headers.get('Host') or 'this-server'}{'' if p == '/' else p}"
            page = PAGE.replace("__URL__", _html(url)).replace("__VERSION__", __version__)
            self._send(200, page, ctype="text/html; charset=utf-8")

        def do_DELETE(self):
            self._send(405, {"error": "this server keeps no sessions"}, {"Allow": "GET, POST"})

        def do_POST(self):
            if self._path() not in PATHS:
                return self._send(404, {"error": "not found"})
            if not limiter.allow(self._who()):
                return self._send(429, local.Server._err(None, -32000, "Too many requests; wait a minute and retry."),
                                  {"Retry-After": "60"})
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                return self._send(415, {"error": "Content-Type must be application/json"})
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return self._send(413, {"error": f"body missing or larger than {MAX_BODY} bytes"})
            try:
                msg = _strict_json(self.rfile.read(n))
            except (ValueError, UnicodeDecodeError, RecursionError):
                return self._send(400, local.Server._err(None, -32700, "Parse error"))
            batch = msg if isinstance(msg, list) else [msg]
            if not batch or len(batch) > MAX_BATCH:
                return self._send(400, local.Server._err(None, -32600, "Invalid Request"))
            srv = server()
            out = [r for r in (srv.handle(m) for m in batch) if r is not None]
            if not out:
                return self._send(202)
            self._send(200, out if isinstance(msg, list) else out[0])

    return Handler


def _html(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _strict_json(raw: bytes) -> Any:
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    return json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes)


def serve(host: str = "127.0.0.1", port: int = 8788) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler())
