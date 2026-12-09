"""The intent -> verified project loop: Claude drafts, VectoCheck checks, problems go back, repeat."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from .air import Problem
from .llm import LLM
from .project import Files, Project, Report, validate
from . import prompts

TAGS = ("assumptions", "contract", "manifest", "examples")
DEFAULT_ROUNDS = 6


@dataclass
class Round:
    n: int
    problems: list[Problem]


@dataclass
class AuthorResult:
    ok: bool
    files: Files | None
    report: Report | None
    rounds: list[Round] = field(default_factory=list)
    error: str = ""


def parse_response(text: str) -> dict[str, str] | None:
    out = {}
    for tag in TAGS:
        found = re.findall(rf"<{tag}>\s*(.*?)\s*</{tag}>", text, flags=re.S)
        if not found:
            return None
        body = found[-1].strip()
        fence = re.fullmatch(r"```[a-zA-Z0-9_.-]*\n(.*?)\n?```", body, flags=re.S)
        out[tag] = (fence.group(1) if fence else body).strip() + "\n"
    return out


def intent_doc(intent: str, assumptions: str, history: list[str] | None = None) -> str:
    parts = ["# Intent", "", intent.strip(), ""]
    for h in history or []:
        parts += ["# Change requested", "", h.strip(), ""]
    parts += ["# Assumptions", "", assumptions.strip(), ""]
    return "\n".join(parts)


def split_intent_doc(text: str) -> tuple[str, list[str]]:
    """Recovers the original intent and the change history from INTENT.md."""
    sections = re.split(r"^# (Intent|Change requested|Assumptions)\s*$", text, flags=re.M)
    intent, changes = text.strip(), []
    for i in range(1, len(sections) - 1, 2):
        head, body = sections[i], sections[i + 1].strip()
        if head == "Intent":
            intent = body
        elif head == "Change requested":
            changes.append(body)
    return intent, changes


def with_source_context(p: Problem, contract: str) -> str:
    s = p.render()
    if p.stage == "contract" and p.line:
        lines = contract.splitlines()
        if 0 < p.line <= len(lines):
            s += f"\n    > {lines[p.line - 1].strip()}"
    return s


def author(llm: LLM, project: Project, intent: str, change: str | None = None,
           max_rounds: int = DEFAULT_ROUNDS, on_round: Callable[[int, Report | None, str], None] | None = None) -> AuthorResult:
    """Drafts (or, with `change`, revises) the project in `project` until it verifies.

    Files are written after every round so the person can inspect progress; the project is stamped
    as verified only when the contract checks, the manifest matches and every example passes.
    """
    system = prompts.system_prompt()
    history: list[str] = []
    if change is not None:
        cur = project.read()
        base_intent, history = split_intent_doc(cur.intent)
        user = prompts.change_request(base_intent + "".join(f"\n\nLater change: {h}" for h in history),
                                      cur.contract, cur.manifest, cur.examples, change)
        history.append(change)
        intent = base_intent
    else:
        user = prompts.draft_request(intent)
    full_intent = intent + "".join(f"\n\nLater change: {h}" for h in history)

    result = AuthorResult(False, None, None)
    project.clear_stamp()
    for n in range(1, max_rounds + 1):
        try:
            comp = llm.complete(system, user)
        except Exception as e:
            result.error = str(e)
            return result
        parsed = parse_response(comp.text)
        if parsed is None:
            probs = [Problem("format", "F_MISSING_SECTIONS",
                             "answer must contain <assumptions>, <contract>, <manifest> and <examples> sections")]
            result.rounds.append(Round(n, probs))
            if on_round:
                on_round(n, None, "missing sections")
            prev = result.files or Files("", "", "")
            user = prompts.repair_request(full_intent, prev.contract, prev.manifest, prev.examples,
                                          [p.render() for p in probs])
            continue
        files = Files(parsed["contract"], parsed["manifest"], parsed["examples"],
                      intent_doc(intent, parsed["assumptions"], history))
        rep = validate(files, from_model=True)
        result.files, result.report = files, rep
        result.rounds.append(Round(n, list(rep.problems)))
        project.write(files)
        project.save_round(n, files, rep.problems, comp.text)
        if on_round:
            on_round(n, rep, "")
        if rep.ok:
            project.stamp(files, rep)
            result.ok = True
            return result
        user = prompts.repair_request(full_intent, files.contract, files.manifest, files.examples,
                                      [with_source_context(p, files.contract) for p in rep.problems])
    result.error = f"still failing after {max_rounds} rounds"
    return result
