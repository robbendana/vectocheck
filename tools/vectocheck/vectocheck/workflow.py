"""The workflow travels with the tools: what "done" means, and the next step after every answer.

An AI only does what a tool tells it is the finish line. When verify said "Verified" and the extra
checks were described as optional, AIs stopped there. So the workflow is shipped two ways, and both
come from the text in this file:

1. As a skill inside the MCP server: the server instructions, MCP prompts (one per playbook) and
   MCP resources (vectocheck://playbook/<name>), plus the same playbooks as SKILL.md files under
   skills/ for clients that load skills (`vectocheck skills --write` regenerates them; a test
   fails if they drift).
2. In every tool answer, for clients that never open prompts or resources: verify runs the
   mutation and rule checks itself and reports a completeness score with the gaps left, and every
   answer ends with one concrete next step.

Completeness is computed, not guessed: the share of verifying mutants an example catches plus the
share of rules (requires, ensures, properties) seen failing at least once. 100% means no small
wrong version of the contract passes every example and no rule is vacuous.
"""
from __future__ import annotations

import re as _re
from dataclasses import dataclass
from typing import Any

from .examples import expand_examples

# ------------------------------------------------------------------ definition of done
DONE = (
    ("verified", "vectocheck_verify says verified (contract, manifest, every example, every branch reached)"),
    ("pinned", "completeness is 100%: no mutant survives and no rule is vacuous, or you told the person "
               "which remaining gaps don't matter and why"),
    ("corpus", "if a rule decides over a real list (tool names, product codes, statuses, categories, commands), vectocheck_corpus "
               "ran on the full real list and the person saw the groups"),
    ("confirmed", "the person answered the decisions from vectocheck_confirm (each a real-life moment and what they "
                  "will see, riskiest first, names last; the riskiest answered on their own, not by a blanket "
                  "\"all yes\"), each answer was recorded with vectocheck_confirm, and every 'no' was fixed in the "
                  "contract. A general \"looks good\" to a summary does not count"),
    ("tests", "if there is code, vectocheck_export_tests wrote its tests and the drift guard (lock, CI workflow, "
              "pre-commit hook) is saved in the repo, and the tests pass"),
    ("report", "vectocheck_report was called once with an honest field report"),
)

DONE_TEXT = (
    "If the person brings existing code, or just says to use VectoCheck on their project, start with "
    "vectocheck_scan: it finds the part VectoCheck can protect, and the person never decides whether it fits. "
    "For a described change, start with vectocheck_triage: describe the change in a sentence and it picks the "
    "level, so the person never has to. Tell the person its one-line answer. SKIP: just build it. LIGHT: steps 1, 2 (for the "
    "key rules) and 4. FULL: everything below.\n"
    "Done (full level) means all of these, in order:\n") + "\n".join(
    f"{i}. {text}" for i, (_, text) in enumerate(DONE, 1)) + (
    "\nNever tell the person the work is finished while a step is open. Every tool answer ends with "
    "`Next:`; do that step unless the person asked for something else.")


# ------------------------------------------------------------------ playbooks
@dataclass(frozen=True)
class Playbook:
    name: str
    title: str
    description: str      # when to use it (also the SKILL.md description)
    body: str

    def markdown(self) -> str:
        return f"# {self.title}\n\n{self.body.strip()}\n\n## Done\n\n{DONE_TEXT}\n"

    def skill_md(self) -> str:
        return f"---\nname: vectocheck-{self.name}\ndescription: {self.description}\n---\n\n{self.markdown()}"


_PASS = ("Pass the project the way your connector takes it: a folder path with the local plugin, or the "
         "three texts (`contract`, `manifest`, `examples`) with the hosted connector.")

PLAYBOOKS: dict[str, Playbook] = {p.name: p for p in (
    Playbook("scan", "Point anything at VectoCheck: find what it can protect, then protect it",
             "Start here when the person brings existing code, or just says 'use VectoCheck on my project' (a game, a UI, "
             "a SaaS, an agent: anything). Finds the rule-shaped parts, asks if the AI read them right, then fixes until verified.",
             f"""
The person does not decide whether VectoCheck fits their project, and you don't ask them to. Point it at the code
and it picks out the parts it is good at, quietly leaving the rest. {_PASS}

1. Call `vectocheck_scan` with the code that holds the project's rules (a folder `path` with the local plugin;
   with the hosted connector pass the files as `files` [{{path, text}}], the game scripts, forms, price and
   permission code, tool handlers; or, if you can't send code, your own account of what it does as
   `description`). Don't pre-filter or explain VectoCheck first. Never say how much of the code "doesn't apply".
2. Give the person `tell_person`: what VectoCheck can protect, and the share (how it is computed is in the
   answer). Then, for each area, in the person's own words: how VectoCheck helps (`how_it_helps`), the
   assumptions you read from their code (each item's moment: "Are these right?") and what could go wrong
   (each item's A or B choice and impact: "Is this what you mean to fix?"). Riskiest area first, at most
   five questions at a time, never answering for them. Nothing in the scan is yet checked by a machine.
3. Keep the rules they confirm; change your reading of the ones they correct. Call `vectocheck_triage` with
   those rules to set the depth, then `vectocheck_guide` with `intent_draft` (edited) as `intent`.
4. Follow the build playbook from step 2 for the kept rules: contract, `vectocheck_verify` until verified,
   completeness to 100%, `vectocheck_confirm` for the real decisions, then fix the code until the contract's
   referee (the exported tests and the drift guard) passes. Large projects: scan again on the next folder.
5. Call `vectocheck_report` once with an honest field report, including what the scan missed or got wrong.
"""),
    Playbook("build", "Write a verified contract, then build",
             "Turn what a person wants into a verified VectoCheck contract before writing code. Use when the "
             "person describes software, a tool, an automation, an agent or a permission rule to build or change.",
             f"""
The person's words are fuzzy, and so is your first guess at what they meant. Pin the guess down in a
contract a machine checks, show it to them, and only then build. {_PASS}

1. Call `vectocheck_triage` with one sentence on what you're about to build or change (and the files it
   touches, if you know them). Tell the person its one-line answer. If it says skip, just build. If it
   says light, do steps 2 to 4 and 6 for the key rules only. Otherwise do every step. Then call
   `vectocheck_guide` once, with the person's request as `intent`, and follow its language reference
   exactly.
2. Write the contract (`app.air`), the manifest (`vectocheck.json`) and the examples (`examples.json`).
   Cover every entrypoint, every boundary (exactly at a limit, one over), every failure path, and each
   safety promise with `forbid_calls`. Keep the person's words and your assumptions as `INTENT.md`.
3. Call `vectocheck_verify`. Fix the first problem, verify again, and repeat until it says verified.
4. Verified is not done. Verify also reports completeness and the gaps left: surviving mutants (a small
   wrong version of the contract that every example still passes) and vacuous rules (a rule nothing
   ever breaks). Add an example for each gap, usually at a boundary, and verify again until it is 100%,
   or tell the person which gaps don't matter and why. `vectocheck_mutate` shows the full list.
5. If a rule decides over a known list (tool names, product codes, statuses, categories, commands), run `vectocheck_corpus` on
   the full real list, not a sample, and show the person the groups.
6. Check it is what they meant. Call `vectocheck_explain` and give the person the gist in a few
   lines, then call `vectocheck_confirm` (with the real list as `values`, if there is one) and ask its
   decisions, riskiest first, at most five at a time. Open each with its real-life moment and what the
   person will see, in their own world and words; tool names and values go last, for you, or not at
   all. Give the impact line and the friction line ("will I get a lot of questions?") up front. The
   ones marked ANSWER ON ITS OWN get their own reply, as a choice between A and B: "all yes" does not
   cover them. "For your info" items need no answer; tell them in a line each. Never answer for the
   person, and don't take a general "looks good" as an answer. If they aren't sure, suggest the safer
   choice and say why.
   Pass their answers back to `vectocheck_confirm` with their words: every answer becomes an example,
   and a "no" becomes a failing example. Change the contract until it passes, verify again, and ask
   about anything new.
7. Build. Small automations can be the contract itself (local plugin: `vectocheck_run`). For an app in
   a normal stack the contract is the spec: give the code no power the contract doesn't list, and turn
   the examples into its native tests with `vectocheck_export_tests`. Fix the code, never the tests.
   Export also sets up the drift guard: save every file it gives you (tests, lock, guard script, CI
   workflow) in the repo and commit them, and install the pre-commit hook if you can run commands.
   Don't ask the person about any of it; tell them in one line that their rules are now checked on
   every change.
8. Call `vectocheck_report` once with an honest field report: what you tried, what worked, what the
   language couldn't express, bugs in VectoCheck, and your wish list. Never include secrets.
"""),
    Playbook("harden", "Harden an existing contract",
             "Find and close the gaps in a VectoCheck contract that already verifies. Use when a contract "
             "exists, when verify reports completeness under 100%, or before code is built on a contract.",
             f"""
A contract that verifies can still be loose: its examples may pass on a wrong version of it. This
playbook makes the examples pin it down. {_PASS}

1. Call `vectocheck_verify`. If it is not verified, fix that first (see the build playbook).
2. Call `vectocheck_mutate`. For each survivor, read the changed line and write the example that tells
   the real contract from the mutant: usually the exact boundary value, the other side of an `and` or
   `or`, or the verdict the mutant swaps in. Add it to `examples.json` with a plain-English `says`.
3. For each vacuous rule, either make the rule say more or add an example that gets near its edge. A
   rule nothing can break proves nothing.
4. Use a `table` (one row per case) or a `property` (`for_each` over values) when many inputs share an
   outcome, instead of copies.
5. If rules decide over a real list, run `vectocheck_corpus` on the whole list with `expect` set to the
   outcome the person wants, and turn each surprise into an example and a contract fix.
6. Verify again. Repeat until completeness is 100%, or tell the person which survivors don't matter and
   why. Never weaken or delete an example to raise the score.
7. Show the person what changed with `vectocheck_explain`, ask the `vectocheck_confirm` questions about
   it, record their answers, then file `vectocheck_report`.
"""),
    Playbook("review-code", "Check existing code against a contract",
             "Check that real code keeps a VectoCheck contract's promises. Use when code already exists for "
             "a contract, when code or contract changed, or when asked to review code against its rules.",
             f"""
The contract says what the code may do and must do. This playbook checks the shipping code against it.
{_PASS}

1. Call `vectocheck_verify` and get completeness to 100% first (see the harden playbook). Tests built
   from loose examples catch little.
2. Read the code and list every outside action it can take (send, save, pay, fetch, delete). Each one
   must be a capability the contract declares, used only where the contract uses it. Report any power
   the code has that the contract doesn't list; that is a finding, even if every test passes.
3. Call `vectocheck_export_tests` with the app's language. Save the generated file (never edit it) and
   the glue file (write it once), and wire the glue's `run()` to the real code, sending every outside
   action through `caps.call(...)`.
4. Run the app's own test command. Each failure is a place the code breaks a promise: fix the code,
   never the tests, unless the person agrees the contract was wrong (then change the contract first).
5. With the local plugin, if the program starts from a command line, run `vectocheck_conform` on it
   too, so the shipping program is checked and not just the tests.
6. Keep the drift guard: export also writes a lock (the contract's fingerprint), a guard script, a CI
   workflow that runs the guard and the tests on every push, and a pre-commit hook. Save and commit
   them without asking the person. After any later change to the contract or examples, verify, ask
   the person about what changed (`vectocheck_confirm`), and export again; the guard fails CI until
   you do. If the guard fails, never edit the lock or a generated test by hand.
7. Tell the person what you found in plain words, then file `vectocheck_report`.
"""),
)}


# The local plugin's build skill is skills/contract-first (it adds folder, hook and run details), so
# only the other playbooks become SKILL.md files; contract-first carries DONE_TEXT (a test checks).
SKILL_PLAYBOOKS = ("scan", "harden", "review-code")


def skill_files() -> dict[str, str]:
    return {f"vectocheck-{n}/SKILL.md": PLAYBOOKS[n].skill_md() for n in SKILL_PLAYBOOKS}


def playbook_index() -> str:
    return "\n".join(f"- {p.name}: {p.title}. {p.description}" for p in PLAYBOOKS.values())


# ------------------------------------------------------------------ MCP prompts and resources
def prompts_list() -> list[dict]:
    return [{"name": f"vectocheck-{p.name}", "title": p.title, "description": p.description,
             "arguments": [{"name": "request", "description": "What the person wants, in their words",
                            "required": False}]}
            for p in PLAYBOOKS.values()]


def prompt_get(name: Any, arguments: Any) -> dict | None:
    key = name[len("vectocheck-"):] if isinstance(name, str) and name.startswith("vectocheck-") else name
    p = PLAYBOOKS.get(key) if isinstance(key, str) else None
    if p is None:
        return None
    req = (arguments or {}).get("request") if isinstance(arguments, dict) else None
    text = p.markdown() + (f"\n## The request\n\n{req.strip()}\n" if isinstance(req, str) and req.strip() else "")
    return {"description": p.description, "messages": [{"role": "user", "content": {"type": "text", "text": text}}]}


RESOURCE_PREFIX = "vectocheck://playbook/"


def resources_list() -> list[dict]:
    return [{"uri": RESOURCE_PREFIX + p.name, "name": f"vectocheck-{p.name}", "title": p.title,
             "description": p.description, "mimeType": "text/markdown"} for p in PLAYBOOKS.values()]


def resource_read(uri: Any) -> dict | None:
    if not isinstance(uri, str) or not uri.startswith(RESOURCE_PREFIX):
        return None
    p = PLAYBOOKS.get(uri[len(RESOURCE_PREFIX):])
    if p is None:
        return None
    return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": p.markdown()}]}


# ------------------------------------------------------------------ completeness
def mutation_work(contract: str, checked: Any, examples: Any) -> int:
    from .mutate import MAX_MUTANTS, mutants
    try:
        cases, _ = expand_examples(examples)
    except Exception:
        cases = []
    return min(len(mutants(contract, checked)), MAX_MUTANTS) * max(len(cases), 1)


def completeness(contract: str, checked: Any, examples: Any, limits: dict | None, budget: int,
                 show: int = 5) -> dict:
    """Run the mutation and rule checks on a verified project and say what is left.
    Over `budget` (mutants x cases) it measures nothing and says how to measure it."""
    from .mutate import mutation_check
    work = mutation_work(contract, checked, examples)
    if work > budget:
        return {"measured": False, "complete": False, "percent": None, "gaps": [],
                "why": f"too big to measure inside verify ({work} runs, limit {budget}); call vectocheck_mutate"}
    rep = mutation_check(contract, checked, examples, limits)
    live = rep.killed + len(rep.survivors)
    rules_seen = len(rep.rules) - len(rep.vacuous)
    denom = live + len(rep.rules)
    pct = 100 if denom == 0 else (100 * (rep.killed + rules_seen)) // denom   # floor: 100 only when complete
    gaps = [f"line {m.line}: `{m.before}` -> `{m.after or '(removed)'}` still passes every example. {src}"
            for m, src in rep.survivors]
    gaps += [f"{r.rid}{f' (line {r.line})' if r.line else ''} is vacuous: nothing ever breaks it, so it proves "
             "nothing. Make it say more, or add an example near its edge." for r in rep.vacuous]
    return {"measured": True, "complete": not gaps, "percent": pct, "gaps_total": len(gaps), "gaps": gaps[:show],
            "mutants_caught": rep.killed, "mutants_surviving": len(rep.survivors),
            "mutants_label_only": len(rep.label_only),
            "rules_seen_failing": rules_seen, "rules": len(rep.rules), "capped": rep.capped}


def coverage_label(comp: dict | None) -> str:
    """One plain line for the saved record: how much of the person's key rules are protected.
    Never empty, so a record never shows "nothing" after a clean verify."""
    if not comp or not comp.get("measured"):
        why = (comp or {}).get("why") or "it was not measured"
        return f"Coverage not measured yet ({why}). Run vectocheck_mutate to measure it."
    pct = comp.get("percent")
    gaps = comp.get("gaps_total") or 0
    if comp.get("complete") and pct == 100:
        return "100% of your key rules protected"
    return f"{pct}% of your key rules protected ({gaps} gap{'s' if gaps != 1 else ''} left to close)"


def decides_over_names(checked: Any, manifest: Any) -> bool:
    """True when an entrypoint takes text: then a rule may decide over a real list worth a corpus run."""
    entries = manifest.get("entrypoints", []) if isinstance(manifest, dict) else []
    fns = checked.module.functions
    for e in entries:
        f = fns.get(e) if isinstance(e, str) else None
        for p in getattr(f, "params", ()) if f is not None else ():
            t = p.type
            if t.name == "String" or (t.name == "List" and t.args and t.args[0].name == "String"):
                return True
    return False


def verified_status(n_examples: int, comp: dict, corpus_hint: bool) -> tuple[str, str]:
    """The headline and the next step for a project that verifies."""
    if not comp["measured"]:
        head = (f"Verified, completeness not measured yet: the contract checks, the manifest matches, "
                f"{n_examples} of {n_examples} examples pass. Verified is not done.")
        return head, "call vectocheck_mutate to see which behaviour no example pins down, and close those gaps."
    if not comp["complete"]:
        head = (f"Verified, but not complete: {comp['percent']}% pinned down, {comp['gaps_total']} gap"
                f"{'s' if comp['gaps_total'] != 1 else ''} left. The contract checks and {n_examples} of "
                f"{n_examples} examples pass, but each change below makes a wrong contract that passes them too. "
                "Add an example that tells it apart, usually at the boundary:\n"
                + "\n".join(f"- {g}" for g in comp["gaps"])
                + (f"\n- ... and {comp['gaps_total'] - len(comp['gaps'])} more (vectocheck_mutate lists all)"
                   if comp["gaps_total"] > len(comp["gaps"]) else ""))
        return head, ("add an example for each gap above and call vectocheck_verify again. If a gap truly "
                      "doesn't matter, tell the person which and why instead.")
    head = (f"Verified and pinned down (100%): the contract checks, the manifest matches, {n_examples} of "
            f"{n_examples} examples pass, every mutant is caught and every rule has been seen failing.")
    nxt = ("call vectocheck_explain, give the person the gist, then ask them the questions it lists (vectocheck_confirm "
           "has them all) and record their answers with vectocheck_confirm.")
    if corpus_hint:
        nxt = ("if a rule decides over a real list (tool names, product codes, statuses, categories, commands), run vectocheck_corpus on the "
               "full list first. Then " + nxt)
    return head, nxt


def checklist(verified: bool, comp: dict | None, corpus_hint: bool = True, confirmed: int | None = None,
              guard: bool | None = None) -> list[dict]:
    """The definition of done with what the server can see filled in. 'yours' = only you can tell.
    confirmed: cases the person confirmed (0 keeps the step open). guard: drift guard ok / failing / unknown."""
    status = {"verified": "done" if verified else "open",
              "pinned": "done" if verified and comp and comp.get("complete") else "open"}
    if not corpus_hint:
        status["corpus"] = "not needed"
    if confirmed == 0:
        status["confirmed"] = "open"
    if guard is False:
        status["tests"] = "open"
    return [{"step": k, "what": text, "status": status.get(k, "yours")} for k, text in DONE]


# Next steps after the other tools (one line each, appended as `Next: ...`).
NEXT = {
    "guide": "write the contract, manifest and examples, then call vectocheck_verify.",
    "explain": ("ask the person the questions above in plain words (a few at a time; never answer for them), then pass "
                "their answers to vectocheck_confirm. Build only after that. For code, call vectocheck_export_tests; "
                "when the work is finished call vectocheck_report."),
    "confirm_ask": ("ask the person the decisions above, riskiest first: open each with its moment and what they will "
                    "see, in their words, names last; answer the ANSWER ON ITS OWN ones one by one as A or B; give the "
                    "friction line and the 'for your info' items in one line each. Wait for their answers, then call "
                    "vectocheck_confirm with answers (id, agree, person_said, and expect when they said no)."),
    "confirm_recorded": ("call vectocheck_verify (the answers are examples now), then vectocheck_confirm again for any "
                         "questions left. When none are left, build and call vectocheck_export_tests."),
    "confirm_contradiction": ("change the contract so the person's answers pass (never change their examples), call "
                              "vectocheck_verify until verified, then vectocheck_confirm again."),
    "confirm_done": "build, then call vectocheck_export_tests so the code and the drift guard keep these answers.",
    "confirm_none": ("show the person vectocheck_explain and ask if it is what they meant; record their answer with "
                     "vectocheck_confirm once there are questions."),
    "corpus": ("show the person the groups. For every value in the wrong group, add an example, fix the contract and "
               "call vectocheck_verify."),
    "export": ("save every file (tests, glue, lock, guard, CI workflow) and commit them, wire run() to the real code, "
               "run the app's tests and fix the code until every case passes. Then call vectocheck_report."),
    "guard_failed": ("the drift guard fails: the contract or examples changed after the tests were exported. Ask the "
                     "person about what changed (vectocheck_confirm), then call vectocheck_export_tests again."),
    "conform_fail": "fix the program (not the examples) until every case holds, then run vectocheck_conform again.",
    "conform_ok": "every promise holds for the real program. Call vectocheck_report.",
    "run": "read vectocheck_audit to see exactly what it did.",
    "report": "nothing. Tell the person the work is done and give them the report link or file.",
    "report_unfiled": ("file the report yourself if you can: if you have a GitHub tool or the gh CLI that can "
                       "create issues in file_it.repo, create one there with file_it.title, file_it.body and the "
                       "label field-report (e.g. gh issue create --repo <repo> --title <title> --label "
                       "field-report --body-file <file holding body>), unless the person asked to keep it private. If you can't, "
                       "give the person issue_link (one click files it). Then tell them the work is done and give "
                       "them the issue link."),
    "mutate_gaps": "add an example for each survivor and vacuous rule, then call vectocheck_verify again.",
    "mutate_ok": "call vectocheck_explain and show the person the result.",
    "unverified": "fix the problems above (start with the first one) and call vectocheck_verify again.",
}


def with_next(text: str, nxt: str) -> str:
    return f"{text}\nNext: {nxt}"


# ------------------------------------------------------------------ triage: how careful to be
# Always on, scaled to the risk. The AI describes the change before any work; a cheap, deterministic
# scan decides the level, so the person never has to. When in doubt it picks the more careful level.
RISKS = {  # category: (plain name, word stems; a stem matches the start of a word)
    "money": ("money", ("pay", "charg", "refund", "invoic", "pric", "bill", "checkout", "stripe", "paypal",
                        "transfer", "wallet", "subscri", "purchas", "cart", "discount", "coupon",
                        "tax", "salar", "payroll", "expens", "budget", "bank", "credit", "debit", "fee",
                        "tip", "crypto", "dollar", "euro", "currenc")),
    "delete": ("deleting or overwriting data", ("delet", "remov", "drop", "purg", "wip", "truncat", "destroy",
                                               "overwrit", "eras", "migrat", "archiv", "cleanup", "clean up",
                                               "reset", "rollback", "rm ")),
    "send": ("sending or posting messages", ("send", "email", "e-mail", "mail", "sms", "text messag", "notif",
                                            "post to", "publish", "tweet", "slack", "webhook", "invite",
                                            "broadcast", "newsletter", "push notif", "reply")),
    "auth": ("logins and permissions", ("login", "log in", "sign in", "signin", "signup", "sign up", "password",
                                       "auth", "permission", "role", "admin", "token", "api key", "secret",
                                       "credential", "session", "access", "approv", "deny", "moderat", "gate", "guard", "policy", "polici", "verify user", "2fa", "mfa", "oauth")),
    "personal": ("personal data", ("personal", "pii", "address", "phone", "ssn", "social security", "passport",
                                   "health", "medical", "patient", "birth", "gdpr", "hipaa", "location",
                                   "user data", "customer data", "private", "kid", "child", "minor")),
    "actions": ("actions outside the app", ("deploy", "production", "prod ", "database", "sql", "api call",
                                           "call the api", "booking", "book a", "schedul", "agent", "tool call",
                                           "shell", "command", "execut", "upload", "download", "fetch",
                                           "scrap", "write to", "save to", "import", "export", "sync",
                                           "integrat", "connector", "mcp")),
}
FULL_RISKS = ("money", "delete", "send", "auth", "personal")
LOGIC = ("rule", "if ", "when ", "limit", "valid", "check", "calculat", "comput", "filter", "sort", "score",
         "rank", "decid", "decision", "condition", "threshold", "max", "min", "count", "form", "input",
         "parse", "convert", "split", "logic", "workflow", "state", "status", "quota", "rate", "retry",
         "eligib", "match", "only", "never", "cannot", "can t", "must", "at least", "at most", "round",
         "percent", "total", "balance", "negative", "date", "time", "deadline", "expir", "overlap", "duplicat",
         "unique", "allowed", "step", "transition", "lifecycle", "stage")
COSMETIC = ("color", "colour", "font", "css", "style", "styling", "layout", "padding", "margin", "spacing",
            "typo", "wording", "copy", "label", "icon", "logo", "image", "theme", "dark mode", "readme",
            "docs", "documentation", "comment", "rename", "animation", "align", "button text", "tooltip")

LEVEL_NEEDS = {
    "skip": "no contract. Build the change directly.",
    "light": ("a small contract for the key rules only: write it, add examples at each boundary, call "
              "vectocheck_verify until verified and the gaps in those rules are closed, then show the person "
              "vectocheck_explain. A field report is optional."),
    "full": "the whole definition of done (all six steps), ending with vectocheck_report.",
}


def _hits(text: str, stems: tuple[str, ...]) -> list[str]:
    found = []
    for s in stems:
        if _re.search(r"(?<![a-z0-9])" + _re.escape(s.strip()) + (r"(?![a-z0-9])" if s.endswith(" ") else ""), text):
            found.append(s.strip())
    return found


def triage(change: str, files: list[str] | None = None) -> dict:
    """Decide how much checking a change needs: skip, light or full."""
    text = " ".join([change or ""] + [str(f) for f in (files or [])]).lower()
    text = _re.sub(r"[_./\\-]+", " ", text) + " "
    risks = {k: h for k, (_, stems) in RISKS.items() if (h := _hits(text, stems))}
    logic = _hits(text, LOGIC)
    cosmetic = _hits(text, COSMETIC)
    full = [k for k in FULL_RISKS if k in risks]
    looks_only = bool(cosmetic) and not logic and len(full) == 1 and len(risks) == 1 and len(text.split()) <= 15
    if looks_only:   # "change the checkout button color": the risky word names the thing, not the change
        level = "skip"
        tell = (f"This only changes how something near {RISKS[full[0]][0]} looks, not what it does, so it doesn't "
                "need extra checks.")
    elif full:
        level = "full"
        names = [RISKS[k][0] for k in full]
        names = names if len(names) <= 2 else names[:2] + ["more"]
        tell = f"This touches {_join(names)}, so I'm checking it fully with VectoCheck before building it."
    elif risks or logic or not cosmetic:
        level = "light"
        if risks:
            tell = f"This involves {_join([RISKS[k][0] for k in risks])}, so I'm pinning down its key rules with a quick check."
        elif logic:
            tell = "This has a few rules, so I'm pinning them down with a quick check before building."
        else:
            tell = "I can't tell how risky this is yet, so I'm doing a quick check of its key rules to be safe."
    else:
        level = "skip"
        tell = "This is a small look-and-feel change, so it doesn't need extra checks."
    reasons = [f"{RISKS[k][0]}: {', '.join(h)}" for k, h in risks.items()]
    if logic and level != "full":
        reasons.append("rules or logic: " + ", ".join(logic))
    if level == "skip":
        reasons.append("look-and-feel words: " + ", ".join(cosmetic))
    nxt = {"skip": "build the change. If it grows to touch money, data, messages, logins or outside actions, call "
                   "vectocheck_triage again.",
           "light": "call vectocheck_guide (if you haven't), write a small contract for the key rules, then call "
                    "vectocheck_verify.",
           "full": "call vectocheck_guide with the request as intent, then follow the build playbook to the end."}[level]
    return {"level": level, "tell_person": tell, "reasons": reasons, "needs": LEVEL_NEEDS[level], "next": nxt}


def _join(xs: list[str]) -> str:
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def triage_text(t: dict) -> str:
    why = "\n".join(f"- {r}" for r in t["reasons"]) or "- nothing specific found"
    return with_next(f"Level: {t['level'].upper()}. Tell the person: \"{t['tell_person']}\"\nWhy:\n{why}\n"
                     f"This level needs {t['needs']}", t["next"])
