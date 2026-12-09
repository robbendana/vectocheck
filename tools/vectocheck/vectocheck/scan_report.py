"""The scan report: a shareable page for people who build apps but are not developers.

Written for everyday professionals and business owners coding their own apps with an AI. Plain
words, no code in the main body (file and line references go in a short appendix for the AI), and
at the bottom a ready prompt to paste into any AI coding tool so it fixes everything in the report.

Two files from one source: Markdown (paste anywhere) and a self-contained HTML page (open, print,
send). Standard library only.
"""
from __future__ import annotations

import html
import re

from .scan import KINDS, ORDER

MCP_URL = "https://vectocheck.vercel.app"

WHO = {"game": "your players", "interface": "the people using your screens", "billing code": "your customers",
       "agent": "the people relying on your agent", "project": "your users"}

WHY = {  # kind: (why it matters, in real life; what VectoCheck does)
    "actions": ("Some things your app can do can't be taken back: money moving, messages going out, things being deleted.",
                "It writes down which of these always go ahead and which must ask first, then checks nobody can sneak past."),
    "permissions": ("Who is allowed to do what is the lock on your front door.",
                    "It lists exactly what each kind of person can do and checks nobody gets more than you meant."),
    "calculations": ("Numbers your app works out (prices, scores, damage, totals) are trusted without anyone rechecking them.",
                     "It checks each formula on cases where you know the right answer, and at the edges."),
    "limits": ("Limits and thresholds decide when things start, stop or change.",
               "It checks each one right at the line: one under, exactly on it, one over. That is where mistakes hide."),
    "validation": ("What your app accepts or turns away is its first line of defence against bad or odd input.",
                   "It lists what gets in and what is refused, including strange input, and checks the list."),
    "states": ("Your app moves through stages (a game level, an order, a signup). Getting stuck or skipping one hurts.",
               "It checks which stage can lead to which, and that nothing is a dead end or can be skipped."),
    "controls": ("What a person can click, see or use at a given moment shapes how your app feels and what they can break.",
                 "It checks the exact conditions that turn each thing on or off."),
}
WRONG = {  # kind: real-life failure, {who} filled in
    "actions": "An action happens that {who} never agreed to, and it can't be undone.",
    "permissions": "Someone sees or does something they should not, and {who} find out the hard way.",
    "calculations": "The numbers look fine but are slightly off, so {who} are charged, scored or paid wrongly and nobody notices for weeks.",
    "limits": "Everything works until a case lands exactly on the limit, and then {who} hit a bug you can't easily reproduce.",
    "validation": "Bad input gets in and breaks things later, or good input is refused and {who} give up.",
    "states": "{who} end up somewhere they can't get out of, or skip a step you needed them to take.",
    "controls": "A button is live too early or stuck off, and {who} are confused or can do what they shouldn't.",
}
CODEY = re.compile(r"[=*<>{}\[\]\\|;+/]|\w\(|_\w|\bdef\b|\bvar\b|\bfunc\b|\.\w+\(|,\s*-?\d|\s-\s|\bmax\w*\s+\w+\s*-")


def _cap(t: str) -> str:
    return t[:1].upper() + t[1:]


def plain(text: str) -> str:
    """Words only: drop quotes and brackets; refuse anything that still looks like code."""
    t = re.sub(r"[\"'`(){}\[\]]", "", text or "")
    t = re.sub(r"\s+", " ", t).strip(" .:;,")
    return "" if CODEY.search(t) else t


def item_sentence(kind: str, item: dict) -> str:
    rule = item["rule"]
    if kind == "calculations":
        name = plain(rule.split("=", 1)[0])
        return f"A formula works out {name}." if name and name != "the result" else "A formula works out a number."
    detail = rule.split(":", 1)[-1] if rule.startswith(("stage rule", "on or off")) else rule
    detail = detail.replace("decide what happens to a tool call when", "").strip()
    detail = plain(detail.replace(" = ", " becomes ") if kind == "states" else
                   detail.replace(" = ", " when ") if kind == "controls" else detail)
    if kind == "actions" and rule.endswith("only after the right go-ahead"):
        return f"Your app can {rule.split(' only')[0]} here, and that needs a go-ahead rule."
    if kind == "actions" and rule.startswith("decide what happens"):
        return f"Tool calls are sorted by name: {detail}." if detail else "Tool calls are sorted by name here."
    if rule.startswith("keep the value within"):
        detail = ""
    generic = {"actions": "Something your app can do needs a go-ahead rule.",
               "permissions": "Only some people are let through here.",
               "limits": "A limit decides when something starts or stops.",
               "validation": "Input is checked here.",
               "states": "Your app moves from one stage to another here.",
               "controls": "Something switches on or off here."}[kind]
    if not detail:
        return generic
    return {"actions": f"Your app can act here, and the rule is: {detail}.",
            "permissions": f"Only some people get through: {detail}.",
            "limits": f"A limit applies: {detail}.",
            "validation": f"Input is checked: {detail}.",
            "states": f"A stage change happens: {detail}.",
            "controls": f"Something switches on or off: {detail}."}[kind].replace("..", ".")


def build_prompt(r: dict) -> str:
    ids = [i["id"] for g in r["groups"] for i in g["items"]]
    return (
        f"I ran my project through VectoCheck and saved its report (vectocheck-report.md, attached or in my project). "
        f"Please fix everything in it.\n\n"
        f"1. Connect to the VectoCheck MCP server at {MCP_URL} (add it as a connector or MCP server if you aren't "
        f"already connected to it), then call vectocheck_scan on this project to get the same findings.\n"
        f"2. Go through the areas in the report ({', '.join(ids)}). Where I marked an assumption as No, use my "
        f"correction, not your guess. If I left one blank, ask me in plain words before you build on it. Never answer for me.\n"
        f"3. Write one verified contract for the rules I confirmed, and keep going with VectoCheck's tools (verify, "
        f"harden, confirm, export tests and the drift guard) until it says everything is verified and complete, and "
        f"the exported tests pass against my real code. Fix my code, never the tests.\n"
        f"4. Don't stop until VectoCheck's checks (the referee) are all satisfied. Then tell me in plain words what you "
        f"changed and what could still go wrong.")


def markdown(r: dict) -> str:
    who = WHO.get(r["label"], WHO["project"])
    label = r["label"]
    out = [f"# What VectoCheck can protect in your {label}", ""]
    if not r["groups"]:
        out += [r["tell_person"], "", "Nothing needs fixing here. Run this again when your app gains rules "
                "(prices, limits, who can do what, stages).", ""]
        return "\n".join(out)
    n = r["found"]
    if r["share_percent"]:
        out += [f"**VectoCheck can protect about {r['share_percent']}% of your {label}'s code.** That is the part that "
                f"makes decisions: {n} rule{'s' if n != 1 else ''} in {len(r['groups'])} "
                f"area{'s' if len(r['groups']) != 1 else ''}. The rest of your app is yours to build as you like.", "",
                "*How the percentage works: we count the lines of your code and the lines that make a decision, "
                "plus the few lines each decision controls, and divide.*", ""]
    else:
        out += [f"**Here is what VectoCheck can help with in your {label}**, from your description: {n} "
                f"rule{'s' if n != 1 else ''} in {len(r['groups'])} area{'s' if len(r['groups']) != 1 else ''}.", ""]
    out += ["## How to use this page", "",
            "1. Read each area. Under **Are these right?**, tick Yes or No for each line and write a correction for any No.",
            "2. Skim **What could go wrong** and decide if you want it fixed.",
            "3. Copy the box at the bottom into your AI coding tool. It does the rest.", ""]
    for g in r["groups"]:
        kind = g["kind"]
        why, does = WHY[kind]
        out += [f"## {KINDS[kind][0]}", "", f"**Why it matters:** {why}", "", f"**How VectoCheck helps:** {does}", "",
                "**Are these right?**", ""]
        seen = set()
        for it in g["items"]:
            sentence = item_sentence(kind, it)
            if sentence in seen:
                continue
            seen.add(sentence)
            out.append(f"- [ ] Yes  [ ] No   {sentence} (reference: {it['id']})")
        if g["more"]:
            out.append(f"- ...and {g['more']} more like these, which VectoCheck will go through after these.")
        out += ["", f"**What could go wrong:** {_cap(WRONG[kind].format(who=who))}", "",
                "**Is this what you want fixed?**  [ ] Yes  [ ] No", ""]
    out += ["## Paste this into your AI", "",
            "Works in Claude Code, Cursor, Antigravity, ChatGPT and other AI coding tools.", "", "```", build_prompt(r), "```", "",
            "## Appendix for your AI (you can ignore this)", ""]
    for g in r["groups"]:
        for it in g["items"]:
            out.append(f"- {it['id']} [{g['kind']}] {it['where']}: {it['snippet']}  -> {it['rule']}")
    out.append("")
    return "\n".join(out)


STYLE = """:root{--bg:#fff;--fg:#1b1f24;--muted:#5b6672;--card:#f5f7fa;--line:#dde3ea;--accent:#2457d6}
@media (prefers-color-scheme:dark){:root{--bg:#14171b;--fg:#e8ecf1;--muted:#9aa6b2;--card:#1d2228;--line:#2d343c;--accent:#7aa2ff}}
body{margin:0;background:var(--bg);color:var(--fg);font:17px/1.55 system-ui,sans-serif}
main{max-width:46rem;margin:0 auto;padding:2rem 16px 4rem}h1{font-size:1.8rem}h2{margin-top:2.2rem;font-size:1.3rem}
.lead{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem 1.2rem}.muted{color:var(--muted);font-size:.9rem}
.area{border:1px solid var(--line);border-radius:12px;padding:0 1.2rem 1rem;margin:1.4rem 0}ul.check{list-style:none;padding:0}
ul.check li{padding:.45rem 0;border-bottom:1px solid var(--line)}pre{white-space:pre-wrap;background:var(--card);border:1px solid var(--line);
border-radius:12px;padding:1rem;font:15px/1.5 ui-monospace,monospace}button{background:var(--accent);color:#fff;border:0;border-radius:8px;
padding:.6rem 1rem;font:inherit;cursor:pointer}details{margin-top:2rem}@media print{button{display:none}}"""


def page(r: dict) -> str:
    e = html.escape
    label = r["label"]
    who = WHO.get(label, WHO["project"])
    body = [f"<h1>What VectoCheck can protect in your {e(label)}</h1>"]
    if not r["groups"]:
        body.append(f"<p class='lead'>{e(r['tell_person'])}</p>")
    else:
        n = r["found"]
        if r["share_percent"]:
            body.append(f"<p class='lead'><strong>VectoCheck can protect about {r['share_percent']}% of your {e(label)}'s code.</strong> "
                        f"That is the part that makes decisions: {n} rule{'s' if n != 1 else ''} in {len(r['groups'])} "
                        f"area{'s' if len(r['groups']) != 1 else ''}. The rest of your app is yours to build as you like.</p>"
                        "<p class='muted'>How the percentage works: we count the lines of your code and the lines that make a decision, "
                        "plus the few lines each decision controls, and divide.</p>")
        else:
            body.append(f"<p class='lead'><strong>Here is what VectoCheck can help with in your {e(label)}</strong>, from your description: "
                        f"{n} rule{'s' if n != 1 else ''}.</p>")
        body.append("<h2>How to use this page</h2><ol><li>Read each area. Under <em>Are these right?</em>, tick Yes or No and "
                    "write a correction for any No.</li><li>Skim <em>What could go wrong</em> and decide you want it fixed.</li>"
                    "<li>Copy the box at the bottom into your AI coding tool. It does the rest.</li></ol>")
        for g in r["groups"]:
            kind = g["kind"]
            why, does = WHY[kind]
            seen_sent: set[str] = set()
            li_parts = []
            for it in g["items"]:
                sent = item_sentence(kind, it)
                if sent in seen_sent:
                    continue
                seen_sent.add(sent)
                li_parts.append(
                    f"<li><label><input type='checkbox'> Yes</label> <label><input type='checkbox'> No</label> &nbsp;{e(sent)}"
                    f" <span class='muted'>({e(it['id'])})</span></li>")
            lis = "".join(li_parts)
            more = f"<p class='muted'>...and {g['more']} more like these, which VectoCheck will go through after these.</p>" if g["more"] else ""
            body.append(f"<section class='area'><h2>{e(KINDS[kind][0])}</h2><p><strong>Why it matters:</strong> {e(why)}</p>"
                        f"<p><strong>How VectoCheck helps:</strong> {e(does)}</p><p><strong>Are these right?</strong></p>"
                        f"<ul class='check'>{lis}</ul>{more}<p><strong>What could go wrong:</strong> {e(_cap(WRONG[kind].format(who=who)))}</p>"
                        f"<p><strong>Is this what you want fixed?</strong> <label><input type='checkbox'> Yes</label> "
                        f"<label><input type='checkbox'> No</label></p></section>")
        prompt = build_prompt(r)
        body.append("<h2>Paste this into your AI</h2><p class='muted'>Works in Claude Code, Cursor, Antigravity, ChatGPT and other "
                    f"AI coding tools.</p><pre id='p'>{e(prompt)}</pre><button onclick=\"navigator.clipboard.writeText("
                    "document.getElementById('p').innerText)\">Copy</button>")
        app = "".join(f"<li>{e(it['id'])} [{e(g['kind'])}] {e(it['where'])}: {e(it['snippet'])} &rarr; {e(it['rule'])}</li>"
                      for g in r["groups"] for it in g["items"])
        body.append(f"<details><summary>Appendix for your AI (you can ignore this)</summary><ul class='muted'>{app}</ul></details>")
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>VectoCheck report</title><style>{STYLE}</style></head><body><main>{''.join(body)}</main></body></html>")


def report(r: dict) -> dict:
    return {"filename": "vectocheck-report", "markdown": markdown(r), "html": page(r)}
