"""Point anything at VectoCheck: find the rule-shaped part of a codebase.

A person (or their AI) brings a game, a UI, a SaaS, an agent. They should not have to know whether
VectoCheck suits it. `scan` reads the code, or the AI's description of it, and picks out only the
parts VectoCheck is good at: limits, calculations, checks on input, who-can-do-what, stages and
transitions, things that switch on or off, and actions that need a go-ahead. Everything else is
quietly left alone. The answer is positive: what it can protect, how, what it assumed, and what
could go wrong, as the same decisions vectocheck_confirm asks (moment, what you see, A or B, impact).

It is a fast, deterministic, language-neutral line scan (standard library, no model). It proposes;
the AI and the person decide. Nothing here is specific to one kind of project: the same patterns
run on game scripts, UI code, billing code and agent tool code.

How the share is computed (shown to the person with it):
  code lines  = lines that are not blank, comments, imports or lone brackets.
  rule lines  = lines that state a rule, plus up to 3 lines of the branch each one guards.
  share       = rule lines / code lines, rounded to a whole number (at least 1% when anything is found).
"""
from __future__ import annotations

import re
from typing import Any

MAX_FILES = 60
MAX_LINES = 30_000          # per file
MAX_LINE = 400              # longer lines (minified code, data) are skipped
SHOW_PER_KIND = 5
SHOW_TOTAL = 12
BODY_LINES = 3

# kind: (title, how it helps, what could go wrong)
KINDS = {
    "actions": ("Actions that need a go-ahead",
                "VectoCheck makes the rule explicit (which of these always go ahead, which ask first) and checks "
                "that nothing slips through by another name.",
                "an action that can't be undone happens without anyone being asked"),
    "permissions": ("Who can do what",
                    "VectoCheck pins down each role's powers and checks that no role gets more than intended.",
                    "someone sees or does something their role should not allow"),
    "calculations": ("Numbers worked out by a formula",
                     "VectoCheck checks the formula on the cases you know the answer to, and at the edges.",
                     "the numbers are quietly off (nothing crashes, results are just wrong)"),
    "limits": ("Limits, caps and thresholds",
               "VectoCheck checks each limit exactly at the line: one under, exactly on it, one over.",
               "it breaks at exactly the limit, one off in the wrong direction"),
    "validation": ("Checks on what comes in",
                   "VectoCheck lists what is accepted and what is turned away, including odd input.",
                   "bad input gets through, or good input is turned away"),
    "states": ("Stages and transitions",
               "VectoCheck checks which stage can lead to which, and that no stage is a dead end or skipped.",
               "it ends up in a stage it should never reach, or can't leave one"),
    "controls": ("When things switch on or off",
                 "VectoCheck checks the exact conditions that enable, disable, show or hide each thing.",
                 "something is clickable or visible when it should not be (or the reverse)"),
}
ORDER = tuple(KINDS)        # riskiest first

NUM = r"-?\d+(?:\.\d+)?"
CONST = r"[A-Z][A-Z0-9_]{2,}"
COND = re.compile(r"\b(?:if|elif|else\s+if|while|unless|guard|assert|require|until|when)\b|\?[^:?]+:|\bcase\b.*\bwhen\b")
CMP = re.compile(rf"([A-Za-z_][\w.\[\]()]*)\s*(<=|>=|===|==|!==|!=|<|>)\s*({NUM}|{CONST})(?![\w.])")
CONSTDEF = re.compile(rf"^\s*(?:(?:public|private|static|const|final|readonly|let|var|export|@export|@onready)\s+)*"
                      rf"(?:[\w<>\[\]]+\s+)?([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?[:=]\s*({NUM})\s*;?\s*$")
LIMIT_NAME = re.compile(r"(?i)max|min|limit|cap(?![a-z])|cooldown|threshold|capacity|rate|fee|tax|timeout|retr|cost|price|"
                        r"budget|quota|size|length|count|level|goal|target|interval|delay")
BOOLDEF = re.compile(r"^\s*(?:const|let|var|final)?\s*\w*(?:Ok|Valid|Allowed|Enabled|Disabled|Can[A-Z]\w*|can_\w+|is_\w+|"
                     r"is[A-Z]\w*|has_\w+|should\w*)\s*(?::=|=)\s*[^=]")
TOOLGUARD = re.compile(r"(?i)\b(?:tool|tool_?name|name|command|cmd|action|method|endpoint)\b.*(?:startswith|endswith|==|\bin\b|match)"
                       r".*[\"'](?:\w*_)?(?:get|list|read|delete|remove|drop|send|write|create|update|run|exec\w*|pay\w*|charge|refund)\w*[\"']")
CLAMP = re.compile(rf"\b(clamp\w*|min|max|Math\.min|Math\.max|Mathf\.Clamp\w*|FMath::Clamp|clampi|clampf)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)")
ARITH = re.compile(r"[\w)\]]\s*(?<![*/])[*/%](?![*/=])\s*[\w(]")
SUM_ = re.compile(r"[A-Za-z_][\w.\]]*\s*[+-]\s*[A-Za-z_(][\w.]*")
ASSIGN = re.compile(r"^\s*(?:(?:let|var|const|auto|int|float|double|long|decimal|number|local)\s+)?"
                    r"([A-Za-z_][\w.\[\]]*)\s*(?::=|\+=|-=|\*=|/=|=(?!=))\s*(.+?);?\s*$")
RETURN = re.compile(r"^\s*(?:return|=>)\s*(.+?);?\s*$")
MONEY_OR_STATS = re.compile(r"(?i)damage|heal|health|\bhp\b|mana|armou?r|crit|dps|xp|exp\b|level|score|gold|coin|price|cost|"
                            r"total|tax|fee|discount|refund|balance|amount|tip|rate|percent|interest|subtotal|shipping|"
                            r"cooldown|speed|loot|drop|stock|quantity|qty|salary|payout|commission|inventory|capacity|quota|slot")
FRAME_MATH = re.compile(r"(?i)\bvelocity\b|\bdelta\b|\bdt\b|lerp|slerp|vector|vec[234]|transform|position|rotation|quaternion|"
                        r"\bcolor|\brgb|\bpx\b|\brem\b|matrix|\bpi\b|radian|sin\(|cos\(|sqrt|\.x\b|\.y\b|\.z\b")
VALID = re.compile(r"(?i)\b(?:is_?empty|is_?blank|isdigit|isnumeric|isalpha|isNaN|isInteger|isFinite|fullmatch|regex|"
                   r"startswith|endswith|startsWith|endsWith|maxLength|minLength|required|valid\w*|invalid\w*|"
                   r"len\s*\(|\.length|\.size\s*\(|\.count\b|\.test\s*\(|\.match\s*\(|re\.(?:match|search)|\"@\"|'@')")
PERM = re.compile(r"(?i)\b(?:roles?|is_?admin|is_?owner|is_?staff|is_?moderator|permissions?|can_\w+|can[A-Z]\w*|has_?role|"
                  r"authori[sz]\w*|allowed|forbidden|unauthori[sz]ed|scopes?|acl|rbac|privilege\w*|isTeacher|is_?member)\b")
STATE = re.compile(r"(?i)\b(?:state|status|phase|mode|stage|step|turn|screen|scene)\w*\s*(?:===|==|!==|!=|:=|=(?!=))|"
                   r"\bswitch\s*\(\s*\w*(?:state|status|phase|mode|stage)|\bmatch\s+\w*(?:state|status|phase|mode|stage)|"
                   r"\.transition\w*\s*\(|\b(?:enum|State|States|Status|Phase)\b[.:{ ]|game_?over|victory|defeat|respawn|"
                   r"level_?up|\bwin\b|\blose\b|\bwon\b|\blost\b|\bunlock\w*")
CONTROL = re.compile(r"(?i)\bdisabled\b|\benabled?\b|set_?enabled|is_?enabled|set_?disabled|\bvisible\b|\bhidden\b|"
                     r"v-if|v-show|ng-if|\*ngIf|can_?submit|can_?(?:save|edit|continue|proceed)|\.show\s*\(|\.hide\s*\(|"
                     r"set_?visible|\&\&\s*<")
ACTION = re.compile(r"(?<![\w.])((?:\w+\.)*)(delete|remove|drop|destroy|purge|wipe|truncate|send|email|notify|post|publish|"
                    r"charge|refund|pay|transfer|purchase|buy|sell|withdraw|deposit|invite|deploy|execute|exec|call_?tool|"
                    r"invoke|run_?tool|ban|kick|grant|revoke|spend)(\w*)\s*\(", re.I)
ACTION_LOOSE = {"remove", "drop", "post", "buy", "sell", "spend", "notify", "exec", "execute", "invite"}
SKIP_LINE = re.compile(r"^\s*(?:#(?!\[)|//|/\*|\*|--|import\b|from\b\S+\s+import|using\b|package\b|#include|#pragma|require\s*\(|"
                       r"@\w+\s*$|[\]\)\}\{;,]+\s*$|\"\"\"|''')")
LOOPISH = re.compile(r"^\s*(?:for|foreach|while)\b.*(?:\bin\b|;)|\b(?:i|j|k|idx|index)\s*(?:<|<=)\s*\w+")
OPWORDS = {"<": ("is less than", False), "<=": ("is at most", True), ">": ("is more than", False),
           ">=": ("is at least", True), "==": ("is exactly", True), "===": ("is exactly", True),
           "!=": ("is not", False), "!==": ("is not", False)}

LABELS = (
    ("game", re.compile(r"(?i)\b(?:godot|unity|unreal|UObject|MonoBehaviour|extends\s+(?:Node|Control|CharacterBody)\w*|"
                        r"player|enemy|enemies|damage|inventory|health|\bhp\b|mana|loot|spawn|cooldown|quest|level_?up)\b")),
    ("interface", re.compile(r"(?i)\b(?:useState|useEffect|onClick|onChange|render|component|props|disabled|v-if|"
                             r"button|form|modal|dropdown|checkbox|textarea|<div|<button)\b")),
    ("billing code", re.compile(r"(?i)\b(?:invoice|stripe|payment|checkout|refund|subscription|ledger|billing|price|tax)\b")),
    ("agent", re.compile(r"(?i)\b(?:tool_?call|call_?tool|mcp|agent|tools?\b|llm|prompt)\b")),
)
LABEL_EXT = {"game": (".gd", ".cs", ".uasset", ".tscn", ".lua"), "interface": (".tsx", ".jsx", ".vue", ".svelte", ".html")}


# ------------------------------------------------------------------ helpers
def humanize(s: str) -> str:
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", s)
    s = s.replace("_", " ").replace("self.", "").replace("this.", "").replace("->", " ").replace(".", " ")
    s = re.sub(r"\(\s*\)", "", s)
    return re.sub(r"\s+", " ", s).strip().lower()


def readable(expr: str) -> str:
    expr = re.sub(r"^\s*(?:const|let|var|auto|final|local|int|float)\s+", "", expr)
    expr = re.sub(r"\.?\b(?:starts|ends)_?with\s*\(", lambda m: " starts with " if "start" in m.group(0).lower() else " ends with ", expr, flags=re.I)
    e = expr.replace("&&", " and ").replace("||", " or ").replace("===", " is ").replace("==", " is ")
    for sym, w in (("!==", " is not "), ("!=", " is not "), (">=", " is at least "), ("<=", " is at most "),
                   (">", " is more than "), ("<", " is less than ")):
        e = e.replace(sym, w)
    e = re.sub(r"(?<![\w)])!\s*(?=\w)", "not ", e)
    return humanize(e)[:120]


def _cond_text(line: str) -> str:
    m = re.search(r"\b(?:if|elif|else\s+if|while|unless|guard|assert|require|until|when)\b\s*\(?(.*?)\)?\s*(?::|\{|\bthen\b|$)", line)
    return (m.group(1) if m and m.group(1).strip() else line).strip()


def _snippet(line: str) -> str:
    s = re.sub(r"\s+", " ", line.strip())
    return s if len(s) <= 110 else s[:107] + "..."


def _follow(lines: list[str], i: int) -> str:
    """What the guarded branch does: the next code line, in the person's words."""
    for j in range(i + 1, min(i + 4, len(lines))):
        s = lines[j].strip()
        if s and not SKIP_LINE.match(lines[j]) and s not in ("{", "}"):
            return readable(s.rstrip(";{}"))[:80]
    return ""


def _is_code(line: str) -> bool:
    return bool(line.strip()) and not SKIP_LINE.match(line) and len(line) <= MAX_LINE


# ------------------------------------------------------------------ one line
def _classify(lines: list[str], i: int, label: str) -> list[dict]:
    """Rule-shaped findings on line i (usually zero or one). Pure line patterns, no project vocabulary."""
    line = lines[i]
    if not _is_code(line) or LOOPISH.search(line):
        return []
    cond = bool(COND.search(line)) or bool(re.search(r"\breturn\b.*(?:<=|>=|===?|!==?|<|>|&&|\|\|)", line))
    cond = cond or bool(BOOLDEF.match(line))
    out: list[dict] = []

    def add(kind: str, rule: str, moment: str, you_see: str, choices: list[str], impact: str, score: int = 0) -> None:
        hint = 2 if MONEY_OR_STATS.search(line) else 0
        out.append({"kind": kind, "rule": rule, "moment": moment, "you_see": you_see, "choices": choices,
                    "impact": impact, "score": score + hint})

    m_act = ACTION.search(line)
    if m_act and not (m_act.group(1) and m_act.group(2).lower() in ACTION_LOOSE and not re.search(
            r"(?i)user|account|file|record|order|db|database|table|customer|session|player|message|mail|email|payment|invoice", m_act.group(1) + line)):
        verb = humanize(m_act.group(2) + m_act.group(3))
        add("actions", f"{verb} only after the right go-ahead",
            f"In your {label}, the code can {verb}.",
            "Once it happens it may not be undoable, or someone else sees it.",
            ["It should just happen", "It should ask first (or never happen without a go-ahead)"],
            "This is the one place a mistake costs the most, so it gets its own rule.", 4)
    if cond and TOOLGUARD.search(line):
        c = readable(_cond_text(line))
        add("actions", f"decide what happens to a tool call when {c}",
            f"In your {label}, a tool call is sorted by its name: {c}.",
            "Some calls go straight through; others are held, refused or sent for a go-ahead.",
            ["Yes, that sorting is right", "No, some of these should be treated differently (tell me which)"],
            "A call that slips into the wrong group (a send that looks like a read) skips the go-ahead.", 5)
    is_can_fn = bool(re.match(r"\s*(?:def|fn|func|function|public|private)\b.*\bcan_?\w+", line))
    if is_can_fn:
        c = readable(_follow(lines, i).replace("return ", ""))
        fn_name = humanize(re.search(r"can_?\w+", line).group(0))
        add("controls", f"{fn_name} only when {c}",
            f"In your {label}, this is allowed only when {c}.",
            "Until that is true, it is switched off.",
            ["Yes, that's exactly when", "No, it should be allowed at a different moment"],
            "Off-by-one moments (a cooldown that ends a beat early or late) are the classic bug here.", 2)
    elif cond and PERM.search(line) and not out:
        c = readable(_cond_text(line))
        add("permissions", f"allowed only when {c}",
            f"In your {label}, someone is allowed through only when {c}.",
            "Anyone else is turned away.",
            ["Yes, that's who should get through", "No, a different group should (tell me which)"],
            "Getting this wrong shows people things, or lets them do things, they should not.", 3)
    if CONTROL.search(line) and (cond or "=" in line or "{" in line or "&&" in line):
        jx = re.search(r"disabled=\{([^}]*)\}", line) or re.search(r"\{\s*([^{}<]*?)\s*&&\s*<", line)
        c = readable(jx.group(1) if jx else (_cond_text(line) if cond else line.strip().rstrip(";")))
        add("controls", f"on or off depending on: {c}",
            f"On screen, something switches on or off by this rule: {c}.",
            "Until that is true, people will not be able to use it (or will not see it).",
            ["Yes, that's when it should switch", "No, it should switch at a different moment"],
            "People notice immediately when a button is live too early or stuck off.", 1)
    cm = CMP.search(line) if cond else None
    sized = bool(cm and re.search(r"(?i)len\(|\.length|\.size|\.count", cm.group(1)) and (re.fullmatch(CONST, cm.group(3)) or abs(float(cm.group(3))) > 1)) if cm else False
    if cm and (sized or not re.search(r"(?i)len\(|\.length|\.size|\.count", cm.group(1))) and not VALID.search(line.split(cm.group(0))[0] or ""):
        lhs, op, rhs = humanize(cm.group(1)), cm.group(2), cm.group(3)
        word, inclusive = OPWORDS[op]
        edge = "counts" if inclusive else "does not count"
        follow = _follow(lines, i)
        add("limits", f"{lhs} {word} {humanize(rhs)}",
            f"In your {label}, the rule applies when {lhs} {word} {humanize(rhs)}"
            + (f", and then: {follow}." if follow else "."),
            f"Exactly {humanize(rhs)} {edge}.",
            ["Yes, that's the rule, including the exact edge", f"No, exactly {humanize(rhs)} should be treated the other way"],
            "Rules like this go wrong at the exact edge, so every limit is checked one under, on it, and one over.", 4 if sized else 3)
    elif (cm2 := CONSTDEF.match(line)) and LIMIT_NAME.search(cm2.group(1)):
        add("limits", f"{humanize(cm2.group(1))} is {cm2.group(2)}",
            f"In your {label}, {humanize(cm2.group(1))} is set to {cm2.group(2)}.",
            "Everything that depends on it follows this number.",
            [f"Yes, {cm2.group(2)} is right", "No, it should be a different number (tell me which)"],
            "A wrong limit silently changes everything built on it.", 2)
    elif (cl := CLAMP.search(line)) and re.search(r"\d", cl.group(2)):
        add("limits", f"keep the value within the limit in: {_snippet(cl.group(0))}",
            f"In your {label}, a value is kept within bounds: {readable(cl.group(0))}.",
            "It stops at the bound and never goes past it.",
            ["Yes, those are the bounds", "No, the bounds should be different (tell me)"],
            "Bounds go wrong at exactly the bound, so both ends are checked.", 3)
    if cond and VALID.search(line) and not out:
        c = readable(_cond_text(line))
        add("validation", f"turn away input when {c}",
            f"In your {label}, input is checked: {c}.",
            "Input that fails is turned away or fixed.",
            ["Yes, that's what should be accepted or refused", "No, something else should be accepted or refused"],
            "Odd input (empty, huge, strange characters) is where checks leak.", 2)
    if STATE.search(line) and (cond or "=" in line or "switch" in line or "match" in line) and not any(
            o["kind"] in ("permissions", "controls") for o in out):
        c = readable(_cond_text(line) if cond else line.strip().rstrip(";"))
        add("states", f"stage rule: {c}",
            f"In your {label}, it moves between stages by this rule: {c}.",
            "From one stage you can only go on to certain others.",
            ["Yes, that move is allowed exactly like this", "No, a different move (or none) should be allowed"],
            "A stage that can be skipped or can't be left is a bug that is hard to spot by playing.", 2)
    if not out and not FRAME_MATH.search(line):
        am = ASSIGN.match(line)
        rm = None if am else RETURN.match(line)
        lhs, rhs = (humanize(am.group(1)), am.group(2)) if am else ("the result", rm.group(1) if rm else "")
        if rhs and not re.search(r"[\"'`]", rhs):
            hinted = bool(MONEY_OR_STATS.search(line))
            if ARITH.search(rhs) or (hinted and SUM_.search(rhs)):
                if not re.search(r"\b(?:i|j|k)\s*[+-]", rhs) and not re.fullmatch(r"\s*[\w.]+\s*[+-]=\s*1\s*", line):
                    add("calculations", f"{lhs} = {readable(rhs)}",
                        f"In your {label}, {lhs} is worked out as: {readable(rhs)}.",
                        "Pick one case where you know the right answer and see if this gives it.",
                        ["Yes, that's the formula", "No, it should be worked out differently (tell me how)"],
                        "A wrong formula is silent: nothing crashes, the numbers are just off.", 3 if hinted else 0)
    return out[:1] if out else []


# ------------------------------------------------------------------ prose (the AI's description of the code)
PROSE = (
    ("actions", re.compile(r"(?i)\b(?:delete|remove all|send|email|charge|refund|pay out|transfer|publish|deploy|post to|call the tool|run the tool)\w*")),
    ("permissions", re.compile(r"(?i)\bonly (?:admins?|owners?|\w+s) can\b|\bcan only\b|\brole\w*\b|\bpermission\w*|\bnot allowed\b|\bwho can\b")),
    ("limits", re.compile(r"(?i)\bat most\b|\bat least\b|\bno more than\b|\bno less than\b|\bup to \d|\bcannot exceed\b|\bmax(?:imum)?\b|\bmin(?:imum)?\b|\blimit\w*|\bcap(?:ped)?\b|\bcooldown\b|\bevery \d+")),
    ("validation", re.compile(r"(?i)\bmust (?:be|have|not)\b|\brequired\b|\binvalid\b|\bvalidat\w+|\bnot (?:be )?empty\b|\bonly allow\w*")),
    ("controls", re.compile(r"(?i)\bbutton\b|\bdisabled?\b|\benabled?\b|\bgreyed\b|\bhidden\b|\bvisible\b|\bshown?\b")),
    ("states", re.compile(r"(?i)\bstate\b|\bstatus\b|\bstage\b|\bphase\b|\bbecomes?\b|\bmoves? to\b|\btransition\w*|\bunlock\w*|\bwin\b|\blose\b|\bgame (?:is )?over\b|\blevel[- ]?up\b|\brespawn\w*")),
    ("calculations", re.compile(r"(?i)\bpercent\b|%|\btimes\b|\bmultipl\w+|\bdivid\w+|\bsplit\b|\bdiscount\b|\btax\b|\bfee\b|\btotal\b|\bdamage\b|\bheal(?:s|ed|ing)?\b|\bformula\b|\bscore\b")),)


def _prose(text: str, label: str) -> list[tuple[int, dict]]:
    out = []
    parts = [(n, p.strip()) for n, raw in enumerate(text.splitlines(), 1) for p in re.split(r"(?<=[.!?;])\s+", raw) if p.strip()]
    for n, sentence in parts:
        for kind, pat in PROSE:
            if pat.search(sentence):
                s = sentence.rstrip(".!? ")
                out.append((n, {"kind": kind, "rule": s[:140], "snippet": s[:110], "moment": f"In your {label}: {s[:140]}.",
                                "you_see": "That is how I read it from your description.",
                                "choices": ["Yes, that's right", "No, here is what actually happens"],
                                "impact": KINDS[kind][2][:1].upper() + KINDS[kind][2][1:] + " if this is read wrong.",
                                "score": 1 + (2 if MONEY_OR_STATS.search(sentence) else 0)}))
                break
    return out


# ------------------------------------------------------------------ the whole scan
def guess_label(paths: list[str], text: str) -> str:
    score = {name: len(pat.findall(text)) for name, pat in LABELS}
    for name, exts in LABEL_EXT.items():
        score[name] += 3 * sum(p.lower().endswith(exts) for p in paths)
    best = max(score, key=lambda k: score[k])
    return best if score[best] >= 3 else "project"


def scan(files: list[dict] | None = None, description: str = "") -> dict:
    """files: [{"path": str, "text": str}]. description: the AI's own account of the code (used with or without files)."""
    files = files or []
    if len(files) > MAX_FILES:
        files = files[:MAX_FILES]
    corpus = "\n".join(f["text"] for f in files) + "\n" + description
    label = guess_label([f["path"] for f in files], corpus)
    findings: list[dict] = []
    code_lines = rule_lines = 0
    for f in files:
        lines = f["text"].splitlines()[:MAX_LINES]
        marked: set[int] = set()
        for i, line in enumerate(lines):
            if _is_code(line):
                code_lines += 1
            for fnd in _classify(lines, i, label):
                fnd.update(where=f"{f['path']}:{i + 1}", snippet=_snippet(line))
                findings.append(fnd)
                marked.add(i)
                indent = len(line) - len(line.lstrip())
                shown = 0
                for j in range(i + 1, len(lines)):
                    if shown >= BODY_LINES or not _is_code(lines[j]) and lines[j].strip():
                        break
                    if lines[j].strip() and len(lines[j]) - len(lines[j].lstrip()) > indent and _is_code(lines[j]):
                        marked.add(j)
                        shown += 1
                    elif lines[j].strip():
                        break
        rule_lines += len(marked)
    for n, fnd in _prose(description, label):
        fnd.update(where=f"description:{n}")
        findings.append(fnd)
    # dedupe the same rule stated twice, then rank
    seen, uniq = set(), []
    for fnd in findings:
        key = (fnd["kind"], fnd["rule"])
        if key not in seen:
            seen.add(key)
            uniq.append(fnd)
    uniq.sort(key=lambda x: (-x["score"], ORDER.index(x["kind"])))
    groups, shown, per_kind = [], 0, {}
    for fnd in uniq:
        k = fnd["kind"]
        if per_kind.get(k, 0) < SHOW_PER_KIND and shown < SHOW_TOTAL:
            per_kind[k] = per_kind.get(k, 0) + 1
            shown += 1
            fnd["id"] = f"scan-{k[:3]}{per_kind[k]}"
    for k in ORDER:
        items = [x for x in uniq if x["kind"] == k]
        got = [x for x in items if "id" in x]
        if got:
            title, helps, wrong = KINDS[k]
            groups.append({"kind": k, "title": title, "how_it_helps": helps, "what_could_go_wrong": wrong,
                           "found": len(items), "more": len(items) - len(got),
                           "items": [{key: x[key] for key in ("id", "where", "snippet", "rule", "moment", "you_see", "choices", "impact")}
                                     for x in got]})
    n = len(uniq)
    share = 0
    if n and code_lines:
        share = max(1, round(100 * rule_lines / code_lines))
    return _answer(label, groups, n, share, code_lines, rule_lines, bool(files))


def _answer(label: str, groups: list[dict], n: int, share: int, code_lines: int, rule_lines: int, has_code: bool) -> dict:
    how = ("rule lines / code lines. Code lines exclude blanks, comments, imports and lone brackets; rule lines are the "
           "lines that state a rule plus up to 3 lines of the branch each one guards.")
    if not groups:
        tell = (f"I read through your {label} and found nothing yet that needs VectoCheck's checking, so I'll stay out of "
                "the way. When you add rules (limits, prices, who can do what, stages), point me at it again.")
        return {"label": label, "level": "none", "found": 0, "share_percent": 0, "share_how": how, "tell_person": tell,
                "groups": [], "intent_draft": "", "next": "carry on building. Call vectocheck_scan again when the code gains rules."}
    kinds = [g["kind"] for g in groups]
    level = "full" if any(k in kinds for k in ("actions", "permissions")) or any(
        MONEY_OR_STATS.search(i["snippet"]) for g in groups for i in g["items"] if g["kind"] == "calculations") else "light"
    names = [g["title"].lower() for g in groups[:3]]
    cover = ""
    if has_code and share:
        cover = (f"VectoCheck can protect about {share}% of your {label}'s code ({rule_lines} of {code_lines} lines): "
                 "the lines that decide things. ")
    tell = (f"Here's what I found VectoCheck can help with in your {label}. {cover}"
            f"It covers {n} rule{'s' if n != 1 else ''}, in {len(groups)} area{'s' if len(groups) != 1 else ''}: "
            + ", ".join(names) + ("..." if len(groups) > 3 else ".") + " Below, what each area gets, what I assumed, and what could go wrong.")
    intent = "; ".join(i["rule"] for g in groups for i in g["items"])[:1500]
    return {"label": label, "level": level, "found": n, "share_percent": share, "share_how": how, "tell_person": tell,
            "groups": groups, "intent_draft": intent,
            "next": ("tell the person `tell_person`, then for each area give how_it_helps and ask its items, riskiest area first, "
                     "at most five at a time, each as its moment, what they will see and a choice between A and B (never answer "
                     "for them). Keep the rules they confirm, fix your reading of the ones they correct. Then call "
                     "vectocheck_triage with those kept rules, vectocheck_guide with intent_draft (edited), and follow the "
                     "build playbook from step 2: write one verified contract for the kept rules, verify, harden, confirm, "
                     "export tests and the drift guard, fix the code until the contract's referee passes, then vectocheck_report. If the "
                     "person wants something to keep or share, call vectocheck_scan again with report: true.")}


def scan_text(r: dict) -> str:
    from .workflow import with_next
    out = [r["tell_person"]]
    if r["found"]:
        out.append(f"(How the share is computed: {r['share_how']})")
    for g in r["groups"]:
        out.append(f"\n## {g['title']}  ({g['found']} found)\nHow VectoCheck helps: {g['how_it_helps']}\n"
                   f"What could go wrong: {g['what_could_go_wrong']}.")
        for it in g["items"]:
            out.append(f"- [{it['id']}] {it['where']}: {it['moment']} {it['you_see']} "
                       f"A) {it['choices'][0]}  B) {it['choices'][1]}  Why it matters: {it['impact']}\n  code: {it['snippet']}")
        if g["more"]:
            out.append(f"- ...and {g['more']} more like these, for after these are settled.")
    return with_next("\n".join(out), r["next"])


# ------------------------------------------------------------------ reading a folder (local plugin and CLI)
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", ".next", "Library", "Temp",
             "obj", "bin", ".godot", ".import", "Binaries", "Intermediate", "Saved", "DerivedDataCache", "vendor", "tests", "test"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".gd", ".cs", ".cpp", ".cc", ".h", ".hpp", ".c", ".java",
            ".kt", ".swift", ".go", ".rs", ".rb", ".php", ".lua", ".dart", ".html"}
MAX_BYTES = 400_000


def read_folder(root: Any) -> list[dict]:
    """Code files under a folder (or one file), smallest-first within the byte budget; junk folders skipped."""
    from pathlib import Path
    p = Path(root)
    candidates: list[tuple[int, str, Path]] = []
    try:
        if p.is_file():
            candidates.append((p.stat().st_size, p.name, p))
        else:
            for q in p.rglob("*"):
                try:
                    rel = q.relative_to(p)
                    if any(part in SKIP_DIRS or part.startswith(".") for part in rel.parts[:-1]):
                        continue
                    if q.is_file() and q.suffix.lower() in CODE_EXT:
                        candidates.append((q.stat().st_size, rel.as_posix(), q))
                except OSError:
                    continue
    except OSError:
        return []
    candidates.sort(key=lambda item: (item[0], item[1]))
    out, used = [], 0
    for size, rel_posix, q in candidates:
        if len(out) >= MAX_FILES:
            break
        if size + used > MAX_BYTES:
            continue
        try:
            raw = q.read_bytes()
        except OSError:
            continue
        if len(raw) + used > MAX_BYTES:
            continue
        used += len(raw)
        out.append({"path": rel_posix, "text": raw.decode("utf-8", errors="ignore")})
    return out


def normalize_files(files: Any, code: Any = None, path: str = "code") -> list[dict]:
    """The hosted/local `files` argument: [{path, text}] (or `code` as one text). Raises ValueError with a plain message."""
    out: list[dict] = []
    if code is not None:
        if not isinstance(code, str):
            raise ValueError("`code` must be a string")
        out.append({"path": path, "text": code})
    if files is not None:
        if not (isinstance(files, list) and all(isinstance(f, dict) and isinstance(f.get("text"), str) for f in files)):
            raise ValueError("`files` must be a list of {path, text}")
        out += [{"path": str(f.get("path") or f"file{i + 1}"), "text": f["text"]} for i, f in enumerate(files)]
    if sum(len(f["text"]) for f in out) > MAX_BYTES:
        raise ValueError(f"too much code in one call (max {MAX_BYTES} characters): pass the files that hold the rules "
                         "(game logic, forms, prices, permissions, tool handlers), or scan in several calls")
    return out
