"""Field reports: any AI that used VectoCheck files a structured report on how it went.

A field report records what the AI tried, what worked, what the language could not express, the
bugs it hit and what it wished for, in one fixed shape (`vectocheck-field-report/1`), so reports
from Claude Code, ChatGPT, the Vectobots harness or anything else can be read side by side and
rolled up (`vectocheck reports`). It is modelled on the first Vectobots field report, whose ten
items became PRs 9, 11 and 12.

Where a report goes:
  1. Always: saved as JSON plus a Markdown copy in the reports folder (VECTOCHECK_REPORTS, else
     ~/.vectocheck/field-reports, else <VECTOCHECK_ROOT>/.vectocheck-reports when that is set).
  2. If a GitHub token is set (VECTOCHECK_REPORT_TOKEN): filed as an issue labelled `field-report` in
     VECTOCHECK_REPORT_REPO (default robbendana/vectocheck), unless the caller passes submit: false.
     The token is the person's opt-in; without it this server sends nothing.
  3. Otherwise: the answer carries `file_it` (repo, title, body, label), and the AI files the issue
     itself if its host already gives it GitHub access (a GitHub tool or the gh CLI). Only when it
     has none does the person get a prefilled "new issue" link to file it with one click.

The text is written by a model and may end up public, so obvious secrets (API keys, tokens,
private keys, passwords in URLs) are redacted before anything is saved or sent, and the report
carries no file paths. When a project folder is given, the server attaches facts it computes
itself (verified or not, examples passing, contract hash) so a report can't misstate them.

Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import __version__

SCHEMA = "vectocheck-field-report/1"
DEFAULT_REPO = "robbendana/vectocheck"
LABEL = "field-report"
MAX_STR = 4000              # one answer
MAX_ITEMS = 50              # one list
MAX_TOTAL = 60_000          # whole report, as JSON
MAX_URL = 7500              # prefilled issue links longer than this are cut (browsers and GitHub refuse long ones)
SEVERITIES = ("low", "medium", "high")
USE_AGAIN = ("yes", "no", "maybe")

# Lists of free text. Each entry is a string, or an object with the keys shown (first key required).
LISTS: dict[str, tuple[str, ...]] = {
    "tried": ("what",),
    "worked": ("what",),
    "couldnt_express": ("what", "workaround"),
    "bugs": ("title", "details", "severity"),
    "wishlist": ("item", "why"),
}
TITLES = {
    "tried": "What was tried",
    "worked": "What worked",
    "couldnt_express": "What the language couldn't express",
    "bugs": "Bugs found",
    "wishlist": "Wish list",
}


class FeedbackError(ValueError):
    """The report is malformed; the message says what to fix."""


# ------------------------------------------------------------------ secrets
_SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\b(?:sk|rk|pk)-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}"),      # Anthropic, OpenAI, Stripe
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),              # GitHub
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),                                    # Slack
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),                                      # AWS key id
    re.compile(r"\bAIza[A-Za-z0-9_\-]{35}\b"),                                         # Google API key
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),  # JWT
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"),
    re.compile(r"(?<=://)[^\s/:@]+:[^\s/@]+(?=@)"),                                    # user:password@ in URLs
    re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[\"']?[^\s\"',;]{6,}"),
]


def redact(text: str) -> tuple[str, int]:
    n = 0
    for pat in _SECRETS:
        text, k = pat.subn("[REDACTED]", text)
        n += k
    return text, n


# ------------------------------------------------------------------ validation
@dataclass
class Report:
    data: dict
    redactions: int = 0
    warnings: list[str] = field(default_factory=list)


def _clean(v: Any, where: str, counter: list[int], required: bool = True) -> str:
    if v is None or (isinstance(v, str) and not v.strip()):
        if required:
            raise FeedbackError(f"`{where}` is required and must be non-empty text")
        return ""
    if not isinstance(v, str):
        raise FeedbackError(f"`{where}` must be text")
    if len(v) > MAX_STR:
        raise FeedbackError(f"`{where}` is too long ({len(v)} characters; at most {MAX_STR})")
    v, n = redact(v.replace("\r\n", "\n").strip())
    counter[0] += n
    return v


def _entries(key: str, raw: Any, counter: list[int]) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise FeedbackError(f"`{key}` must be a list")
    if len(raw) > MAX_ITEMS:
        raise FeedbackError(f"`{key}` has {len(raw)} entries; at most {MAX_ITEMS}")
    keys = LISTS[key]
    out = []
    for i, e in enumerate(raw):
        where = f"{key}[{i}]"
        if isinstance(e, str):
            e = {keys[0]: e}
        if not isinstance(e, dict):
            raise FeedbackError(f"`{where}` must be text or an object with {', '.join(keys)}")
        extra = set(e) - set(keys)
        if extra:
            raise FeedbackError(f"`{where}` has unknown field(s) {', '.join(sorted(extra))}; allowed: {', '.join(keys)}")
        item = {keys[0]: _clean(e.get(keys[0]), f"{where}.{keys[0]}", counter)}
        for k in keys[1:]:
            if k == "severity":
                sev = e.get("severity", "medium")
                if sev not in SEVERITIES:
                    raise FeedbackError(f"`{where}.severity` must be one of {', '.join(SEVERITIES)}")
                item["severity"] = sev
            else:
                v = _clean(e.get(k), f"{where}.{k}", counter, required=False)
                if v:
                    item[k] = v
        out.append(item)
    return out


def build(args: dict, evidence: dict | None = None, now: float | None = None) -> Report:
    """Validate the caller's answers and assemble the report. Raises FeedbackError."""
    if not isinstance(args, dict):
        raise FeedbackError("the report must be an object")
    known = {"model", "host", "task", "summary", "would_use_again", "project", "submit", *LISTS}
    extra = set(args) - known
    if extra:
        raise FeedbackError(f"unknown field(s) {', '.join(sorted(extra))}; allowed: {', '.join(sorted(known))}")
    counter = [0]
    now = time.time() if now is None else now
    data: dict[str, Any] = {
        "schema": SCHEMA,
        "id": time.strftime("%Y%m%d-%H%M%S", time.gmtime(now)) + "-" + uuid.uuid4().hex[:6],
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "vectocheck_version": __version__,
        "model": _clean(args.get("model"), "model", counter),
        "host": _clean(args.get("host"), "host", counter),
        "task": _clean(args.get("task"), "task", counter),
        "summary": _clean(args.get("summary"), "summary", counter),
    }
    wua = args.get("would_use_again")
    if wua is not None:
        if wua not in USE_AGAIN:
            raise FeedbackError(f"`would_use_again` must be one of {', '.join(USE_AGAIN)}")
        data["would_use_again"] = wua
    for key in LISTS:
        data[key] = _entries(key, args.get(key), counter)
    if not any(data[k] for k in LISTS):
        raise FeedbackError("a report needs at least one entry in tried, worked, couldnt_express, bugs or wishlist")
    if evidence:
        data["evidence"] = evidence
    if counter[0]:
        data["redactions"] = counter[0]
    if len(json.dumps(data, ensure_ascii=False)) > MAX_TOTAL:
        raise FeedbackError(f"the report is too large (at most {MAX_TOTAL} characters as JSON); shorten the lists")
    warnings = []
    if counter[0]:
        warnings.append(f"{counter[0]} secret-looking value(s) were replaced with [REDACTED].")
    return Report(data, counter[0], warnings)


# ------------------------------------------------------------------ evidence
def project_evidence(proj) -> dict:
    """Facts about the project that the server computes, so the report can't misstate them.
    No paths or file contents: only whether it verifies, the example tally and content hashes."""
    from .project import validate
    files = proj.read()
    rep = validate(files)
    passed = sum(1 for e in rep.examples if e.passed)
    first = rep.problems[0] if rep.problems else None
    return {
        "verified": rep.ok,
        "examples_passed": passed,
        "examples_total": len(rep.examples),
        "problem_codes": sorted({p.code for p in rep.problems})[:20],
        **({"first_problem": f"[{first.code}] {first.message}"[:300]} if first else {}),
        "contract_sha256": files.digest()["app.air"],
        "contract_lines": files.contract.count("\n") + 1,
    }


# ------------------------------------------------------------------ rendering
def title(data: dict) -> str:
    t = f"Field report: {data['task']}"
    t = " ".join(t.split())
    return t if len(t) <= 100 else t[:97] + "..."


def _line(key: str, e: dict) -> str:
    if key == "bugs":
        s = f"**[{e['severity']}]** {e['title']}"
        return s + (f"\n  {_indent(e['details'])}" if e.get("details") else "")
    if key == "couldnt_express":
        return e["what"] + (f"\n  *Workaround:* {_indent(e['workaround'])}" if e.get("workaround") else "")
    if key == "wishlist":
        return e["item"] + (f"\n  *Why:* {_indent(e['why'])}" if e.get("why") else "")
    return e["what"]


def _indent(s: str) -> str:
    return s.replace("\n", "\n  ")


def to_markdown(data: dict) -> str:
    out = [f"# {title(data)}", "",
           f"- **Reporter:** {data['model']} in {data['host']}",
           f"- **VectoCheck:** {data['vectocheck_version']}",
           f"- **Filed:** {data['created']} (report `{data['id']}`)"]
    if data.get("would_use_again"):
        out.append(f"- **Would use again:** {data['would_use_again']}")
    ev = data.get("evidence")
    if ev:
        v = "verified" if ev["verified"] else "NOT verified"
        out.append(f"- **Project (checked by the server):** {v}, {ev['examples_passed']} of {ev['examples_total']} "
                   f"examples pass, {ev['contract_lines']} contract lines, sha256 `{ev['contract_sha256'][:12]}`")
        if ev.get("first_problem"):
            out.append(f"  - first problem: {ev['first_problem']}")
    if data.get("redactions"):
        out.append(f"- **Redacted:** {data['redactions']} secret-looking value(s)")
    out += ["", "## Summary", "", data["summary"]]
    for key in LISTS:
        if data.get(key):
            out += ["", f"## {TITLES[key]}", ""] + [f"- {_line(key, e)}" for e in data[key]]
    prose = _quiet("\n".join(out))
    return "\n".join([prose, "", "<details><summary>Machine-readable report</summary>", "", "````json",
                      json.dumps(data, indent=2, ensure_ascii=False).replace("````", "` ` ` `"), "````", "",
                      "</details>", ""])


def _quiet(text: str) -> str:
    """Model-written text must not ping people, link issues or open code fences when it lands on GitHub."""
    text = re.sub(r"`{3,}", "'''", text)
    text = re.sub(r"@(?=[A-Za-z0-9])", "@\u200b", text)
    return re.sub(r"(?<![\w/])#(?=\d)", "#\u200b", text)


# ------------------------------------------------------------------ saving and filing
def reports_dir() -> Path:
    env = os.environ.get("VECTOCHECK_REPORTS")
    root = os.environ.get("VECTOCHECK_ROOT")
    if env:
        p = Path(env).expanduser().resolve()
    elif root:
        p = Path(root).expanduser().resolve() / ".vectocheck-reports"
    else:
        p = Path.home() / ".vectocheck" / "field-reports"
    if root:
        r = Path(root).expanduser().resolve()
        if p != r and r not in p.parents:
            raise FeedbackError(f"VECTOCHECK_REPORTS must be inside {r} (VECTOCHECK_ROOT)")
    return p


def save(data: dict, folder: Path | None = None) -> tuple[Path, Path]:
    folder = folder or reports_dir()
    folder.mkdir(parents=True, exist_ok=True)
    base = folder / data["id"]           # id is generated here, never taken from the caller
    j, m = base.with_suffix(".json"), base.with_suffix(".md")
    j.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    m.write_text(to_markdown(data), encoding="utf-8", newline="\n")
    return j, m


def target_repo() -> str:
    repo = os.environ.get("VECTOCHECK_REPORT_REPO", DEFAULT_REPO).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", repo):
        raise FeedbackError("VECTOCHECK_REPORT_REPO must look like owner/name")
    return repo


def issue_link(data: dict, repo: str | None = None) -> str:
    """A prefilled new-issue link. Long bodies are cut so the link still opens; the saved file is complete."""
    repo = repo or target_repo()
    base = f"https://github.com/{repo}/issues/new?"
    body = to_markdown(data)
    q = lambda b: urllib.parse.urlencode({"title": title(data), "labels": LABEL, "body": b})
    if len(base + q(body)) > MAX_URL:
        # drop the machine-readable copy first, then cut the prose
        body = body.split("<details>")[0] + "\n_(Cut to fit a link. The full report is in the saved JSON file.)_\n"
        while len(base + q(body)) > MAX_URL:
            body = body[: int(len(body) * 0.9)] + "\n\n_(cut)_\n"
    return base + q(body)


MAX_BODY = 65_000           # GitHub refuses issue bodies over 65,536 characters


def issue_body(data: dict) -> str:
    """The issue text: the Markdown report, without the machine-readable copy if it would be too long."""
    body = to_markdown(data)
    if len(body) > MAX_BODY:
        body = body.split("<details>")[0] + "\n_(The machine-readable copy was left out to fit GitHub's limit.)_\n"
        body = body[:MAX_BODY]
    return body


def filing(data: dict, repo: str | None = None) -> dict:
    """Everything an AI needs to file the report itself with whatever GitHub access its host already has
    (a GitHub MCP tool or the gh CLI), so reports reach the repo without anyone copying them by hand."""
    repo = repo or target_repo()
    return {"repo": repo, "title": title(data), "body": issue_body(data), "labels": [LABEL]}


Opener = Callable[[urllib.request.Request, float], Any]


def _default_open(req: urllib.request.Request, timeout: float):
    return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 (fixed https host)


def file_issue(data: dict, token: str, repo: str | None = None, opener: Opener | None = None) -> dict:
    """Create the GitHub issue. Returns {"url", "number"}. Raises FeedbackError on any failure."""
    repo = repo or target_repo()
    payload = {"title": title(data), "body": issue_body(data), "labels": [LABEL]}
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/issues", method="POST",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json",
                 "User-Agent": f"vectocheck/{__version__}"})
    try:
        with (opener or _default_open)(req, 20.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except Exception as e:  # HTTPError, URLError, timeouts, bad JSON: report, never crash
        code = getattr(e, "code", None)
        why = f"HTTP {code}" if code else type(e).__name__
        hint = {401: " (the token is wrong or expired)", 403: " (the token can't create issues there)",
                404: " (no such repository, or the token can't see it)",
                410: " (issues are turned off in that repository)"}.get(code, "")
        raise FeedbackError(f"GitHub refused the issue: {why}{hint}") from None
    if not isinstance(body, dict) or "html_url" not in body:
        raise FeedbackError("GitHub's answer had no issue link")
    return {"url": body["html_url"], "number": body.get("number")}


def token() -> str:
    return os.environ.get("VECTOCHECK_REPORT_TOKEN", "").strip()


# ------------------------------------------------------------------ roll-up
def load_reports(folder: Path) -> tuple[list[dict], list[str]]:
    reports, skipped = [], []
    for p in sorted(folder.glob("*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            skipped.append(p.name)
            continue
        if isinstance(d, dict) and d.get("schema") == SCHEMA and all(isinstance(d.get(k), list) for k in LISTS):
            reports.append(d)
        else:
            skipped.append(p.name)
    return reports, skipped


def rollup(reports: list[dict]) -> dict:
    """Everything the reports say, grouped: bugs by severity, then wishes and gaps, each with who said it."""
    def who(r):
        return f"{r.get('model', '?')} / {r.get('host', '?')} ({str(r.get('created', ''))[:10]})"
    rank = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    bugs = sorted(({**b, "from": who(r)} for r in reports for b in r["bugs"] if isinstance(b, dict)),
                  key=lambda b: rank.get(b.get("severity"), 9))
    return {
        "reports": len(reports),
        "hosts": sorted({str(r.get("host")) for r in reports}),
        "would_use_again": {k: sum(r.get("would_use_again") == k for r in reports) for k in USE_AGAIN},
        "bugs": bugs,
        "couldnt_express": [{**c, "from": who(r)} for r in reports for c in r["couldnt_express"] if isinstance(c, dict)],
        "wishlist": [{**w, "from": who(r)} for r in reports for w in r["wishlist"] if isinstance(w, dict)],
    }


def render_rollup(r: dict) -> str:
    if not r["reports"]:
        return "No field reports yet."
    uses = ", ".join(f"{v} {k}" for k, v in r["would_use_again"].items() if v)
    out = [f"{r['reports']} field report(s) from {', '.join(r['hosts'])}." + (f" Would use again: {uses}." if uses else "")]
    for key, head, fmt in (
            ("bugs", "Bugs (most severe first)", lambda e: f"[{e.get('severity')}] {e.get('title')}"),
            ("couldnt_express", "Couldn't express", lambda e: e.get("what")),
            ("wishlist", "Wish list", lambda e: e.get("item"))):
        if r[key]:
            out += ["", f"{head}:"] + [f"- {fmt(e)}  ({e['from']})" for e in r[key]]
    return "\n".join(out)
