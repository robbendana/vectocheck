"""The vetted capability catalog: the ONLY code that touches the outside world.

A contract declares capabilities under names of its own choosing (`notes.read`, `rates.fetch`).
The manifest (vectocheck.json) binds each one to an adapter from this catalog and configures its
limits. The signatures must match exactly, so the contract cannot ask an adapter for more than
the adapter does, and the manifest cannot widen an adapter beyond its config.

Adapters never raise into the interpreter: they return Ok/Err. Model-written manifests may not
point file adapters outside the project folder (see `validate_config(..., from_model=True)`).
"""
from __future__ import annotations

import datetime as _dt
import os
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .air import UNIT, Err, Ok, Variant

DEFAULT_MAX_BYTES = 1_000_000
HARD_MAX_BYTES = 10_000_000
DEFAULT_MAX_CALLS = 100
HARD_MAX_CALLS = 10_000


@dataclass
class AdapterContext:
    project_dir: Path
    state_dir: Path
    console: Callable[[str], None] = lambda line: print(line)
    approver: Callable[[str], bool] | None = None
    llm_factory: Callable[[dict], Callable[[str], str]] | None = None
    opener: Any = None                       # urllib opener; injectable for tests
    resources: list = field(default_factory=list)

    def close(self) -> None:
        for r in self.resources:
            try:
                r.close()
            except Exception:
                pass
        self.resources.clear()


@dataclass(frozen=True)
class Adapter:
    kind: str
    params: tuple[str, ...]
    ret: str
    summary: str
    config_keys: dict[str, str]              # key -> description
    validate: Callable[[dict, bool], list[str]]
    describe: Callable[[dict], str]
    make: Callable[[dict, AdapterContext], Callable[..., Variant]]

    @property
    def signature(self) -> str:
        return f"({', '.join(self.params)}) -> {self.ret}"


# ---------------------------------------------------------------- config helpers
def _common(cfg: dict, allowed: set[str]) -> list[str]:
    errs = []
    extra = set(cfg) - allowed - {"max_calls"}
    if extra:
        errs.append(f"unknown config keys {sorted(extra)}; allowed: {sorted(allowed | {'max_calls'})}")
    mc = cfg.get("max_calls", DEFAULT_MAX_CALLS)
    if type(mc) is not int or not (1 <= mc <= HARD_MAX_CALLS):
        errs.append(f"max_calls must be an integer from 1 to {HARD_MAX_CALLS}")
    return errs


def _max_bytes(cfg: dict) -> list[str]:
    mb = cfg.get("max_bytes", DEFAULT_MAX_BYTES)
    if type(mb) is not int or not (1 <= mb <= HARD_MAX_BYTES):
        return [f"max_bytes must be an integer from 1 to {HARD_MAX_BYTES}"]
    return []


def _root_errors(cfg: dict, from_model: bool) -> list[str]:
    root = cfg.get("root")
    if not isinstance(root, str) or not root.strip() or "\x00" in root:
        return ["root is required: a folder path relative to the project folder"]
    p = Path(root)
    if p.is_absolute() or p.root or p.drive or root.startswith(("/", "\\")) or ".." in p.parts:
        if from_model or cfg.get("trusted_outside_project") is not True:
            return ["root must be relative to the project folder and must not contain '..' "
                    "(a person can allow an outside folder by adding \"trusted_outside_project\": true)"]
    if from_model and "trusted_outside_project" in cfg:
        return ["trusted_outside_project may only be set by a person, not in a generated manifest"]
    return []


def _resolve_root(cfg: dict, ctx: AdapterContext) -> Path:
    root = Path(cfg["root"])
    if not root.is_absolute():
        root = ctx.project_dir / root
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _confine(root: Path, rel: str) -> Path | str:
    """Returns a path inside root, or an error string. Symlinks are resolved before the check."""
    if not isinstance(rel, str) or "\x00" in rel or "\\" in rel:
        return "InvalidPath"
    if rel.startswith("/") or (len(rel) > 1 and rel[1] == ":"):
        return "AbsolutePathForbidden"
    cand = (root / rel).resolve()
    if cand != root and root not in cand.parents:
        return "PathEscapesRoot"
    return cand


def _rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


# ---------------------------------------------------------------- fs.*
def _fs_validate(cfg: dict, from_model: bool) -> list[str]:
    return _common(cfg, {"root", "max_bytes", "trusted_outside_project"}) + _root_errors(cfg, from_model) + _max_bytes(cfg)


def _fs_read(cfg: dict, ctx: AdapterContext):
    root = _resolve_root(cfg, ctx)
    limit = cfg.get("max_bytes", DEFAULT_MAX_BYTES)

    def read_text(path: str) -> Variant:
        p = _confine(root, path)
        if isinstance(p, str):
            return Err(p)
        try:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return Err(f"NotFound: {path}")
        except OSError as e:
            return Err(f"ReadFailed: {e.strerror}")
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(limit + 1)
        if len(data) > limit:
            return Err(f"FileTooLarge: over {limit} bytes")
        return Ok(data.decode("utf-8", errors="replace"))
    return read_text


def _fs_write(cfg: dict, ctx: AdapterContext):
    root = _resolve_root(cfg, ctx)
    limit = cfg.get("max_bytes", DEFAULT_MAX_BYTES)

    def write_text(path: str, content: str) -> Variant:
        p = _confine(root, path)
        if isinstance(p, str):
            return Err(p)
        if p == root:
            return Err("InvalidPath")
        data = content.encode("utf-8")
        if len(data) > limit:
            return Err(f"ContentTooLarge: over {limit} bytes")
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.is_symlink():
                return Err("SymlinkBlocked")
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        except OSError as e:
            return Err(f"WriteFailed: {e.strerror}")
        return Ok(UNIT)
    return write_text


def _fs_list(cfg: dict, ctx: AdapterContext):
    root = _resolve_root(cfg, ctx)

    def list_dir(path: str) -> Variant:
        p = _confine(root, path or ".")
        if isinstance(p, str):
            return Err(p)
        if not p.is_dir():
            return Err(f"NotADirectory: {path}")
        names = sorted(_rel(root, c) for c in p.iterdir() if c.is_file() and not c.is_symlink())
        return Ok(tuple(names[:1024]))
    return list_dir


def _fs_describe(verb: str):
    def d(cfg: dict) -> str:
        root = cfg.get("root", "?")
        warn = " (OUTSIDE the project folder, allowed by a person)" if cfg.get("trusted_outside_project") else ""
        size = f", files up to {cfg.get('max_bytes', DEFAULT_MAX_BYTES):,} bytes" if verb != "list" else ""
        return f"{verb} files inside '{root}'{warn}{size}"
    return d


# ---------------------------------------------------------------- http.get_text
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect blocked", headers, fp)


def _host_allowed(host: str, allow: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for a in allow:
        a = a.lower()
        if a.startswith("."):
            if host.endswith(a) and len(host) > len(a):
                return True
        elif host == a:
            return True
    return False


def _http_validate(cfg: dict, from_model: bool) -> list[str]:
    errs = _common(cfg, {"allow_hosts", "max_bytes", "timeout_sec"}) + _max_bytes(cfg)
    hosts = cfg.get("allow_hosts")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h.strip(".") and "/" not in h
                                                            and ":" not in h and "*" not in h for h in hosts):
        errs.append("allow_hosts is required: a non-empty list of host names such as \"api.example.com\" "
                    "(a leading dot, \".example.com\", allows subdomains)")
    t = cfg.get("timeout_sec", 20)
    if type(t) is not int or not (1 <= t <= 120):
        errs.append("timeout_sec must be an integer from 1 to 120")
    return errs


def _http_get(cfg: dict, ctx: AdapterContext):
    from . import __version__

    allow = list(cfg["allow_hosts"])
    limit = cfg.get("max_bytes", DEFAULT_MAX_BYTES)
    timeout = cfg.get("timeout_sec", 20)
    opener = ctx.opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def get_text(url: str) -> Variant:
        if not isinstance(url, str) or "\x00" in url:
            return Err("InvalidUrl")
        cleaned = url.strip()
        if any(ord(c) < 0x21 or ord(c) == 0x7F for c in cleaned) or "\\" in cleaned:
            return Err("InvalidUrl")
        try:
            parsed = urllib.parse.urlparse(cleaned)
        except ValueError:
            return Err("InvalidUrl")
        if parsed.scheme != "https" or not parsed.hostname:
            return Err("HttpsRequired")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return Err("UrlCredentialsForbidden")
        if parsed.fragment or parsed.params:
            return Err("UrlFragmentForbidden")
        if not _host_allowed(parsed.hostname, allow):
            return Err(f"HostNotAllowed: {parsed.hostname}")
        if ctx.opener is None:  # real network: SSRF guard with DNS resolution & IP pinning
            from vectocheck_runtime.agent_harness import Err as RtErr, _PinnedHTTPSConnection, _vet_llm_endpoint
            base_url = urllib.parse.urlunparse(("https", parsed.netloc, parsed.path or "/", "", "", ""))
            chk = _vet_llm_endpoint(base_url, allow_private_localhost=False, resolve_dns=True)
            if isinstance(chk, RtErr):
                return Err(f"BlockedUrl: {chk.error}")
            ep = chk.value
            target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            conn = _PinnedHTTPSConnection(ep.host, ep.port, ep.addresses[0], timeout)
            try:
                conn.request("GET", target, headers={"User-Agent": f"vectocheck/{__version__}"})
                resp = conn.getresponse()
                if resp.status >= 300:
                    return Err(f"HttpError: {resp.status}")
                data = resp.read(limit + 1)
            except OSError as e:
                return Err(f"NetworkError: {getattr(e, 'reason', e)}")
            finally:
                conn.close()
        else:
            req = urllib.request.Request(cleaned, headers={"User-Agent": f"vectocheck/{__version__}"}, method="GET")
            try:
                with opener.open(req, timeout=timeout) as resp:
                    data = resp.read(limit + 1)
            except urllib.error.HTTPError as e:
                return Err(f"HttpError: {e.code}")
            except (urllib.error.URLError, OSError) as e:
                return Err(f"NetworkError: {getattr(e, 'reason', e)}")
        if len(data) > limit:
            return Err(f"ResponseTooLarge: over {limit} bytes")
        return Ok(data.decode("utf-8", errors="replace"))
    return get_text


# ---------------------------------------------------------------- kv.*
def _kv_validate(cfg: dict, from_model: bool) -> list[str]:
    errs = _common(cfg, {"namespace"})
    ns = cfg.get("namespace", "default")
    if not isinstance(ns, str) or not ns or len(ns) > 64:
        errs.append("namespace must be a short string")
    return errs


def _kv_db(ctx: AdapterContext) -> sqlite3.Connection:
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    # One request at a time (vectocheck serve is single-threaded), but it may not be the creating thread.
    db = sqlite3.connect(ctx.state_dir / "kv.sqlite3", check_same_thread=False)
    db.execute("CREATE TABLE IF NOT EXISTS kv (ns TEXT, k TEXT, v TEXT, PRIMARY KEY (ns, k))")
    ctx.resources.append(db)
    return db


def _kv_get(cfg: dict, ctx: AdapterContext):
    ns = cfg.get("namespace", "default")
    db = _kv_db(ctx)

    def get(key: str) -> Variant:
        row = db.execute("SELECT v FROM kv WHERE ns = ? AND k = ?", (ns, key)).fetchone()
        return Ok(Variant("None") if row is None else Variant("Some", (row[0],)))
    return get


def _kv_put(cfg: dict, ctx: AdapterContext):
    ns = cfg.get("namespace", "default")
    db = _kv_db(ctx)

    def put(key: str, value: str) -> Variant:
        if len(key) > 1024 or len(value) > 262_144:
            return Err("ValueTooLarge")
        with db:
            db.execute("INSERT OR REPLACE INTO kv (ns, k, v) VALUES (?, ?, ?)", (ns, key, value))
        return Ok(UNIT)
    return put


def _kv_keys(cfg: dict, ctx: AdapterContext):
    ns = cfg.get("namespace", "default")
    db = _kv_db(ctx)

    def keys(prefix: str) -> Variant:
        rows = db.execute("SELECT k FROM kv WHERE ns = ? ORDER BY k", (ns,)).fetchall()
        return Ok(tuple(r[0] for r in rows if r[0].startswith(prefix))[:1024])
    return keys


# ---------------------------------------------------------------- clock, console, human, llm
def _plain_validate(cfg: dict, from_model: bool) -> list[str]:
    return _common(cfg, set())


def _clock_today(cfg, ctx):
    return lambda: Ok(_dt.date.today().isoformat())


def _clock_now(cfg, ctx):
    return lambda: Ok(_dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat())


def _console_print(cfg, ctx):
    def out(line: str) -> Variant:
        ctx.console(line)
        return Ok(UNIT)
    return out


def _default_approver(prompt: str) -> bool:
    if not sys.stdin or not sys.stdin.isatty():
        return False  # fail closed when nobody is there to ask
    try:
        ans = input(f"\n[approval needed] {prompt}\nApprove? [y/N] ")
    except EOFError:
        return False
    return ans.strip().lower() in ("y", "yes")


def _human_approve(cfg, ctx):
    approver = ctx.approver or _default_approver

    def approve(prompt: str) -> Variant:
        return Ok(bool(approver(prompt)))
    return approve


def _llm_validate(cfg: dict, from_model: bool) -> list[str]:
    errs = _common(cfg, {"model", "system", "max_tokens", "effort"})
    mt = cfg.get("max_tokens", 4000)
    if type(mt) is not int or not (1 <= mt <= 64_000):
        errs.append("max_tokens must be an integer from 1 to 64000")
    if "system" in cfg and not isinstance(cfg["system"], str):
        errs.append("system must be a string")
    if cfg.get("effort", "medium") not in ("low", "medium", "high", "xhigh", "max"):
        errs.append("effort must be one of low, medium, high, xhigh, max")
    return errs


def _llm_complete(cfg, ctx):
    if ctx.llm_factory is None:
        from .llm import default_completion_factory
        fn = default_completion_factory(cfg)
    else:
        fn = ctx.llm_factory(cfg)

    def complete(prompt: str) -> Variant:
        try:
            return Ok(fn(prompt))
        except Exception as e:  # network/auth/refusal: an Err, never an exception
            return Err(f"LlmError: {str(e)[:300]}")
    return complete


CATALOG: dict[str, Adapter] = {a.kind: a for a in [
    Adapter("fs.read_text", ("String",), "Result[String, String]",
            "Read a UTF-8 text file (path relative to the configured root).",
            {"root": "folder, relative to the project", "max_bytes": "largest file to read (default 1,000,000)"},
            _fs_validate, _fs_describe("read"), _fs_read),
    Adapter("fs.write_text", ("String", "String"), "Result[Unit, String]",
            "Create or overwrite a UTF-8 text file (path, content) under the root.",
            {"root": "folder, relative to the project", "max_bytes": "largest file to write (default 1,000,000)"},
            _fs_validate, _fs_describe("create or overwrite"), _fs_write),
    Adapter("fs.list", ("String",), "Result[List[String], String]",
            "List file paths in a folder under the root (\"\" for the root itself).",
            {"root": "folder, relative to the project"},
            _fs_validate, _fs_describe("list"), _fs_list),
    Adapter("http.get_text", ("String",), "Result[String, String]",
            "HTTPS GET a URL on an allowed host and return the body as text. No redirects, no private IPs.",
            {"allow_hosts": "required list of host names", "max_bytes": "largest response (default 1,000,000)",
             "timeout_sec": "seconds (default 20)"},
            _http_validate,
            lambda c: f"fetch https pages from {', '.join(c.get('allow_hosts', []))} only", _http_get),
    Adapter("kv.get", ("String",), "Result[Option[String], String]",
            "Read a value from the app's persistent key-value store (None if missing).",
            {"namespace": "store partition (default \"default\")"},
            _kv_validate, lambda c: f"read saved values in store '{c.get('namespace', 'default')}'", _kv_get),
    Adapter("kv.put", ("String", "String"), "Result[Unit, String]",
            "Save a value in the app's persistent key-value store.",
            {"namespace": "store partition (default \"default\")"},
            _kv_validate, lambda c: f"save values in store '{c.get('namespace', 'default')}'", _kv_put),
    Adapter("kv.keys", ("String",), "Result[List[String], String]",
            "List keys in the store that start with a prefix (\"\" for all).",
            {"namespace": "store partition (default \"default\")"},
            _kv_validate, lambda c: f"list saved keys in store '{c.get('namespace', 'default')}'", _kv_keys),
    Adapter("clock.today", (), "Result[String, String]", "Today's local date as YYYY-MM-DD.", {},
            _plain_validate, lambda c: "read today's date", _clock_today),
    Adapter("clock.now", (), "Result[String, String]", "The current UTC time as an ISO 8601 string.", {},
            _plain_validate, lambda c: "read the current time", _clock_now),
    Adapter("console.print", ("String",), "Result[Unit, String]",
            "Show a line of text to the person running the app.", {},
            _plain_validate, lambda c: "print text to the screen", _console_print),
    Adapter("human.approve", ("String",), "Result[Bool, String]",
            "Ask the person to approve an action; returns false if denied or nobody is there to ask.", {},
            _plain_validate, lambda c: "ask you to approve an action (denied if nobody answers)", _human_approve),
    Adapter("llm.complete", ("String",), "Result[String, String]",
            "Ask Claude a question and get a text answer (needs ANTHROPIC_API_KEY when run).",
            {"system": "optional system prompt", "max_tokens": "default 4000", "model": "default claude-opus-5-5",
             "effort": "low|medium|high|xhigh|max (default medium)"},
            _llm_validate, lambda c: "send text to Claude and read the answer", _llm_complete),
]}


def norm_sig(s: str) -> str:
    return "".join(s.split())


def catalog_text() -> str:
    lines = []
    for a in CATALOG.values():
        cfg = "; ".join(f"{k}: {v}" for k, v in a.config_keys.items()) or "no config"
        lines.append(f"- {a.kind} : {a.signature}\n    {a.summary}\n    config: {cfg}; max_calls: calls allowed per run (default {DEFAULT_MAX_CALLS})")
    return "\n".join(lines)
