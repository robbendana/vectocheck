"""Runs a verified project for real: the contract is interpreted, capabilities are vetted adapters.

Fail-closed rules:
  * refuses to start unless .vectocheck/verified.json matches the files on disk, and re-verifies anyway
  * only manifest entrypoints can be called
  * every capability call is audited before its result is used; an audit failure stops the run
  * each binding has a per-run call budget (max_calls)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from vectocheck_runtime.agent_harness import Err as RtErr
from vectocheck_runtime.agent_harness import HashChainedAuditLog

from .adapters import CATALOG, DEFAULT_MAX_CALLS, AdapterContext
from .air import Err, Interpreter, Variant, sha256_text
from .project import Project, validate
from .values import ValueError_, bind_args, plain, to_json

CLIP = 200


class NotReady(Exception):
    """The project is not verified, or no longer matches what was verified."""


def _clip(v: Any) -> Any:
    if isinstance(v, str):
        return v if len(v) <= CLIP else v[:CLIP] + f"...(+{len(v) - CLIP} chars)"
    if isinstance(v, list):
        return [_clip(x) for x in v[:20]]
    if isinstance(v, dict):
        return {k: _clip(x) for k, x in list(v.items())[:20]}
    return v


@dataclass
class CallOutcome:
    ok: bool
    result: Any = None
    error: str | None = None
    calls: list[str] = field(default_factory=list)
    output: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        d = {"ok": self.ok, "result": self.result, "calls": self.calls}
        if self.error:
            d["error"] = self.error
        if self.output:
            d["output"] = self.output
        return d


class Runtime:
    def __init__(self, project: Project, approver: Callable[[str], bool] | None = None,
                 llm_factory=None, opener=None, echo: bool = True, require_stamp: bool = True):
        files = project.read()
        if require_stamp and not project.stamp_matches(files):
            raise NotReady("This project changed since it was last verified (or was never verified). "
                           "Run `vectocheck check` first.")
        rep = validate(files)
        if not rep.ok:
            raise NotReady("Verification failed:\n" + "\n".join(p.render() for p in rep.problems))
        self.project = project
        self.checked = rep.checked
        self.module = rep.checked.module
        self.manifest = rep.manifest
        self.contract_sha = sha256_text(files.contract)
        project.state.mkdir(parents=True, exist_ok=True)
        self.audit = HashChainedAuditLog(project.state / "audit.jsonl")
        self.echo = echo
        self._output: list[str] = []

        def console(line: str) -> None:
            self._output.append(line)
            if self.echo:
                print(line)
        self.ctx = AdapterContext(project.root, project.state, console=console, approver=approver,
                                  llm_factory=llm_factory, opener=opener)
        self._impls = {}
        for cname, b in self.manifest["capabilities"].items():
            cfg = b.get("config", {}) or {}
            self._impls[cname] = (b["adapter"], cfg.get("max_calls", DEFAULT_MAX_CALLS),
                                  CATALOG[b["adapter"]].make(cfg, self.ctx))

    def close(self) -> None:
        self.ctx.close()

    def _audit(self, event: dict) -> bool:
        return not isinstance(self.audit.append(event), RtErr)

    def call(self, entry: str, json_args: Any) -> CallOutcome:
        if entry not in self.manifest["entrypoints"]:
            return CallOutcome(False, error=f"'{entry}' is not an entrypoint; available: {self.manifest['entrypoints']}")
        fn = self.module.functions[entry]
        try:
            args = bind_args(fn, json_args, self.module)
        except ValueError_ as e:
            return CallOutcome(False, error=f"BadArguments: {e}")
        self._output = []
        calls: list[str] = []
        counts: dict[str, int] = {}
        state = {"audit_failed": False}
        if not self._audit({"event": "RunStarted", "entry": entry, "contract_sha256": self.contract_sha,
                            "args": _clip(plain(tuple(args)))}):
            return CallOutcome(False, error="AuditFailure: could not record the start of the run")

        def wrap(cname: str):
            kind, limit, impl = self._impls[cname]

            def cap(*a):
                if state["audit_failed"]:
                    return Err("AuditFailure")
                calls.append(cname)
                counts[cname] = counts.get(cname, 0) + 1
                if counts[cname] > limit:
                    res = Err(f"CallBudgetExceeded: {cname} allows {limit} call(s) per run")
                else:
                    try:
                        res = impl(*a)
                    except Exception as e:  # adapters should not raise; never let it escape
                        res = Err(f"AdapterFault: {type(e).__name__}")
                ok = isinstance(res, Variant) and res.name == "Ok"
                ev = {"event": "CapabilityCall", "cap": cname, "adapter": kind, "args": _clip(plain(tuple(a))),
                      "outcome": "ok" if ok else "err"}
                if not ok and isinstance(res, Variant) and res.args:
                    ev["error"] = _clip(str(plain(res.args[0])))
                if not self._audit(ev):
                    state["audit_failed"] = True
                    return Err("AuditFailure")
                return res
            return cap

        interp = Interpreter(self.checked, {c: wrap(c) for c in self.module.caps})
        res = interp.call(entry, args)
        result = to_json(res, fn.ret, self.module)
        ok = res.name == "Ok"
        err = None if ok else json.dumps(result.get("err") if isinstance(result, dict) else result)
        if state["audit_failed"]:
            return CallOutcome(False, result, "AuditFailure: the run was stopped", calls, self._output)
        if not self._audit({"event": "RunFinished", "entry": entry, "outcome": "ok" if ok else "err",
                            "calls": len(calls)}):
            return CallOutcome(False, result, "AuditFailure: could not record the end of the run", calls, self._output)
        return CallOutcome(ok, result, err, calls, list(self._output))


# ---------------------------------------------------------------- local service
MAX_BODY = 1_000_000
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def _no_nan(tok: str) -> Any:
    raise ValueError(f"non-finite JSON number {tok!r}")


def _parse_host(raw: str) -> str:
    raw = raw.strip()
    if not raw or any(c.isspace() for c in raw) or "@" in raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end <= 1:
            return ""
        host, rest = raw[1:end], raw[end + 1:]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return ""
        return host.lower()
    if ":" in raw:
        parts = raw.split(":")
        if len(parts) != 2 or not parts[1].isdigit():
            return ""
        return parts[0].lower()
    return raw.lower()


def _same_origin(origin: str, host_hdr: str) -> bool:
    try:
        u = urlparse(origin.strip())
    except ValueError:
        return False
    if (u.scheme not in ("http", "https") or not u.netloc or u.username is not None
            or u.password is not None or "@" in u.netloc or u.path not in ("", "/") or u.query or u.fragment):
        return False
    return bool(host_hdr) and u.netloc.lower() == host_hdr.lower() and _parse_host(u.netloc) in LOOPBACK


def make_server(rt: Runtime, host: str = "127.0.0.1", port: int = 8765) -> HTTPServer:
    if host not in LOOPBACK:
        raise ValueError("vectocheck serve only listens on this computer (127.0.0.1)")

    class Handler(BaseHTTPRequestHandler):
        server_version = "vectocheck"
        timeout = 30

        def log_message(self, fmt, *args):  # quiet by default
            pass

        def _drain_small_post_body(self) -> None:
            if getattr(self, "command", "") != "POST" or getattr(self, "_body_read", False):
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if 0 < n <= 65_536:
                self._body_read = True
                try:
                    self.rfile.read(n)
                except OSError:
                    pass
            elif n != 0:
                self.close_connection = True

        def _send(self, code: int, body: dict) -> None:
            if code >= 400:
                self._drain_small_post_body()
            data = json.dumps(body, indent=2, allow_nan=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _guard(self) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip()
            if _parse_host(host_hdr) not in LOOPBACK:
                self._send(403, {"error": "host not allowed"})
                return False
            origin = self.headers.get("Origin")
            if origin is not None and not _same_origin(origin, host_hdr):
                self._send(403, {"error": "origin not allowed"})
                return False
            return True

        def do_GET(self):
            if not self._guard():
                return
            if self.path != "/":
                return self._send(404, {"error": "not found"})
            eps = {}
            for e in rt.manifest["entrypoints"]:
                fn = rt.module.functions[e]
                eps[e] = {"params": {p.name: str(p.type) for p in fn.params}, "returns": str(fn.ret)}
            self._send(200, {"name": rt.manifest.get("name"), "description": rt.manifest.get("description", ""),
                             "call": "POST /call/<entrypoint> with a JSON object of arguments",
                             "entrypoints": eps})

        def do_POST(self):
            if not self._guard():
                return
            if not self.path.startswith("/call/"):
                return self._send(404, {"error": "not found"})
            # Browsers send cross-site form posts as text/plain; requiring JSON blocks that.
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                return self._send(415, {"error": "Content-Type must be application/json"})
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return self._send(411, {"error": "Content-Length required"})
            try:
                n = int(raw_len)
            except ValueError:
                return self._send(400, {"error": "invalid Content-Length"})
            if n < 0:
                return self._send(400, {"error": "invalid Content-Length"})
            if n > MAX_BODY:
                return self._send(413, {"error": "body too large"})
            self._body_read = True
            try:
                raw = self.rfile.read(n) or b"{}"
                args = json.loads(raw.decode("utf-8"), parse_constant=_no_nan)
            except (ValueError, UnicodeDecodeError, RecursionError):
                return self._send(400, {"error": "body must be JSON"})
            out = rt.call(self.path[len("/call/"):], args)
            self._send(200 if out.ok else 422, out.as_dict())

    return HTTPServer((host, port), Handler)


def load_runtime(path: Path | str, **kw) -> Runtime:
    return Runtime(Project(path), **kw)
