"""MCP Streamable HTTP transport for the gateway: run it locally, or deploy it (see docs/GATEWAY.md).

  POST   /mcp                     JSON-RPC (one message or a batch); answers with application/json
  GET    /mcp                     405: the gateway never pushes messages, so there is no SSE stream
  DELETE /mcp                     ends the session named in Mcp-Session-Id
  GET    /healthz                 liveness and the policy's SHA-256
  GET    /admin                   small approvals page (needs the admin token)
  GET    /admin/approvals         pending and decided approvals (admin token)
  POST   /admin/approvals/<id>    {"approve": true|false} (admin token)
  POST   /admin/reload            atomic verified policy reload (admin token)

Security:
  * Bearer tokens. VECTOCHECK_GATEWAY_TOKENS (comma-separated) may call tools;
    VECTOCHECK_GATEWAY_ADMIN_TOKENS may approve calls and trigger verified reloads. Each token is at least 32 characters and
    compared in constant time. Without client tokens the gateway only listens on this computer.
  * Origin is checked on every request that carries one (DNS-rebinding defence); only origins in
    `allowed_origins` pass. On loopback the Host header must be loopback too.
  * Sessions are bound to the token that opened them, capped in number and expire when idle.
    Every request after initialize must name its session, so per-session budgets can't be reset
    by leaving the header off.
  * Bodies over 4 MB, non-JSON bodies and duplicate JSON keys are refused.
"""
from __future__ import annotations

from collections import deque
import hashlib
import hmac
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .core import Gateway, Session
from .protocol import err, handle

MAX_BODY = 4_000_000
MAX_JSON_DEPTH = 128
MAX_SESSIONS = 1000
MAX_SESSIONS_PER_OWNER = 64
MAX_INITS_PER_MIN = 30
SESSION_IDLE = 3600.0
MIN_TOKEN = 32
LOOPBACK = ("127.0.0.1", "localhost", "::1")
TOKENS_ENV = "VECTOCHECK_GATEWAY_TOKENS"
ADMIN_ENV = "VECTOCHECK_GATEWAY_ADMIN_TOKENS"


class AuthConfigError(Exception):
    pass


def parse_tokens(raw: str | None, what: str) -> list[bytes]:
    out = []
    for t in (raw or "").split(","):
        t = t.strip()
        if not t:
            continue
        if len(t) < MIN_TOKEN:
            raise AuthConfigError(f"{what}: every token must be at least {MIN_TOKEN} characters "
                                  "(make one with: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\")")
        out.append(t.encode("utf-8"))
    return out


def _match(presented: str | None, tokens: list[bytes]) -> bytes | None:
    if not presented or not presented.startswith("Bearer "):
        return None
    p = presented[7:].strip().encode("utf-8")
    found = None
    for t in tokens:  # compare against every token so timing doesn't reveal which one matched
        if hmac.compare_digest(hashlib.sha256(p).digest(), hashlib.sha256(t).digest()):
            found = t
    return found


def _no_nan(tok: str) -> Any:
    raise ValueError(f"non-finite JSON number {tok!r}")


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject deeply nested JSON consistently across Python versions before calling json.loads."""
    if text.count("{") + text.count("[") <= max_depth:
        return
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth limit exceeded")
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


def _strict_json(raw: bytes) -> Any:
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    text = raw.decode("utf-8")
    _check_json_depth(text)
    return json.loads(text, object_pairs_hook=no_dupes, parse_constant=_no_nan)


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


def _parse_origin(raw: str) -> tuple[str, str] | None:
    """Returns (scheme://netloc lowercased, netloc lowercased) or None if invalid."""
    try:
        u = urlparse(raw.strip())
    except ValueError:
        return None
    if (u.scheme not in ("http", "https") or not u.netloc or u.username is not None
            or u.password is not None or "@" in u.netloc or u.path not in ("", "/") or u.query or u.fragment):
        return None
    scheme, netloc = u.scheme.lower(), u.netloc.lower()
    return f"{scheme}://{netloc}", netloc


class SessionTable:
    def __init__(self, clock=time.time, mono=time.monotonic) -> None:
        self._s: dict[str, tuple[Session, str]] = {}
        self._owner_counts: dict[str, tuple[dict[str, int], float]] = {}
        self._inits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._clock = clock
        self._mono = mono

    def _prune(self, now: float, mnow: float) -> None:
        for sid, (s, _) in list(self._s.items()):
            if now - s.last_seen > SESSION_IDLE:
                del self._s[sid]
        for ow, (_, last) in list(self._owner_counts.items()):
            if now - last > SESSION_IDLE and not any(o == ow for _, o in self._s.values()):
                del self._owner_counts[ow]
        cut = mnow - 60.0
        for ow, q in list(self._inits.items()):
            while q and q[0] < cut:
                q.popleft()
            if not q:
                del self._inits[ow]

    def open(self, owner: str) -> Session | None:
        with self._lock:
            now, mnow = self._clock(), self._mono()
            self._prune(now, mnow)
            q = self._inits.setdefault(owner, deque())
            if len(q) >= MAX_INITS_PER_MIN:
                return None
            q.append(mnow)
            mine = [sid for sid, (_, o) in self._s.items() if o == owner]
            if len(mine) >= MAX_SESSIONS_PER_OWNER:
                oldest = min(mine, key=lambda k: self._s[k][0].last_seen)
                del self._s[oldest]
            if len(self._s) >= MAX_SESSIONS:
                by_owner: dict[str, list[str]] = {}
                for sid, (_, o) in self._s.items():
                    by_owner.setdefault(o, []).append(sid)
                heaviest = max(by_owner, key=lambda o: len(by_owner[o]))
                oldest = min(by_owner[heaviest], key=lambda k: self._s[k][0].last_seen)
                del self._s[oldest]
            counts, _ = self._owner_counts.get(owner, ({}, now))
            self._owner_counts[owner] = (counts, now)
            s = Session(counts=counts, owner=owner, created=now, last_seen=now)
            self._s[s.id] = (s, owner)
            return s

    def get(self, sid: str, owner: str) -> Session | None:
        with self._lock:
            got = self._s.get(sid)
            if got is None or not hmac.compare_digest(got[1], owner):
                return None
            now = self._clock()
            if now - got[0].last_seen > SESSION_IDLE:
                del self._s[sid]
                return None
            self._owner_counts[owner] = (got[0].counts, now)
            return got[0]

    def close(self, sid: str, owner: str) -> bool:
        with self._lock:
            got = self._s.get(sid)
            if got is None or not hmac.compare_digest(got[1], owner):
                return False
            del self._s[sid]
            return True


ADMIN_PAGE = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gateway approvals</title><style>
:root{--bg:#fafaf9;--fg:#1c1917;--mut:#78716c;--card:#fff;--line:#e7e5e4;--ok:#15803d;--no:#b91c1c}
@media (prefers-color-scheme:dark){:root{--bg:#1c1917;--fg:#f5f5f4;--mut:#a8a29e;--card:#292524;--line:#44403c}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;padding:16px;max-width:820px;margin:auto}
.c{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:10px 0}
pre{white-space:pre-wrap;word-break:break-word;font-size:13px;color:var(--mut)}button{font:inherit;padding:6px 14px;border-radius:8px;border:1px solid var(--line);cursor:pointer;margin-right:8px}
button:disabled{opacity:.5;cursor:not-allowed}.err{color:var(--no);margin:8px 0;font-size:14px}
.y{background:var(--ok);color:#fff}.n{background:var(--no);color:#fff}input{font:inherit;padding:6px;width:100%;box-sizing:border-box}
</style></head><body><h1>Approvals</h1><p>Paste the admin token. It stays in this tab only.</p>
<input id="t" type="password" placeholder="admin token" autocomplete="off"><div id="err" class="err" role="alert"></div><div id="list"></div>
<script>
const t=document.getElementById('t'),L=document.getElementById('list'),E=document.getElementById('err'),B=location.pathname.replace(/\/$/,'')+'/approvals';
let timer=setInterval(load,5000);
function h(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML}
function stopPoll(){if(timer){clearInterval(timer);timer=null}}
function startPoll(){if(!timer)timer=setInterval(load,5000)}
async function load(){if(!t.value)return;try{const r=await fetch(B,{headers:{Authorization:'Bearer '+t.value}});
if(r.status===401||r.status===403){stopPoll();E.textContent='Not authorized (polling paused; update token to retry).';L.innerHTML='';return}
if(!r.ok){E.textContent='Failed to load approvals (HTTP '+r.status+').';return}
E.textContent='';const a=(await r.json()).approvals;
L.innerHTML=a.length?'':'<p>No approvals yet.</p>';for(const v of a.reverse()){const c=document.createElement('div');c.className='c';
c.innerHTML='<b>'+h(v.id)+'</b> · '+h(v.status)+' · '+h(v.server+'.'+v.tool)+'<br>'+h(v.reason)+'<pre>'+h(JSON.stringify(v.args,null,2))+'</pre>';
if(v.status==='pending'){for(const [lab,yes,cl] of [['Approve',true,'y'],['Deny',false,'n']]){const b=document.createElement('button');b.textContent=lab;b.className=cl;
b.onclick=async()=>{const btns=c.querySelectorAll('button');btns.forEach(x=>x.disabled=true);E.textContent='';
try{const pr=await fetch(B+'/'+encodeURIComponent(v.id),{method:'POST',headers:{Authorization:'Bearer '+t.value,'Content-Type':'application/json'},body:JSON.stringify({approve:yes})});
if(!pr.ok){const d=await pr.json().catch(()=>({}));E.textContent=d.error||('Request failed (HTTP '+pr.status+')');if(pr.status===401||pr.status===403)stopPoll();btns.forEach(x=>x.disabled=false);return}
await load()}catch(e){E.textContent='Network error sending decision.';btns.forEach(x=>x.disabled=false)}};c.appendChild(b)}}
L.appendChild(c)}}catch(e){E.textContent='Network error loading approvals.'}}
t.addEventListener('change',()=>{E.textContent='';if(t.value)startPoll();load()});
</script></body></html>"""


def make_handler(gw: Gateway, tokens: list[bytes], admin_tokens: list[bytes], loopback_only: bool,
                 allowed_origins: list[str], base_path: str = "/mcp"):
    sessions = SessionTable()
    if not tokens and not loopback_only:
        raise AuthConfigError(f"set {TOKENS_ENV} before serving beyond this computer")
    if set(tokens) & set(admin_tokens):
        raise AuthConfigError("client and admin tokens must be different")
    origins = {o.rstrip("/").lower() for o in allowed_origins if o.strip()}
    admin_base = base_path.rsplit("/", 1)[0] + "/admin" if base_path.count("/") > 1 else "/admin"

    class Handler(BaseHTTPRequestHandler):
        server_version = "vectocheck-gateway"
        protocol_version = "HTTP/1.1"
        timeout = 30

        def log_message(self, fmt, *args):
            pass

        # -- helpers
        def _origin_ok(self, origin: str) -> bool:
            parsed = _parse_origin(origin)
            if parsed is None:
                return False
            norm_origin, o_netloc = parsed
            host_hdr = (self.headers.get("Host") or "").strip()
            same_origin = bool(host_hdr) and o_netloc == host_hdr.lower() and (
                not loopback_only or _parse_host(o_netloc) in LOOPBACK)
            return norm_origin in origins or same_origin

        def _cors_headers(self) -> dict[str, str]:
            out: dict[str, str] = {}
            if origins:
                out["Vary"] = "Origin"
            origin = self.headers.get("Origin")
            if origin is not None and self._origin_ok(origin):
                out["Access-Control-Allow-Origin"] = origin.strip().rstrip("/")
                out["Access-Control-Expose-Headers"] = "Mcp-Session-Id"
                out["Vary"] = "Origin"
            return out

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

        def _send(self, code: int, body: Any = None, headers: dict | None = None, ctype: str = "application/json",
                  cors: bool = True):
            if code >= 400:
                self._drain_small_post_body()
            data = b"" if body is None else (body.encode("utf-8") if isinstance(body, str) else
                                            json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8"))
            self.send_response(code)
            if data:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                                 "connect-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Frame-Options", "DENY")
            hdrs = {**(self._cors_headers() if cors else {}), **(headers or {})}
            if self.close_connection:
                hdrs.setdefault("Connection", "close")
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if data:
                self.wfile.write(data)

        def _path(self) -> str:
            p = self.path.split("?", 1)[0]
            # Behind Vercel the same handler is reached as /api/mcp or, through a rewrite, /mcp.
            return p[4:] if p.startswith("/api/") else p

        def _guard(self) -> bool:
            """Origin and Host checks. Sends the refusal and returns False when they fail."""
            if loopback_only:
                host = _parse_host(self.headers.get("Host") or "")
                if host not in LOOPBACK:
                    self._send(403, {"error": "host not allowed"}, cors=False)
                    return False
            origin = self.headers.get("Origin")
            if origin is not None and not self._origin_ok(origin):
                self._send(403, {"error": "origin not allowed"}, cors=False)
                return False
            return True

        def _client(self) -> str | None:
            """Owner label for the caller, or None (and a 401 sent) when the token is missing or wrong."""
            if not tokens:
                return "local"
            t = _match(self.headers.get("Authorization"), tokens)
            if t is None:
                self._send(401, {"error": "missing or invalid bearer token"},
                           {"WWW-Authenticate": 'Bearer realm="vectocheck-gateway"'})
                return None
            return hashlib.sha256(t).hexdigest()

        def _admin(self) -> str | None:
            t = _match(self.headers.get("Authorization"), admin_tokens) if admin_tokens else None
            if t is None:
                self._send(401 if admin_tokens else 404, {"error": "admin token required" if admin_tokens else "not found"})
                return None
            return "admin:" + hashlib.sha256(t).hexdigest()[:12]

        def _body(self) -> Any:
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                self._send(415, {"error": "Content-Type must be application/json"})
                return ...
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._send(411, {"error": "Content-Length required"})
                return ...
            try:
                n = int(raw_len)
            except ValueError:
                n = -1
            if n < 0:
                self._send(400, {"error": "invalid Content-Length"})
                return ...
            if n > MAX_BODY:
                self._send(413, {"error": "body too large"})
                return ...
            self._body_read = True
            try:
                return _strict_json(self.rfile.read(n))
            except (ValueError, UnicodeDecodeError, RecursionError):
                self._send(400, err(None, -32700, "Parse error"))
                return ...

        # -- verbs
        def do_OPTIONS(self):
            if not self._guard():
                return
            hdrs = {"Allow": "GET, POST, DELETE, OPTIONS"}
            if self.headers.get("Origin") is not None:
                hdrs.update({
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, Mcp-Session-Id, Mcp-Protocol-Version",
                    "Access-Control-Max-Age": "86400",
                })
            self._send(204, None, hdrs)

        def do_GET(self):
            if not self._guard():
                return
            p = self._path()
            if p == "/healthz":
                with gw._lock:
                    pol = gw.policy
                    act_source = gw._activation_source
                    act_durable = gw._durable
                return self._send(200, {
                    "ok": True,
                    "gateway": gw.cfg.name,
                    "policy_sha256": pol.sha256,
                    "policy_version": pol.version,
                    "proof_required": gw.cfg.proof_required,
                    "proof_status": pol.proof_info.get("proof_status"),
                    "activation_source": act_source,
                    "durable": act_durable,
                })
            if p == base_path:
                return self._send(405, {"error": "this gateway does not open an SSE stream"}, {"Allow": "POST, DELETE, OPTIONS"})
            if p == admin_base and admin_tokens:
                return self._send(200, ADMIN_PAGE, ctype="text/html; charset=utf-8")
            if p == admin_base + "/approvals":
                if self._admin() is None:
                    return
                return self._send(200, {"approvals": gw.approvals.all()})
            self._send(404, {"error": "not found"})

        def do_DELETE(self):
            if not self._guard():
                return
            if self._path() != base_path:
                return self._send(404, {"error": "not found"})
            owner = self._client()
            if owner is None:
                return
            sid = self.headers.get("Mcp-Session-Id", "")
            self._send(204 if sessions.close(sid, owner) else 404)

        def do_POST(self):
            if not self._guard():
                return
            p = self._path()
            if p == admin_base + "/reload":
                return self._post_reload()
            if p.startswith(admin_base + "/approvals/"):
                return self._post_approval(p[len(admin_base + "/approvals/"):])
            if p != base_path:
                return self._send(404, {"error": "not found"})
            owner = self._client()
            if owner is None:
                return
            msg = self._body()
            if msg is ...:
                return
            batch = msg if isinstance(msg, list) else [msg]
            if not batch or len(batch) > 50:
                return self._send(400, err(None, -32600, "Invalid Request"))
            is_init = any(isinstance(m, dict) and m.get("method") == "initialize" for m in batch)
            headers = {}
            if is_init:
                if (len(batch) != 1 or not isinstance(batch[0], dict) or "id" not in batch[0]
                        or batch[0].get("jsonrpc") != "2.0"):
                    mid = batch[0].get("id") if len(batch) == 1 and isinstance(batch[0], dict) else None
                    return self._send(400, err(mid, -32600, "initialize must be a single request with an id"))
                p0 = {} if ("params" not in batch[0] or batch[0]["params"] is None) else batch[0]["params"]
                if not isinstance(p0, dict):
                    return self._send(400, err(batch[0].get("id"), -32602, "params must be an object"))
                session = sessions.open(owner)
                if session is None:
                    return self._send(429, err(batch[0].get("id"), -32000, "too many initialize requests"),
                                      {"Retry-After": "60"})
                headers["Mcp-Session-Id"] = session.id
            else:
                sid = self.headers.get("Mcp-Session-Id")
                if not sid:
                    return self._send(400, err(None, -32600, "Mcp-Session-Id header required; call initialize first"))
                session = sessions.get(sid, owner)
                if session is None:
                    return self._send(404, err(None, -32001, "session not found or expired; initialize again"))
            out = [r for r in (handle(gw, session, m) for m in batch) if r is not None]
            if not out:
                return self._send(202, None, headers)
            self._send(200, out if isinstance(msg, list) else out[0], headers)

        def _post_reload(self):
            by = self._admin()
            if by is None:
                return
            body = self._body()
            if body is ...:
                return
            if not isinstance(body, dict):
                return self._send(400, {"error": "reload body must be a JSON object"})
            unknown = set(body) - {"policy", "proof", "policy_sha256"}
            if unknown:
                return self._send(400, {"error": f"unknown reload keys: {sorted(unknown)}"})
            base_dir = gw.cfg.path.parent.resolve()

            def resolve_local(raw: Any, field: str) -> Path | None | object:
                if raw is None:
                    return None
                if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or Path(raw).is_absolute():
                    return ...
                try:
                    cand = (base_dir / raw).resolve()
                except (OSError, ValueError):
                    return ...
                if cand != base_dir and base_dir not in cand.parents:
                    return ...
                return cand

            pol_path = resolve_local(body.get("policy"), "policy")
            proof_path = resolve_local(body.get("proof"), "proof")
            if pol_path is ... or proof_path is ...:
                return self._send(400, {"error": "policy and proof paths must stay inside the gateway config directory"})
            sha = body.get("policy_sha256")
            if sha is not None and (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha)):
                return self._send(400, {"error": "policy_sha256 must be 64 lowercase hex characters"})
            res = gw.reload_policy(
                policy_path=pol_path,
                proof_path=proof_path,
                policy_sha256=sha,
                actor=by,
            )
            self._send(200 if res.ok else 409, res.as_dict())

        def _post_approval(self, aid: str):
            by = self._admin()
            if by is None:
                return
            body = self._body()
            if body is ...:
                return
            if not isinstance(body, dict) or not isinstance(body.get("approve"), bool):
                return self._send(400, {"error": 'body must be {"approve": true} or {"approve": false}'})
            try:
                v = gw.decide_approval(aid, body["approve"], by)
            except KeyError as e:
                return self._send(404, {"error": str(e)})
            except ValueError as e:
                return self._send(409, {"error": str(e)})
            self._send(200, {"approval": v})

    return Handler


def serve(gw: Gateway, host: str = "127.0.0.1", port: int = 8787, env: dict | None = None) -> ThreadingHTTPServer:
    env = os.environ if env is None else env
    tokens = parse_tokens(env.get(TOKENS_ENV), TOKENS_ENV)
    admin = parse_tokens(env.get(ADMIN_ENV), ADMIN_ENV)
    loopback = host in LOOPBACK
    handler = make_handler(gw, tokens, admin, loopback, gw.cfg.allowed_origins)
    return ThreadingHTTPServer((host, port), handler)
