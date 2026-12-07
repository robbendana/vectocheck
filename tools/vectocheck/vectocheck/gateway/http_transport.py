"""MCP Streamable HTTP transport for the gateway: run it locally, or deploy it (see docs/GATEWAY.md).

  POST   /mcp                     JSON-RPC (one message or a batch); answers with application/json
  GET    /mcp                     405: the gateway never pushes messages, so there is no SSE stream
  DELETE /mcp                     ends the session named in Mcp-Session-Id
  GET    /healthz                 liveness and the policy's SHA-256
  GET    /admin                   small approvals page (needs the admin token)
  GET    /admin/approvals         pending and decided approvals (admin token)
  POST   /admin/approvals/<id>    {"approve": true|false} (admin token)

Security:
  * Bearer tokens. VECTOCHECK_GATEWAY_TOKENS (comma-separated) may call tools;
    VECTOCHECK_GATEWAY_ADMIN_TOKENS may only approve. Each token is at least 32 characters and
    compared in constant time. Without client tokens the gateway only listens on this computer.
  * Origin is checked on every request that carries one (DNS-rebinding defence); only origins in
    `allowed_origins` pass. On loopback the Host header must be loopback too.
  * Sessions are bound to the token that opened them, capped in number and expire when idle.
    Every request after initialize must name its session, so per-session budgets can't be reset
    by leaving the header off.
  * Bodies over 4 MB, non-JSON bodies and duplicate JSON keys are refused.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .core import Gateway, Session
from .protocol import err, handle

MAX_BODY = 4_000_000
MAX_SESSIONS = 1000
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


def _strict_json(raw: bytes) -> Any:
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    return json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes)


class SessionTable:
    def __init__(self) -> None:
        self._s: dict[str, tuple[Session, str]] = {}
        self._lock = threading.Lock()

    def open(self, owner: str) -> Session:
        with self._lock:
            now = time.time()
            for sid, (s, _) in list(self._s.items()):
                if now - s.last_seen > SESSION_IDLE:
                    del self._s[sid]
            if len(self._s) >= MAX_SESSIONS:
                oldest = min(self._s, key=lambda k: self._s[k][0].last_seen)
                del self._s[oldest]
            s = Session()
            self._s[s.id] = (s, owner)
            return s

    def get(self, sid: str, owner: str) -> Session | None:
        with self._lock:
            got = self._s.get(sid)
            if got is None or not hmac.compare_digest(got[1], owner):
                return None
            if time.time() - got[0].last_seen > SESSION_IDLE:
                del self._s[sid]
                return None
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
.y{background:var(--ok);color:#fff}.n{background:var(--no);color:#fff}input{font:inherit;padding:6px;width:100%;box-sizing:border-box}
</style></head><body><h1>Approvals</h1><p>Paste the admin token. It stays in this tab only.</p>
<input id="t" type="password" placeholder="admin token" autocomplete="off"><div id="list"></div>
<script>
const t=document.getElementById('t'),L=document.getElementById('list'),B=location.pathname.replace(/\/$/,'')+'/approvals';
function h(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML}
async function load(){if(!t.value)return;const r=await fetch(B,{headers:{Authorization:'Bearer '+t.value}});
if(!r.ok){L.innerHTML='<p>Not authorized.</p>';return}const a=(await r.json()).approvals;
L.innerHTML=a.length?'':'<p>No approvals yet.</p>';for(const v of a.reverse()){const c=document.createElement('div');c.className='c';
c.innerHTML='<b>'+h(v.id)+'</b> · '+h(v.status)+' · '+h(v.server+'.'+v.tool)+'<br>'+h(v.reason)+'<pre>'+h(JSON.stringify(v.args,null,2))+'</pre>';
if(v.status==='pending'){for(const [lab,yes,cl] of [['Approve',true,'y'],['Deny',false,'n']]){const b=document.createElement('button');b.textContent=lab;b.className=cl;
b.onclick=async()=>{await fetch(B+'/'+encodeURIComponent(v.id),{method:'POST',headers:{Authorization:'Bearer '+t.value,'Content-Type':'application/json'},body:JSON.stringify({approve:yes})});load()};c.appendChild(b)}}
L.appendChild(c)}}
t.addEventListener('change',load);setInterval(load,5000);
</script></body></html>"""


def make_handler(gw: Gateway, tokens: list[bytes], admin_tokens: list[bytes], loopback_only: bool,
                 allowed_origins: list[str], base_path: str = "/mcp"):
    sessions = SessionTable()
    if not tokens and not loopback_only:
        raise AuthConfigError(f"set {TOKENS_ENV} before serving beyond this computer")
    if set(tokens) & set(admin_tokens):
        raise AuthConfigError("client and admin tokens must be different")
    origins = {o.rstrip("/") for o in allowed_origins}
    admin_base = base_path.rsplit("/", 1)[0] + "/admin" if base_path.count("/") > 1 else "/admin"

    class Handler(BaseHTTPRequestHandler):
        server_version = "vectocheck-gateway"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        # -- helpers
        def _send(self, code: int, body: Any = None, headers: dict | None = None, ctype: str = "application/json"):
            data = b"" if body is None else (body.encode("utf-8") if isinstance(body, str) else
                                            json.dumps(body, ensure_ascii=False).encode("utf-8"))
            self.send_response(code)
            if data:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
                self.send_header("X-Frame-Options", "DENY")
            for k, v in (headers or {}).items():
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
            origin = self.headers.get("Origin")
            same_origin = origin is not None and origin.split("://", 1)[-1].rstrip("/") == (self.headers.get("Host") or "")
            if origin is not None and origin.rstrip("/") not in origins and not same_origin:
                self._send(403, {"error": "origin not allowed"})
                return False
            if loopback_only:
                host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
                if host not in LOOPBACK:
                    self._send(403, {"error": "host not allowed"})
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
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                self._send(415, {"error": "Content-Type must be application/json"})
                return ...
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                self._send(413, {"error": "body missing or too large"})
                return ...
            try:
                return _strict_json(self.rfile.read(n))
            except (ValueError, UnicodeDecodeError):
                self._send(400, err(None, -32700, "Parse error"))
                return ...

        # -- verbs
        def do_GET(self):
            if not self._guard():
                return
            p = self._path()
            if p == "/healthz":
                return self._send(200, {"ok": True, "gateway": gw.cfg.name, "policy_sha256": gw.policy.sha256})
            if p == base_path:
                return self._send(405, {"error": "this gateway does not open an SSE stream"}, {"Allow": "POST, DELETE"})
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
                if len(batch) != 1:
                    return self._send(400, err(None, -32600, "initialize must be sent alone"))
                session = sessions.open(owner)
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
