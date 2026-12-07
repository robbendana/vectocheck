"""Minimal Claude Messages API client on the standard library (VectoCheck allows no third-party
packages, so the official SDK cannot be used here).

Streams the response (server-sent events) so long drafting turns don't hit HTTP timeouts.
Credentials: ANTHROPIC_API_KEY (x-api-key) or ANTHROPIC_AUTH_TOKEN (Bearer). Never logged.
"""
from __future__ import annotations

import json
import os
import random
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Protocol

API_URL = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/") + "/v1/messages"
DEFAULT_MODEL = os.environ.get("VECTOCHECK_MODEL", "claude-opus-5-5")
FALLBACK_BETA = "server-side-fallback-2026-07-01"
RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}


class LLMError(Exception):
    pass


@dataclass
class Completion:
    text: str
    stop_reason: str | None = None
    model: str = ""
    usage: dict = field(default_factory=dict)


class LLM(Protocol):
    def complete(self, system: str, user: str) -> Completion: ...


def _auth_headers() -> dict[str, str]:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if key:
        return {"x-api-key": key}
    tok = os.environ.get("ANTHROPIC_AUTH_TOKEN")
    if tok:
        return {"authorization": f"Bearer {tok}"}
    raise LLMError("No Claude credentials: set ANTHROPIC_API_KEY (get one at https://console.anthropic.com).")


class ClaudeClient:
    """One-shot (stateless) requests: each drafting round is a fresh turn, so no history is replayed."""

    def __init__(self, model: str = DEFAULT_MODEL, effort: str = "high", max_tokens: int = 64_000,
                 timeout: float = 900.0, retries: int = 3, use_fallbacks: bool = True):
        self.model, self.effort, self.max_tokens = model, effort, max_tokens
        self.timeout, self.retries, self.use_fallbacks = timeout, retries, use_fallbacks

    def _body(self, system: str, user: str) -> dict:
        body = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "stream": True,
            # The system prompt (language reference + adapter catalog) is identical every round: cache it.
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": user}],
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": self.effort},
        }
        if self.use_fallbacks:
            body["fallbacks"] = "default"   # server-side fallback if the primary model declines
        return body

    def complete(self, system: str, user: str) -> Completion:
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                return self._once(system, user)
            except _Retryable as e:
                last = e
                time.sleep(min(2 ** attempt + random.random(), 30) if e.after is None else e.after)
            except _FallbackUnsupported:
                self.use_fallbacks = False
        raise LLMError(f"Claude API failed after {self.retries + 1} attempts: {last}")

    def _once(self, system: str, user: str) -> Completion:
        headers = {"content-type": "application/json", "anthropic-version": "2023-06-01", **_auth_headers()}
        if self.use_fallbacks:
            headers["anthropic-beta"] = FALLBACK_BETA
        req = urllib.request.Request(API_URL, data=json.dumps(self._body(system, user)).encode("utf-8"),
                                     headers=headers, method="POST")
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            detail = e.read(4000).decode("utf-8", "replace")
            if e.code == 400 and self.use_fallbacks and "fallback" in detail.lower():
                raise _FallbackUnsupported() from None
            if e.code in RETRY_STATUS:
                ra = e.headers.get("retry-after") if e.headers else None
                raise _Retryable(f"HTTP {e.code}", float(ra) if ra and ra.isdigit() else None) from None
            raise LLMError(f"Claude API HTTP {e.code}: {_error_message(detail)}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise _Retryable(f"network: {getattr(e, 'reason', e)}", None) from None
        with resp:
            return parse_sse(resp)


class _Retryable(Exception):
    def __init__(self, msg: str, after: float | None):
        super().__init__(msg)
        self.after = after


class _FallbackUnsupported(Exception):
    pass


def _error_message(detail: str) -> str:
    try:
        return json.loads(detail)["error"]["message"]
    except Exception:
        return detail[:500]


def parse_sse(lines) -> Completion:
    """Accumulates text deltas from a Messages API event stream. Thinking is not shown."""
    text: list[str] = []
    comp = Completion("")
    event = None
    for raw in lines:
        line = raw.decode("utf-8", "replace").rstrip("\r\n") if isinstance(raw, bytes) else raw.rstrip("\r\n")
        if line.startswith("event:"):
            event = line[6:].strip()
            continue
        if not line.startswith("data:"):
            continue
        try:
            data = json.loads(line[5:].strip())
        except json.JSONDecodeError:
            continue
        t = data.get("type", event)
        if t == "message_start":
            comp.model = data.get("message", {}).get("model", "")
            comp.usage.update(data.get("message", {}).get("usage", {}) or {})
        elif t == "content_block_delta":
            d = data.get("delta", {})
            if d.get("type") == "text_delta":
                text.append(d.get("text", ""))
        elif t == "message_delta":
            comp.stop_reason = data.get("delta", {}).get("stop_reason") or comp.stop_reason
            comp.usage.update(data.get("usage", {}) or {})
        elif t == "error":
            err = data.get("error", {})
            if err.get("type") in ("overloaded_error", "api_error", "rate_limit_error"):
                raise _Retryable(err.get("message", "stream error"), None)
            raise LLMError(f"Claude stream error: {err.get('message', data)}")
    comp.text = "".join(text)
    if comp.stop_reason == "refusal":
        raise LLMError("Claude declined this request (refusal). Try rephrasing the intent.")
    if comp.stop_reason == "max_tokens":
        raise LLMError("Claude's answer was cut off (max_tokens). Try a smaller intent or split it.")
    return comp


def default_completion_factory(cfg: dict) -> Callable[[str], str]:
    """Used by the llm.complete adapter at run time."""
    client = ClaudeClient(model=cfg.get("model", DEFAULT_MODEL), effort=cfg.get("effort", "medium"),
                          max_tokens=cfg.get("max_tokens", 4000), timeout=300.0)
    system = cfg.get("system", "Answer concisely in plain text.")
    return lambda prompt: client.complete(system, prompt).text


class FileExchangeLLM:
    """A model provider that talks through files instead of the API.

    For each request it writes `<dir>/request-NN.md` (system prompt in `system.md`, written once)
    and waits for `<dir>/response-NN.md`. A person, or another Claude session, writes the response.
    Useful with no API key, for offline demos, and for testing the loop with real drafts.
    """

    def __init__(self, exchange_dir, timeout: float = 3600.0, poll: float = 1.0):
        from pathlib import Path
        self.dir = Path(exchange_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.timeout, self.poll, self.n = timeout, poll, 0

    def complete(self, system: str, user: str) -> Completion:
        self.n += 1
        sysf = self.dir / "system.md"
        if not sysf.exists() or sysf.read_text(encoding="utf-8") != system:
            sysf.write_text(system, encoding="utf-8")
        req = self.dir / f"request-{self.n:02d}.md"
        resp = self.dir / f"response-{self.n:02d}.md"
        req.write_text(user, encoding="utf-8")
        print(f"  waiting for {resp} (request is in {req}, system prompt in {sysf})", flush=True)
        deadline = time.monotonic() + self.timeout
        while not resp.exists():
            if time.monotonic() > deadline:
                raise LLMError(f"no response file {resp} within {self.timeout:.0f}s")
            time.sleep(self.poll)
        time.sleep(0.2)  # let the writer finish
        return Completion(resp.read_text(encoding="utf-8"), "end_turn", "file-exchange")
