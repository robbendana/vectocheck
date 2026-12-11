"""vectocheck-gateway.json: which policy guards which downstream servers.

{
  "name": "demo-gateway",
  "policy": "policy.air",                    # path relative to this file
  "policy_sha256": "<hex>",                  # optional pin: refuse to start if the policy changed
  "examples": "policy_examples.json",        # optional; `vectocheck gateway check` runs them
  "approval": "auto",                        # auto | elicit | queue | deny
  "approval_ttl_seconds": 900,
  "state_dir": ".vectocheck-gateway",        # audit log, approvals, tool pins
  "servers": {
    "mail": {"command": ["${PYTHON}", "mock_server.py", "mail"], "env": {"KEY": "${KEY}"}, "cwd": "."},
    "pay":  {"url": "https://example.com/mcp", "headers": {"Authorization": "Bearer ${PAY_TOKEN}"}}
  }
}

`${NAME}` is replaced from the gateway's environment (`${PYTHON}` is this Python). A missing
variable is an error, never an empty string. Server names are 1-32 characters of a-z, 0-9 and
`-`, so the exposed tool name `<server>__<tool>` always splits one way.
"""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from ..proof_bundle import PROOF_ENGINE_VERSION

SERVER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")
VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
APPROVAL_MODES = ("auto", "elicit", "queue", "deny")
SEP = "__"


class ConfigError(Exception):
    pass


def expand(value: str, env: dict[str, str] | None = None) -> str:
    env = os.environ if env is None else env

    def sub(m: re.Match) -> str:
        name = m.group(1)
        if name == "PYTHON":
            return sys.executable
        if name not in env:
            raise ConfigError(f"environment variable {name} is not set (used as ${{{name}}})")
        return env[name]
    return VAR_RE.sub(sub, value)


@dataclass
class ServerSpec:
    name: str
    command: list[str] | None = None
    cwd: Path | None = None
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    timeout: float = 60.0

    @property
    def kind(self) -> str:
        return "stdio" if self.command else "http"


@dataclass
class GatewayConfig:
    path: Path
    name: str
    policy_path: Path
    policy_sha256: str | None
    examples_path: Path | None
    approval: str
    approval_ttl: int
    state_dir: Path
    servers: dict[str, ServerSpec]
    allowed_origins: list[str]
    proof_required: bool = False
    proof_path: Path | None = None
    proof_engine_version: str = PROOF_ENGINE_VERSION
    proof_entry: str = "decide"


def _strmap(v: Any, what: str) -> dict[str, str]:
    if v is None:
        return {}
    if not isinstance(v, dict) or not all(isinstance(k, str) and isinstance(x, str) for k, x in v.items()):
        raise ConfigError(f"{what} must be an object of strings")
    return dict(v)


def load_config(path: Path | str, env: dict[str, str] | None = None, resolve_env: bool = True) -> GatewayConfig:
    p = Path(path).expanduser().resolve()
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"gateway config not found: {p}") from None
    except json.JSONDecodeError as e:
        raise ConfigError(f"{p.name} is not valid JSON: {e.msg} (line {e.lineno})") from None
    if not isinstance(raw, dict):
        raise ConfigError("the gateway config must be a JSON object")
    known = {"name", "policy", "policy_sha256", "examples", "approval", "approval_ttl_seconds", "state_dir",
             "servers", "allowed_origins", "proof_required", "proof", "proof_engine_version", "proof_entry", "$comment"}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError(f"unknown config keys: {sorted(unknown)}")
    base = p.parent
    if not isinstance(raw.get("policy"), str):
        raise ConfigError("`policy` must be the path of the policy .air file")
    sha = raw.get("policy_sha256")
    if sha is not None and (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha)):
        raise ConfigError("`policy_sha256` must be 64 lowercase hex characters")
    approval = raw.get("approval", "auto")
    if approval not in APPROVAL_MODES:
        raise ConfigError(f"`approval` must be one of {APPROVAL_MODES}")
    ttl = raw.get("approval_ttl_seconds", 900)
    if type(ttl) is not int or not (10 <= ttl <= 86400):
        raise ConfigError("`approval_ttl_seconds` must be a whole number from 10 to 86400")
    servers_raw = raw.get("servers")
    if not isinstance(servers_raw, dict) or not servers_raw:
        raise ConfigError("`servers` must name at least one downstream MCP server")
    servers: dict[str, ServerSpec] = {}
    x = (lambda s: expand(s, env)) if resolve_env else (lambda s: s)
    for name, s in servers_raw.items():
        if not SERVER_NAME_RE.match(name):
            raise ConfigError(f"server name {name!r} must be 1-32 characters of a-z, 0-9 and '-'")
        if not isinstance(s, dict):
            raise ConfigError(f"server {name!r} must be an object")
        bad = set(s) - {"command", "cwd", "env", "url", "headers", "timeout_seconds", "$comment"}
        if bad:
            raise ConfigError(f"server {name!r}: unknown keys {sorted(bad)}")
        has_cmd, has_url = "command" in s, "url" in s
        if has_cmd == has_url:
            raise ConfigError(f"server {name!r} needs exactly one of `command` (stdio) or `url` (HTTP)")
        timeout = s.get("timeout_seconds", 60)
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not (1 <= timeout <= 600):
            raise ConfigError(f"server {name!r}: `timeout_seconds` must be 1 to 600")
        spec = ServerSpec(name=name, timeout=float(timeout))
        if has_cmd:
            cmd = s["command"]
            if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) and c for c in cmd):
                raise ConfigError(f"server {name!r}: `command` must be a non-empty list of strings (no shell)")
            spec.command = [x(c) for c in cmd]
            cwd = s.get("cwd", ".")
            if not isinstance(cwd, str):
                raise ConfigError(f"server {name!r}: `cwd` must be a string")
            spec.cwd = (base / x(cwd)).resolve()
            spec.env = {k: x(v) for k, v in _strmap(s.get("env"), f"server {name!r} env").items()}
        else:
            url = s["url"]
            if not isinstance(url, str):
                raise ConfigError(f"server {name!r}: `url` must be a string")
            url = x(url)
            if resolve_env or "${" not in url:
                try:
                    u = urlparse(url)
                except ValueError:
                    raise ConfigError(f"server {name!r}: invalid `url`") from None
                local = u.hostname in ("127.0.0.1", "localhost", "::1")
                if u.scheme not in ("https", "http") or (u.scheme == "http" and not local) or not u.hostname:
                    raise ConfigError(f"server {name!r}: `url` must be https (plain http only for this computer)")
                if u.username is not None or u.password is not None or "@" in u.netloc or u.fragment or u.params:
                    raise ConfigError(f"server {name!r}: `url` must not contain credentials or fragments")
                if u.scheme == "https":
                    from .. import air as _air  # noqa: F401  (ensures vectocheck_runtime on sys.path)
                    from vectocheck_runtime.agent_harness import Err as RtErr, _vet_llm_endpoint
                    base_url = urlunparse(("https", u.netloc, u.path or "/", "", "", ""))
                    vet = _vet_llm_endpoint(base_url, allow_private_localhost=False, resolve_dns=resolve_env)
                    if isinstance(vet, RtErr):
                        raise ConfigError(f"server {name!r}: unsafe `url` ({vet.error})")
            spec.url = url
            spec.headers = {k: x(v) for k, v in _strmap(s.get("headers"), f"server {name!r} headers").items()}
        servers[name] = spec
    examples = raw.get("examples")
    if examples is not None and not isinstance(examples, str):
        raise ConfigError("`examples` must be a path")
    origins = raw.get("allowed_origins", [])
    if not isinstance(origins, list) or not all(isinstance(o, str) for o in origins):
        raise ConfigError("`allowed_origins` must be a list of origins like https://claude.ai")
    state = raw.get("state_dir", ".vectocheck-gateway")
    if not isinstance(state, str):
        raise ConfigError("`state_dir` must be a path")
    proof_required = raw.get("proof_required", False)
    if type(proof_required) is not bool:
        raise ConfigError("`proof_required` must be a boolean")
    proof_raw = raw.get("proof")
    if proof_raw is not None and (not isinstance(proof_raw, str) or not proof_raw.strip()):
        raise ConfigError("`proof` must be a non-empty path to a proof bundle JSON file")
    proof_engine_version = raw.get("proof_engine_version", PROOF_ENGINE_VERSION)
    if not isinstance(proof_engine_version, str) or not proof_engine_version.strip():
        raise ConfigError("`proof_engine_version` must be a non-empty string")
    proof_entry = raw.get("proof_entry", "decide")
    if proof_entry != "decide":
        raise ConfigError("`proof_entry` must be 'decide'")
    state_env = (env if env is not None else os.environ).get("VECTOCHECK_GATEWAY_STATE")
    return GatewayConfig(
        path=p, name=str(raw.get("name") or p.stem), policy_path=(base / raw["policy"]).resolve(),
        policy_sha256=sha, examples_path=(base / examples).resolve() if examples else None,
        approval=approval, approval_ttl=ttl,
        state_dir=Path(state_env).resolve() if state_env else (base / state).resolve(),
        servers=servers, allowed_origins=list(origins),
        proof_required=proof_required,
        proof_path=(base / proof_raw).resolve() if proof_raw else None,
        proof_engine_version=proof_engine_version,
        proof_entry=proof_entry)
