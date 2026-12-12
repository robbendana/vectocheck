"""The gateway itself, independent of transport.

`Gateway.list_tools()` returns the downstream tools under `<server>__<tool>` names.
`Gateway.call_tool(session, name, args, ask_human)` decides, audits, maybe asks a person,
forwards, audits again, and returns an MCP CallToolResult. It never raises.

Order of events for one call (each line is an audit record, written before the next step):
  Decision          policy verdict for (server, tool, args fingerprint)
  ApprovalRequested / ApprovalAnswered / ApprovalUsed     only for Ask
  Forwarded         downstream outcome and SHA-256 of the result (or DownstreamFailed)
If any audit write fails, the call is refused (or, after forwarding, reported as failed).
"""
from __future__ import annotations

from contextlib import ExitStack
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..air import sha256_text  # first: puts the verifier and runtime on sys.path if needed
from ..proof_bundle import BoundedReadError, MAX_SOURCE_BYTES, read_bounded_utf8_file  # noqa: E402
from vectocheck_runtime.agent_harness import Err as RtErr  # noqa: E402
from vectocheck_runtime.agent_harness import HashChainedAuditLog  # noqa: E402
from .config import SEP, GatewayConfig
from .downstream import DownstreamError, connect
from .policy import (
    Decision,
    Policy,
    PolicyActivationError,
    PolicyError,
    call_fingerprint,
    load_verified_policy,
)

TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
PINS_FILE = "vectocheck-gateway.pins.json"
ACTIVE_POLICY_FILE = "active_policy.json"
ACTIVE_POLICY_SCHEMA = "vectocheck-gateway-active/1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
CLIP = 300
AUDIT_KEY_ENV = "VECTOCHECK_AUDIT_KEY"

INSTRUCTIONS = (
    "These tools reach their servers through the VectoCheck gateway. A verified policy contract decides every "
    "call: it is allowed, blocked with a reason, or held for a person's approval. If a result says approval is "
    "pending, tell the person the approval id and what it is for, wait for them, then call the tool again with "
    "exactly the same arguments. Do not try to work around a blocked call with a different tool."
)


def _fsync_dir_best_effort(directory: Path) -> None:
    """Flush directory metadata on POSIX after rename/unlink so durable state survives crash."""
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _clip(v: Any) -> Any:
    if isinstance(v, str):
        return v if len(v) <= CLIP else v[:CLIP] + f"...(+{len(v) - CLIP})"
    if isinstance(v, list):
        return [_clip(x) for x in v[:20]]
    if isinstance(v, dict):
        return {str(k)[:64]: _clip(x) for k, x in list(v.items())[:30]}
    return v


def tool_digest(tool: dict) -> str:
    keep = {k: tool.get(k) for k in ("name", "description", "inputSchema", "outputSchema", "annotations")}
    return sha256_text(json.dumps(keep, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def text_result(text: str, is_error: bool = True, **structured: Any) -> dict:
    out: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured:
        out["structuredContent"] = {"report": text, **structured}
    return out


@dataclass
class Session:
    id: str = field(default_factory=lambda: secrets.token_hex(8))
    counts: dict[str, int] = field(default_factory=dict)
    owner: str = ""
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    # One call at a time per session, from decision to forwarded result, so parallel requests
    # can't all be decided against the same calls_so_far and overrun a budget.
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)


# ------------------------------------------------------------------ approvals (file, cross-process)
_FILE_LOCKS_GUARD = threading.Lock()
_FILE_LOCKS: dict[str, threading.Lock] = {}


def _thread_lock_for(path: Path) -> threading.Lock:
    key = os.path.normcase(os.path.abspath(os.fspath(path)))
    with _FILE_LOCKS_GUARD:
        lk = _FILE_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _FILE_LOCKS[key] = lk
        return lk


class _FileLock:
    """O_EXCL lock file: works on Linux, macOS and Windows with the standard library only."""

    def __init__(self, path: Path, stale: float = 30.0):
        self.path = path
        self.stale = stale
        self._tlock = _thread_lock_for(path)

    def __enter__(self):
        self._tlock.acquire()
        deadline = time.time() + 10
        try:
            while True:
                try:
                    fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                    os.close(fd)
                    return self
                except (FileExistsError, PermissionError) as exc:
                    try:
                        if time.time() - self.path.stat().st_mtime > self.stale:
                            self.path.unlink()
                            continue
                    except (FileNotFoundError, PermissionError):
                        pass
                    if time.time() > deadline:
                        if isinstance(exc, PermissionError):
                            raise
                        raise TimeoutError(f"could not lock {self.path}")
                    time.sleep(0.02)
        except BaseException:
            self._tlock.release()
            raise

    def __exit__(self, *exc):
        try:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
        finally:
            self._tlock.release()


class ApprovalStore:
    """Pending and decided approvals in <state>/approvals.json. An approval is bound to the call's
    fingerprint (server, tool, exact arguments), expires, and is used at most once."""

    def __init__(self, state_dir: Path, ttl: int):
        self.path = state_dir / "approvals.json"
        self.lock = _FileLock(state_dir / "approvals.lock")
        self.ttl = ttl

    def _load(self) -> dict[str, dict]:
        if not self.path.exists():
            return {}
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save(self, d: dict[str, dict]) -> None:
        now = time.time()
        d = {k: v for k, v in d.items() if v.get("expires", 0) > now - 86400}  # keep a day of history
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
        os.replace(tmp, self.path)

    def all(self) -> list[dict]:
        with self.lock:
            d = self._load()
        now = time.time()
        for v in d.values():
            if v["status"] == "pending" and v["expires"] <= now:
                v["status"] = "expired"
        return sorted(d.values(), key=lambda v: v["created"])

    def request(self, fp: str, server: str, tool: str, args: Any, reason: str, session: str, owner: str = "") -> dict:
        now = time.time()
        with self.lock:
            d = self._load()
            for v in d.values():
                if (v["fingerprint"] == fp and v.get("session") == session and v.get("owner", "") == owner
                        and v["status"] == "pending" and v["expires"] > now):
                    return v
            aid = secrets.token_hex(4).upper()
            while aid in d:
                aid = secrets.token_hex(4).upper()
            v = {"id": aid, "fingerprint": fp, "server": server, "tool": tool, "args": _clip(args),
                 "reason": reason, "session": session, "owner": owner, "status": "pending", "created": now,
                 "expires": now + self.ttl}
            d[aid] = v
            self._save(d)
            return v

    def take_granted(self, fp: str, session: str = "", owner: str = "") -> dict | None:
        """Consume an approved, unexpired approval for exactly this call, session, and owner, if there is one."""
        now = time.time()
        with self.lock:
            d = self._load()
            for v in d.values():
                if (v["fingerprint"] == fp and v.get("session") == session and v.get("owner", "") == owner
                        and v["status"] == "approved" and v["expires"] > now):
                    v["status"] = "used"
                    v["used_at"] = now
                    self._save(d)
                    return v
            return None

    def denied(self, fp: str, session: str = "", owner: str = "") -> dict | None:
        now = time.time()
        with self.lock:
            for v in self._load().values():
                if (v["fingerprint"] == fp and v.get("session") == session and v.get("owner", "") == owner
                        and v["status"] == "denied" and v["expires"] > now):
                    return v
        return None

    def decide(self, aid: str, approve: bool, by: str) -> dict:
        now = time.time()
        with self.lock:
            d = self._load()
            v = d.get(aid.strip().upper())
            if v is None:
                raise KeyError(f"no approval with id {aid}")
            if v["status"] != "pending":
                raise ValueError(f"approval {v['id']} is already {v['status']}")
            if v["expires"] <= now:
                raise ValueError(f"approval {v['id']} has expired; ask the AI to try again")
            v["status"] = "approved" if approve else "denied"
            v["decided_by"] = by
            v["decided_at"] = now
            self._save(d)
            return v


# ------------------------------------------------------------------ gateway
AskHuman = Callable[[str, dict], "bool | None"]


@dataclass(frozen=True)
class ReloadResult:
    ok: bool
    reason_code: str
    reason: str
    active_policy: str
    active_policy_version: str
    active_policy_sha256: str
    previous_policy_version: str
    previous_policy_sha256: str
    proof_required: bool
    proof_status: str
    proof_scope: str | None = None
    proof_engine_version: str | None = None
    activation_source: str = "boot_config"
    durable: bool = False
    recovery_required: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "active_policy": self.active_policy,
            "active_policy_version": self.active_policy_version,
            "active_policy_sha256": self.active_policy_sha256,
            "previous_policy_version": self.previous_policy_version,
            "previous_policy_sha256": self.previous_policy_sha256,
            "proof_required": self.proof_required,
            "proof_status": self.proof_status,
            "proof_scope": self.proof_scope,
            "proof_engine_version": self.proof_engine_version,
            "activation_source": self.activation_source,
            "durable": self.durable,
            "recovery_required": self.recovery_required,
        }


@dataclass(frozen=True)
class _ActivePolicyState:
    policy_path: Path
    proof_path: Path | None
    policy_sha256: str
    policy_version: str
    proof_required: bool
    proof_engine_version: str
    promotion_id: str | None = None
    commit_state: str = "committed"
    previous_state: "_ActivePolicyState | None" = None
    raw_dict: dict[str, Any] = field(default_factory=dict)


class Gateway:
    def __init__(self, cfg: GatewayConfig, connect_fn: Callable = connect, audit_key: bytes | None = None):
        self.cfg = cfg
        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self._active_state_lock = _FileLock(cfg.state_dir / "active_policy.lock")
        self._recovery_required: bool = False
        self._recovery_reason: str = ""
        self._recovery_promotion_id: str | None = None
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        if audit_key is None:
            key_hex = os.environ.get(AUDIT_KEY_ENV, "").strip()
            audit_key = bytes.fromhex(key_hex) if key_hex else None
        self.audit_log = HashChainedAuditLog(
            cfg.state_dir / "audit.jsonl",
            hmac_key=audit_key,
            defer_anchor_sync=True,
        )
        boot_policy_path = cfg.policy_path
        boot_proof_path = cfg.proof_path
        boot_policy_sha256 = cfg.policy_sha256
        boot_source = "boot_config"
        boot_durable = False
        try:
            promoted = self._load_and_recover_active_state()
            if promoted is not None:
                boot_policy_path = promoted.policy_path
                boot_proof_path = promoted.proof_path
                boot_policy_sha256 = promoted.policy_sha256
                boot_source = "promoted_state"
                boot_durable = True
            self.policy: Policy = load_verified_policy(
                boot_policy_path,
                proof_required=cfg.proof_required,
                proof_path=boot_proof_path,
                expected_engine_version=cfg.proof_engine_version,
                entry=cfg.proof_entry,
                policy_sha256=boot_policy_sha256,
            )
        except PolicyError as exc:
            rcode = getattr(exc, "reason_code", "POLICY_INVALID")
            self.audit({
                "event": "PolicyActivationRejected",
                "gateway": cfg.name,
                "policy_file": boot_policy_path.name,
                "proof_required": cfg.proof_required,
                "activation_source": boot_source,
                "durable": boot_durable,
                "reason_code": rcode,
                "reason": _clip(str(exc)),
            })
            raise
        self.approvals = ApprovalStore(cfg.state_dir, cfg.approval_ttl)
        self._active_policy_path: Path = boot_policy_path
        self._active_proof_path: Path | None = boot_proof_path
        self._activation_source: str = boot_source
        self._durable: bool = boot_durable
        self._connect = connect_fn
        self._clients: dict[str, Any] = {}
        self._catalog: dict[str, tuple[str, str, dict]] = {}
        self._last_scan: float = 0.0
        self.pins = self._load_pins()
        if not self.audit({
            "event": "GatewayStarted",
            "gateway": cfg.name,
            "policy": self.policy.module_name,
            "policy_version": self.policy.version,
            "policy_sha256": self.policy.sha256,
            "proof_required": cfg.proof_required,
            "proof_status": self.policy.proof_info.get("proof_status"),
            "proof_scope": self.policy.proof_info.get("proof_scope"),
            "proof_engine_version": self.policy.proof_info.get("proof_engine_version"),
            "obligation_count": self.policy.proof_info.get("obligation_count", 0),
            "activation_source": self._activation_source,
            "durable": self._durable,
            "servers": sorted(cfg.servers),
            "approval": cfg.approval,
            "pinned": self.pins is not None,
        }):
            raise RuntimeError("could not write the audit log; refusing to start")

    # -- audit & recovery gating
    def _enter_recovery_required(self, reason: str, promotion_id: str | None = None) -> None:
        self._recovery_required = True
        self._recovery_reason = reason
        if promotion_id is not None:
            self._recovery_promotion_id = promotion_id

    def _audit_blocked_result(self, fallback_msg: str) -> dict:
        with self._lock:
            if self._recovery_required:
                return text_result(
                    f"Blocked: uncertain audit log write ({self._recovery_reason}); "
                    "recovery required before further actions.",
                    verdict="blocked",
                    reason_code="RECOVERY_REQUIRED",
                    recovery_required=True,
                )
        return text_result(fallback_msg)

    def audit(self, event: dict) -> bool:
        with self._lock:
            res = self.audit_log.append(event)
            if isinstance(res, RtErr):
                if getattr(self.audit_log, "audit_write_uncertain", False) and not self._recovery_required:
                    self._enter_recovery_required(
                        f"uncertain audit write while recording {event.get('event', 'event')} ({res.error})"
                    )
                return False
            return True

    # -- pins
    @property
    def pins_path(self) -> Path:
        return self.cfg.path.parent / PINS_FILE

    def _load_pins(self) -> dict[str, str] | None:
        p = self.pins_path
        if not p.exists():
            return None
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            tools = d["tools"]
            assert isinstance(tools, dict) and all(isinstance(v, str) for v in tools.values())
            return dict(tools)
        except Exception:
            raise PolicyError(f"{p.name} is unreadable; delete it and run `vectocheck gateway lock` again") from None

    def write_pins(self) -> dict[str, str]:
        tools = {name: tool_digest(t) for name, (_, _, t) in self._scan(enforce_pins=False).items()}
        self.pins_path.write_text(json.dumps({"comment": "SHA-256 of each downstream tool definition, from "
                                              "`vectocheck gateway lock`. Tools that are new or changed are hidden "
                                              "and refused until you re-lock.", "tools": tools},
                                             indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        self.pins = tools
        return tools

    # -- downstream
    def client(self, server: str):
        with self._lock:
            c = self._clients.get(server)
            if c is None:
                c = self._connect(self.cfg.servers[server])
                self._clients[server] = c
            return c

    def _drop(self, server: str) -> None:
        with self._lock:
            c = self._clients.pop(server, None)
        if c is not None:
            try:
                c.close()
            except Exception:
                pass

    def _scan(self, enforce_pins: bool = True, preserve_on_error: bool = False) -> dict[str, tuple[str, str, dict]]:
        catalog: dict[str, tuple[str, str, dict]] = {}
        with self._lock:
            prev_catalog = dict(self._catalog)
        for server in self.cfg.servers:
            try:
                tools = self.client(server).list_tools()
            except Exception as e:
                self._drop(server)
                if not self.audit({"event": "DownstreamUnavailable", "server": server, "error": _clip(str(e))}):
                    raise RuntimeError("could not write the audit log") from None
                if preserve_on_error:
                    for exposed, entry in prev_catalog.items():
                        if entry[0] == server:
                            if enforce_pins and self.pins is not None and self.pins.get(exposed) != tool_digest(entry[2]):
                                continue
                            catalog[exposed] = entry
                continue
            for t in tools:
                exposed = f"{server}{SEP}{t['name']}"
                if not TOOL_NAME_RE.match(exposed):
                    if not self.audit({"event": "ToolSkipped", "server": server, "tool": _clip(t["name"]),
                                       "why": "name is not a valid MCP tool name"}):
                        raise RuntimeError("could not write the audit log")
                    continue
                if enforce_pins and self.pins is not None:
                    want = self.pins.get(exposed)
                    if want != tool_digest(t):
                        if not self.audit({"event": "ToolPinMismatch", "server": server, "tool": t["name"],
                                           "why": "new tool" if want is None else "definition changed since lock"}):
                            raise RuntimeError("could not write the audit log")
                        continue
                catalog[exposed] = (server, t["name"], t)
        return catalog

    def list_tools(self) -> list[dict]:
        catalog = self._scan(preserve_on_error=True)
        with self._lock:
            self._catalog = catalog
            self._last_scan = time.monotonic()
        out = []
        for exposed, (server, _, t) in catalog.items():
            d = {k: v for k, v in t.items() if k in ("description", "inputSchema", "outputSchema", "annotations", "title")}
            d["name"] = exposed
            d["description"] = f"[{server} via VectoCheck gateway] " + str(t.get("description") or "")
            d.setdefault("inputSchema", {"type": "object"})
            out.append(d)
        return out

    # -- the call path
    def call_tool(self, session: Session, name: Any, args: Any, ask_human: AskHuman | None = None) -> dict:
        try:
            with session.lock:
                return self._call(session, name, args, ask_human)
        except Exception as e:  # fail closed, never crash a transport
            self.audit({"event": "GatewayFault", "session": session.id, "error": f"{type(e).__name__}: {_clip(str(e))}"})
            return self._audit_blocked_result(
                f"Blocked: the gateway failed ({type(e).__name__}); nothing was forwarded."
            )

    def _call(self, session: Session, name: Any, args: Any, ask_human: AskHuman | None) -> dict:
        session.last_seen = time.time()
        with self._lock:
            if self._recovery_required:
                return text_result(
                    f"Blocked: recovery required ({self._recovery_reason}); "
                    "policy-controlled actions are paused until state and audit are reconciled.",
                    verdict="blocked",
                    reason_code="RECOVERY_REQUIRED",
                    recovery_required=True,
                )
        if not isinstance(name, str) or SEP not in name:
            return text_result(f"Unknown tool {str(name)[:80]!r}.")
        if args is None:
            args = {}
        with self._lock:
            known = name in self._catalog
            can_refresh = self._last_scan == 0.0 or (time.monotonic() - self._last_scan) >= 10.0
        if not known and can_refresh:
            self.list_tools()  # the client may call without listing first (rate-bounded)
            with self._lock:
                known = name in self._catalog
        if not known:
            if not self.audit({"event": "Decision", "session": session.id, "tool_name": _clip(name), "verdict": "block",
                               "reason": "not an exposed tool"}):
                return self._audit_blocked_result("Blocked: the audit log could not be written, so nothing was forwarded.")
            return text_result(f"Blocked: {name[:80]!r} is not a tool this gateway exposes.")
        with self._lock:
            server, tool, _ = self._catalog[name]
            active_policy = self.policy
        key = f"{server}{SEP}{tool}"
        fp = call_fingerprint(server, tool, args)
        if not isinstance(args, dict):
            decision = Decision("block", "BadArguments: tool arguments must be a JSON object")
        else:
            decision = active_policy.decide(server, tool, args, session.counts.get(key, 0))
        if not self.audit({"event": "Decision", "session": session.id, "server": server, "tool": tool,
                           "fingerprint": fp, "args": _clip(args), "calls_so_far": session.counts.get(key, 0),
                           "verdict": decision.verdict, "reason": _clip(decision.reason),
                           "policy_sha256": active_policy.sha256,
                           "policy_version": active_policy.version}):
            return self._audit_blocked_result("Blocked: the audit log could not be written, so nothing was forwarded.")
        if decision.verdict == "block":
            return text_result(f"Blocked by the VectoCheck policy: {decision.reason}",
                               verdict="block", reason=decision.reason)
        if decision.verdict == "ask":
            held = self._approve(session, server, tool, args, fp, decision, ask_human)
            if held is not None:
                return held
        return self._forward(session, server, tool, args, fp, key)

    def _approve(self, session, server, tool, args, fp, decision, ask_human) -> dict | None:
        """None means approved and the call may go ahead; otherwise the result to return."""
        mode = self.cfg.approval
        if mode == "auto":
            mode = "elicit" if ask_human is not None else "queue"
        if mode == "deny":
            if not self.audit({"event": "ApprovalAnswered", "session": session.id, "fingerprint": fp, "approved": False,
                               "via": "deny-mode"}):
                return self._audit_blocked_result("Blocked: the audit log could not be written.")
            return text_result(f"Blocked: this call needs a person's approval ({decision.reason}), and this gateway "
                               "is set to refuse such calls.", verdict="ask", reason=decision.reason)
        if mode == "elicit":
            if ask_human is None:
                return text_result("Blocked: this call needs approval, but the client cannot ask the person.",
                                   verdict="ask", reason=decision.reason)
            if not self.audit({"event": "ApprovalRequested", "session": session.id, "fingerprint": fp,
                               "via": "elicit", "reason": _clip(decision.reason)}):
                return self._audit_blocked_result("Blocked: the audit log could not be written.")
            msg = (f"VectoCheck policy: {decision.reason}\n\nTool: {server}.{tool}\nArguments:\n"
                   + json.dumps(args, indent=2, ensure_ascii=False)[:2000])
            try:
                answer = ask_human(msg, {"server": server, "tool": tool, "reason": decision.reason})
            except Exception:
                answer = None
            approved = answer is True
            if not self.audit({"event": "ApprovalAnswered", "session": session.id, "fingerprint": fp,
                               "approved": approved, "via": "elicit",
                               "answer": "approve" if approved else ("decline" if answer is False else "none")}):
                return self._audit_blocked_result("Blocked: the audit log could not be written.")
            if not approved:
                return text_result(f"Blocked: the person did not approve this call ({decision.reason}).",
                                   verdict="denied", reason=decision.reason)
            return None
        # queue
        granted = self.approvals.take_granted(fp, session.id, session.owner)
        if granted is not None:
            if not self.audit({"event": "ApprovalUsed", "session": session.id, "fingerprint": fp,
                               "approval_id": granted["id"], "decided_by": granted.get("decided_by", "?")}):
                return self._audit_blocked_result("Blocked: the audit log could not be written.")
            return None
        denied = self.approvals.denied(fp, session.id, session.owner)
        if denied is not None:
            return text_result(f"Blocked: the person denied approval {denied['id']} for this exact call.",
                               verdict="denied", approval_id=denied["id"])
        pending = self.approvals.request(fp, server, tool, args, decision.reason, session.id, session.owner)
        if not self.audit({"event": "ApprovalRequested", "session": session.id, "fingerprint": fp, "via": "queue",
                           "approval_id": pending["id"], "reason": _clip(decision.reason)}):
            return self._audit_blocked_result("Blocked: the audit log could not be written.")
        mins = max(1, int((pending["expires"] - time.time()) // 60))
        return text_result(
            f"Held for approval (id {pending['id']}): {decision.reason}. Nothing was sent. Ask the person to approve "
            f"it with `vectocheck gateway approve {self.cfg.path.name} {pending['id']}` (or on the gateway's /admin page), then "
            f"call this tool again with exactly the same arguments within {mins} minutes.",
            verdict="pending", approval_id=pending["id"], reason=decision.reason)

    def _forward(self, session, server, tool, args, fp, key) -> dict:
        try:
            res = self.client(server).call_tool(tool, args)
        except DownstreamError as e:
            self._drop(server)
            if not self.audit({"event": "DownstreamFailed", "session": session.id, "server": server, "tool": tool,
                               "fingerprint": fp, "error": _clip(str(e))}):
                return self._audit_blocked_result("Blocked: the call failed and the audit log could not be written.")
            return text_result(f"The call was allowed, but {server} failed: {str(e)[:300]}")
        session.counts[key] = session.counts.get(key, 0) + 1
        digest = sha256_text(json.dumps(res, sort_keys=True, ensure_ascii=False, default=str))
        if not self.audit({"event": "Forwarded", "session": session.id, "server": server, "tool": tool,
                           "fingerprint": fp, "is_error": bool(res.get("isError")), "result_sha256": digest}):
            return self._audit_blocked_result("The call ran, but the audit log could not be written; treat this session as failed.")
        return res

    # -- admin & policy reload / durable promotion
    @property
    def active_state_path(self) -> Path:
        return self.cfg.state_dir / ACTIVE_POLICY_FILE

    def _allowed_policy_roots(self) -> list[Path]:
        roots = [self.cfg.path.parent.resolve(), self.cfg.policy_path.resolve().parent]
        if self.cfg.proof_path is not None:
            roots.append(self.cfg.proof_path.resolve().parent)
        return roots

    def _encode_state_path(self, p: Path) -> str:
        config_root = self.cfg.path.parent.resolve()
        rp = p.resolve()
        if rp == config_root or config_root in rp.parents:
            return rp.relative_to(config_root).as_posix()
        return str(rp)

    def _resolve_state_path(self, raw: Any, label: str) -> Path:
        if type(raw) is not str or not raw.strip() or "\x00" in raw:
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", f"durable active state invalid {label}")
        config_root = self.cfg.path.parent.resolve()
        cand = Path(raw)
        try:
            if not cand.is_absolute():
                resolved = (config_root / cand).resolve()
                allowed = [config_root]
            else:
                resolved = cand.resolve()
                allowed = self._allowed_policy_roots()
        except (OSError, ValueError) as e:
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", f"durable active state invalid {label}: {e}") from None
        if not any(resolved == r or r in resolved.parents for r in allowed):
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", f"durable active state {label} escapes allowed directory: {raw}")
        return resolved

    def _parse_state_record(self, data: Any, *, allow_pending: bool) -> _ActivePolicyState:
        if not isinstance(data, dict) or data.get("schema") != ACTIVE_POLICY_SCHEMA:
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", f"durable active state schema must be {ACTIVE_POLICY_SCHEMA!r}")
        sha = data.get("policy_sha256")
        if type(sha) is not str or not _HEX64_RE.match(sha):
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", "durable active state missing valid 64-hex policy_sha256")
        ver = data.get("policy_version")
        eng = data.get("proof_engine_version")
        pr = data.get("proof_required")
        if type(ver) is not str or not ver or type(eng) is not str or not eng or type(pr) is not bool:
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", "durable active state missing required metadata fields")
        pol_path = self._resolve_state_path(data.get("policy_path"), "policy_path")
        raw_proof = data.get("proof_path")
        if self.cfg.proof_required:
            if not pr or raw_proof is None:
                raise PolicyActivationError("ACTIVE_STATE_CORRUPT", "proof_required is enabled, but durable active state has no proof_path")
            proof_path: Path | None = self._resolve_state_path(raw_proof, "proof_path")
        else:
            proof_path = self._resolve_state_path(raw_proof, "proof_path") if raw_proof is not None else None

        commit_state = data.get("commit_state", "committed")
        allowed_states = ("committed", "pending_audit", "recovery_required") if allow_pending else ("committed",)
        if type(commit_state) is not str or commit_state not in allowed_states:
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", f"durable active state invalid commit_state {commit_state!r}")

        prom_id = data.get("promotion_id")
        if commit_state in ("pending_audit", "recovery_required"):
            if type(prom_id) is not str or not prom_id.strip():
                raise PolicyActivationError("ACTIVE_STATE_CORRUPT", f"{commit_state} state missing valid promotion_id")
        elif prom_id is not None and (type(prom_id) is not str or not prom_id.strip()):
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", "durable active state invalid promotion_id")

        raw_prev = data.get("previous_state")
        prev_parsed: _ActivePolicyState | None = None
        if commit_state in ("pending_audit", "recovery_required"):
            if raw_prev is not None:
                prev_parsed = self._parse_state_record(raw_prev, allow_pending=False)
        elif raw_prev is not None:
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", "committed active state must not carry previous_state")

        recovery_cause = data.get("recovery_cause")
        if recovery_cause is not None and (type(recovery_cause) is not str or not recovery_cause.strip()):
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", "durable active state invalid recovery_cause")

        clean_dict: dict[str, Any] = {
            "schema": ACTIVE_POLICY_SCHEMA,
            "policy_path": data.get("policy_path"),
            "proof_path": raw_proof,
            "policy_sha256": sha,
            "policy_version": ver,
            "proof_required": pr,
            "proof_engine_version": eng,
            "commit_state": commit_state,
        }
        if prom_id is not None:
            clean_dict["promotion_id"] = prom_id
        if recovery_cause is not None:
            clean_dict["recovery_cause"] = recovery_cause
        for meta_k in ("promoted_by", "promoted_at"):
            if meta_k in data:
                clean_dict[meta_k] = data[meta_k]
        if prev_parsed is not None:
            clean_dict["previous_state"] = prev_parsed.raw_dict

        return _ActivePolicyState(
            policy_path=pol_path,
            proof_path=proof_path,
            policy_sha256=sha,
            policy_version=ver,
            proof_required=pr,
            proof_engine_version=eng,
            promotion_id=prom_id,
            commit_state=commit_state,
            previous_state=prev_parsed,
            raw_dict=clean_dict,
        )

    def _encode_payload(
        self,
        pol_path: Path,
        proof_path: Path | None,
        policy_sha256: str,
        policy_version: str,
        actor: str,
        *,
        promotion_id: str | None,
        commit_state: str,
        previous_state: dict[str, Any] | None = None,
        recovery_cause: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": ACTIVE_POLICY_SCHEMA,
            "policy_path": self._encode_state_path(pol_path),
            "proof_path": self._encode_state_path(proof_path) if proof_path is not None else None,
            "policy_sha256": policy_sha256,
            "policy_version": policy_version,
            "proof_required": self.cfg.proof_required,
            "proof_engine_version": self.cfg.proof_engine_version,
            "commit_state": commit_state,
            "promoted_by": actor,
            "promoted_at": round(time.time(), 6),
        }
        if promotion_id is not None:
            payload["promotion_id"] = promotion_id
        if recovery_cause is not None:
            payload["recovery_cause"] = recovery_cause
        if previous_state is not None:
            payload["previous_state"] = previous_state
        return payload

    def _write_state_bytes(self, raw: bytes) -> None:
        tmp = self.active_state_path.with_suffix(".tmp")
        try:
            with open(tmp, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.active_state_path)
            _fsync_dir_best_effort(self.active_state_path.parent)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _remove_state_file(self) -> None:
        try:
            self.active_state_path.unlink(missing_ok=True)
        finally:
            _fsync_dir_best_effort(self.active_state_path.parent)

    def _read_active_state_unlocked(self) -> _ActivePolicyState | None:
        p = self.active_state_path
        try:
            text, _ = read_bounded_utf8_file(
                p,
                max_bytes=MAX_SOURCE_BYTES,
                label="durable active policy state",
                missing_code="ACTIVE_STATE_MISSING",
                unreadable_code="ACTIVE_STATE_CORRUPT",
                oversize_code="ACTIVE_STATE_CORRUPT",
            )
        except BoundedReadError as e:
            if e.reason_code == "ACTIVE_STATE_MISSING":
                return None
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", e.reason) from None
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, RecursionError, ValueError) as e:
            raise PolicyActivationError("ACTIVE_STATE_CORRUPT", f"durable active state is not valid JSON: {e}") from None
        return self._parse_state_record(data, allow_pending=True)

    def _load_active_state(self) -> _ActivePolicyState | None:
        with self._active_state_lock:
            return self._read_active_state_unlocked()

    def _finish_audit_anchor_sync(self) -> None:
        if getattr(self.audit_log, "unanchored_tail", False):
            res = self.audit_log.sync_unanchored_tail()
            if isinstance(res, RtErr):
                raise RuntimeError(f"Could not sync audit anchor for '{self.cfg.state_dir / 'audit.jsonl'}': {res.error}")

    def _load_and_recover_active_state(self) -> _ActivePolicyState | None:
        with self._active_state_lock:
            state = self._read_active_state_unlocked()
            if state is None or state.commit_state == "committed":
                self._finish_audit_anchor_sync()
                return state

            committed_ev = next(
                (
                    e
                    for e in self.audit_log.events()
                    if e.get("event") == "PolicyReloaded"
                    and e.get("promotion_id") == state.promotion_id
                    and e.get("policy_sha256") == state.policy_sha256
                    and e.get("policy_version") == state.policy_version
                ),
                None,
            )
            unanchored_seq = getattr(self.audit_log, "recovered_unanchored_seq", None)
            unanchored_commit = committed_ev is not None and committed_ev.get("seq") == unanchored_seq

            if state.commit_state == "pending_audit" and committed_ev is not None and not unanchored_commit:
                # Roll forward ONLY when PolicyReloaded(promotion_id) was cleanly checkpointed in audit log.
                cand_pol = load_verified_policy(
                    state.policy_path,
                    proof_required=self.cfg.proof_required,
                    proof_path=state.proof_path,
                    expected_engine_version=self.cfg.proof_engine_version,
                    entry=self.cfg.proof_entry,
                    policy_sha256=state.policy_sha256,
                )
                committed = dict(state.raw_dict)
                committed["commit_state"] = "committed"
                committed.pop("previous_state", None)
                committed.pop("recovery_cause", None)
                try:
                    self._write_state_bytes((json.dumps(committed, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
                except OSError as exc:
                    raise PolicyActivationError("ACTIVE_STATE_WRITE_FAILED", f"recovery could not finalize state: {exc}") from None
                self._finish_audit_anchor_sync()
                if not self.audit({
                    "event": "PolicyPromotionRecovered",
                    "gateway": self.cfg.name,
                    "outcome": "rolled_forward",
                    "promotion_id": state.promotion_id,
                    "policy_version": cand_pol.version,
                    "policy_sha256": cand_pol.sha256,
                }):
                    raise RuntimeError("could not write recovery audit record; refusing to start")
                return self._parse_state_record(committed, allow_pending=False)

            # Roll back: either audit checkpoint failed on the PolicyReloaded record, state recorded recovery_required,
            # or state stopped before PolicyReloaded(promotion_id) was persisted to audit log.
            if unanchored_commit and state.commit_state != "recovery_required":
                # Must durably record recovery_required BEFORE advancing .head so failed restarts never lose this signal.
                marked = dict(state.raw_dict)
                marked["commit_state"] = "recovery_required"
                marked["recovery_cause"] = "audit_checkpoint_failed"
                try:
                    self._write_state_bytes((json.dumps(marked, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
                except OSError as exc:
                    raise PolicyActivationError(
                        "ACTIVE_STATE_WRITE_FAILED",
                        f"recovery could not persist recovery_required state before syncing audit anchor: {exc}",
                    ) from None

            self._finish_audit_anchor_sync()

            cause = (
                state.raw_dict.get("recovery_cause")
                or ("audit_checkpoint_failed" if (state.commit_state == "recovery_required" or unanchored_commit) else "audit_not_recorded")
            )
            prev_state = state.previous_state
            if prev_state is not None:
                prev_pol = load_verified_policy(
                    prev_state.policy_path,
                    proof_required=self.cfg.proof_required,
                    proof_path=prev_state.proof_path,
                    expected_engine_version=self.cfg.proof_engine_version,
                    entry=self.cfg.proof_entry,
                    policy_sha256=prev_state.policy_sha256,
                )
                try:
                    self._write_state_bytes((json.dumps(prev_state.raw_dict, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
                except OSError as exc:
                    raise PolicyActivationError("ACTIVE_STATE_WRITE_FAILED", f"recovery could not restore previous state: {exc}") from None
                rec_ev: dict[str, Any] = {
                    "event": "PolicyPromotionRecovered",
                    "gateway": self.cfg.name,
                    "outcome": "rolled_back",
                    "cause": cause,
                    "promotion_id": state.promotion_id,
                    "candidate_version": state.policy_version,
                    "candidate_sha256": state.policy_sha256,
                    "reverted_to": prev_pol.version,
                    "reverted_to_sha256": prev_pol.sha256,
                    "active_policy_version": prev_pol.version,
                    "active_policy_sha256": prev_pol.sha256,
                }
                if committed_ev is not None:
                    rec_ev["superseded_audit_seq"] = committed_ev["seq"]
                if not self.audit(rec_ev):
                    raise RuntimeError("could not write recovery audit record; refusing to start")
                return prev_state

            boot_pol = load_verified_policy(
                self.cfg.policy_path,
                proof_required=self.cfg.proof_required,
                proof_path=self.cfg.proof_path,
                expected_engine_version=self.cfg.proof_engine_version,
                entry=self.cfg.proof_entry,
                policy_sha256=self.cfg.policy_sha256,
            )
            try:
                self._remove_state_file()
            except OSError as exc:
                raise PolicyActivationError("ACTIVE_STATE_WRITE_FAILED", f"recovery could not clear un-audited pending state: {exc}") from None
            rec_boot: dict[str, Any] = {
                "event": "PolicyPromotionRecovered",
                "gateway": self.cfg.name,
                "outcome": "rolled_back",
                "cause": cause,
                "promotion_id": state.promotion_id,
                "candidate_version": state.policy_version,
                "candidate_sha256": state.policy_sha256,
                "reverted_to": "boot_config",
                "active_policy_version": boot_pol.version,
                "active_policy_sha256": boot_pol.sha256,
            }
            if committed_ev is not None:
                rec_boot["superseded_audit_seq"] = committed_ev["seq"]
            if not self.audit(rec_boot):
                raise RuntimeError("could not write recovery audit record; refusing to start")
            return None

    def _restore_active_state(self, prev_bytes: bytes | None) -> None:
        if prev_bytes is None:
            self._remove_state_file()
            return
        rollback_tmp = self.active_state_path.with_suffix(".rollback.tmp")
        try:
            with open(rollback_tmp, "wb") as fh:
                fh.write(prev_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(rollback_tmp, self.active_state_path)
            _fsync_dir_best_effort(self.active_state_path.parent)
        except OSError:
            try:
                rollback_tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _failed_reload_result(
        self,
        *,
        reason_code: str,
        reason: str,
        prev: Policy,
        activation_source: str,
        durable: bool,
        recovery_required: bool = False,
    ) -> ReloadResult:
        return ReloadResult(
            ok=False,
            reason_code=reason_code,
            reason=reason,
            active_policy=prev.module_name,
            active_policy_version=prev.version,
            active_policy_sha256=prev.sha256,
            previous_policy_version=prev.version,
            previous_policy_sha256=prev.sha256,
            proof_required=self.cfg.proof_required,
            proof_status=str(prev.proof_info.get("proof_status") or ""),
            proof_scope=prev.proof_info.get("proof_scope"),
            proof_engine_version=prev.proof_info.get("proof_engine_version"),
            activation_source=activation_source,
            durable=durable,
            recovery_required=recovery_required,
        )

    def reload_policy(
        self,
        policy_path: Path | str | None = None,
        proof_path: Path | str | None = None,
        *,
        policy_sha256: str | None = None,
        expected_engine_version: str | None = None,
        actor: str = "operator",
    ) -> ReloadResult:
        """Two-phase durable reload: write `pending_audit` intent atomically, log `PolicyReloaded(promotion_id)`, then clear marker."""
        with self._reload_lock:
            with self._lock:
                prev = self.policy
                cur_pol_path = self._active_policy_path
                cur_proof_path = self._active_proof_path
                cur_source = self._activation_source
                cur_durable = self._durable
                rec_req = self._recovery_required
                rec_reason = self._recovery_reason
            if rec_req:
                return self._failed_reload_result(
                    reason_code="RECOVERY_REQUIRED",
                    reason=(
                        f"recovery required: {rec_reason}; further reloads are blocked until state and audit are reconciled"
                    ),
                    prev=prev,
                    activation_source=cur_source,
                    durable=cur_durable,
                    recovery_required=True,
                )
            target_policy = Path(policy_path) if policy_path is not None else cur_pol_path
            target_proof = Path(proof_path) if proof_path is not None else cur_proof_path
            target_engine = expected_engine_version or self.cfg.proof_engine_version
            try:
                new_pol = load_verified_policy(
                    target_policy,
                    proof_required=self.cfg.proof_required,
                    proof_path=target_proof,
                    expected_engine_version=target_engine,
                    entry=self.cfg.proof_entry,
                    policy_sha256=policy_sha256,
                )
            except PolicyError as exc:
                rcode = getattr(exc, "reason_code", "POLICY_INVALID")
                self.audit({
                    "event": "PolicyReloadRejected",
                    "gateway": self.cfg.name,
                    "actor": actor,
                    "previous_policy": prev.module_name,
                    "previous_policy_version": prev.version,
                    "previous_policy_sha256": prev.sha256,
                    "candidate_file": target_policy.name,
                    "proof_required": self.cfg.proof_required,
                    "reason_code": rcode,
                    "reason": _clip(str(exc)),
                })
                with self._lock:
                    if self._recovery_required:
                        return self._failed_reload_result(
                            reason_code="RECOVERY_REQUIRED",
                            reason=(
                                f"recovery required: {self._recovery_reason}; "
                                "further reloads are blocked until state and audit are reconciled"
                            ),
                            prev=prev,
                            activation_source=cur_source,
                            durable=cur_durable,
                            recovery_required=True,
                        )
                return self._failed_reload_result(
                    reason_code=rcode,
                    reason=str(exc),
                    prev=prev,
                    activation_source=cur_source,
                    durable=cur_durable,
                )

            def _reject_write(exc: BaseException) -> ReloadResult:
                msg = f"could not persist durable active policy state: {exc}"
                try:
                    self.audit({
                        "event": "PolicyReloadRejected",
                        "gateway": self.cfg.name,
                        "actor": actor,
                        "previous_policy": prev.module_name,
                        "previous_policy_version": prev.version,
                        "previous_policy_sha256": prev.sha256,
                        "candidate_file": target_policy.name,
                        "proof_required": self.cfg.proof_required,
                        "reason_code": "ACTIVE_STATE_WRITE_FAILED",
                        "reason": _clip(str(exc)),
                    })
                except Exception:
                    pass
                with self._lock:
                    if self._recovery_required:
                        return self._failed_reload_result(
                            reason_code="RECOVERY_REQUIRED",
                            reason=(
                                f"recovery required: {self._recovery_reason}; "
                                "further reloads are blocked until state and audit are reconciled"
                            ),
                            prev=prev,
                            activation_source=cur_source,
                            durable=cur_durable,
                            recovery_required=True,
                        )
                return self._failed_reload_result(
                    reason_code="ACTIVE_STATE_WRITE_FAILED",
                    reason=msg,
                    prev=prev,
                    activation_source=cur_source,
                    durable=cur_durable,
                )

            with ExitStack() as stack:
                try:
                    stack.enter_context(self._active_state_lock)
                except (OSError, TimeoutError) as exc:
                    return _reject_write(exc)
                stack.enter_context(self._lock)
                if self._recovery_required:
                    return self._failed_reload_result(
                        reason_code="RECOVERY_REQUIRED",
                        reason=(
                            f"recovery required: {self._recovery_reason}; "
                            "further reloads are blocked until state and audit are reconciled"
                        ),
                        prev=prev,
                        activation_source=cur_source,
                        durable=cur_durable,
                        recovery_required=True,
                    )

                prev_state_bytes: bytes | None = None
                prev_committed_dict: dict[str, Any] | None = None
                try:
                    if self.active_state_path.exists():
                        parsed_prev = self._read_active_state_unlocked()
                        if (
                            parsed_prev is not None
                            and parsed_prev.commit_state == "committed"
                            and parsed_prev.policy_sha256 == prev.sha256
                        ):
                            prev_state_bytes = self.active_state_path.read_bytes()
                            prev_committed_dict = dict(parsed_prev.raw_dict)
                            prev_committed_dict.pop("previous_state", None)
                            prev_committed_dict.pop("recovery_cause", None)
                        elif cur_durable:
                            prev_committed_dict = self._encode_payload(
                                cur_pol_path,
                                cur_proof_path,
                                prev.sha256,
                                prev.version,
                                actor="previous",
                                promotion_id=None,
                                commit_state="committed",
                            )
                            prev_state_bytes = (json.dumps(prev_committed_dict, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                    elif cur_durable:
                        prev_committed_dict = self._encode_payload(
                            cur_pol_path,
                            cur_proof_path,
                            prev.sha256,
                            prev.version,
                            actor="previous",
                            promotion_id=None,
                            commit_state="committed",
                        )
                        prev_state_bytes = (json.dumps(prev_committed_dict, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                except (OSError, PolicyError):
                    if cur_durable:
                        prev_committed_dict = self._encode_payload(
                            cur_pol_path,
                            cur_proof_path,
                            prev.sha256,
                            prev.version,
                            actor="previous",
                            promotion_id=None,
                            commit_state="committed",
                        )
                        prev_state_bytes = (json.dumps(prev_committed_dict, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

                promotion_id = secrets.token_hex(8)
                pending_bytes = (json.dumps(
                    self._encode_payload(
                        target_policy,
                        target_proof,
                        new_pol.sha256,
                        new_pol.version,
                        actor,
                        promotion_id=promotion_id,
                        commit_state="pending_audit",
                        previous_state=prev_committed_dict,
                    ),
                    indent=2,
                    ensure_ascii=False,
                ) + "\n").encode("utf-8")

                # Phase 1: Durably stage pending_audit state BEFORE recording PolicyReloaded in audit log.
                try:
                    self._write_state_bytes(pending_bytes)
                except OSError as exc:
                    return _reject_write(exc)

                # Phase 2: Record PolicyReloaded(promotion_id). Distinguish uncertain writes from pre-write failures.
                was_uncertain = bool(getattr(self.audit_log, "audit_write_uncertain", False))
                if not self.audit({
                    "event": "PolicyReloaded",
                    "promotion_id": promotion_id,
                    "gateway": self.cfg.name,
                    "actor": actor,
                    "previous_policy": prev.module_name,
                    "previous_policy_version": prev.version,
                    "previous_policy_sha256": prev.sha256,
                    "policy": new_pol.module_name,
                    "policy_version": new_pol.version,
                    "policy_sha256": new_pol.sha256,
                    "proof_required": self.cfg.proof_required,
                    "proof_status": new_pol.proof_info.get("proof_status"),
                    "proof_scope": new_pol.proof_info.get("proof_scope"),
                    "proof_engine_version": new_pol.proof_info.get("proof_engine_version"),
                    "obligation_count": new_pol.proof_info.get("obligation_count", 0),
                    "activation_source": "promoted_state",
                    "durable": True,
                }):
                    uncertain_write = bool(getattr(self.audit_log, "audit_write_uncertain", False)) and not was_uncertain
                    if uncertain_write:
                        checkpoint_only = bool(getattr(self.audit_log, "unanchored_tail", False))
                        cause = "audit_checkpoint_failed" if checkpoint_only else "audit_write_uncertain"
                        rec_reason = (
                            "PolicyReloaded was written to the audit log, but saving the audit checkpoint failed"
                            if checkpoint_only
                            else "PolicyReloaded audit write outcome is uncertain (disk I/O or fsync failure after open)"
                        )
                        recovery_bytes = (json.dumps(
                            self._encode_payload(
                                target_policy,
                                target_proof,
                                new_pol.sha256,
                                new_pol.version,
                                actor,
                                promotion_id=promotion_id,
                                commit_state="recovery_required",
                                previous_state=prev_committed_dict,
                                recovery_cause=cause,
                            ),
                            indent=2,
                            ensure_ascii=False,
                        ) + "\n").encode("utf-8")
                        try:
                            self._write_state_bytes(recovery_bytes)
                        except OSError:
                            pass
                        self._enter_recovery_required(rec_reason, promotion_id=promotion_id)
                        return self._failed_reload_result(
                            reason_code="RECOVERY_REQUIRED",
                            reason=(
                                f"recovery required: {rec_reason}; policy-controlled actions and further reloads "
                                "are blocked until state and audit are reconciled"
                            ),
                            prev=prev,
                            activation_source=cur_source,
                            durable=cur_durable,
                            recovery_required=True,
                        )
                    try:
                        self._restore_active_state(prev_state_bytes)
                    except OSError as restore_exc:
                        rec_reason = (
                            f"audit write failed and restoring previous active policy state failed ({restore_exc})"
                        )
                        self._enter_recovery_required(rec_reason, promotion_id=promotion_id)
                        return self._failed_reload_result(
                            reason_code="RECOVERY_REQUIRED",
                            reason=(
                                f"recovery required: {rec_reason}; policy-controlled actions and further reloads "
                                "are blocked until state and audit are reconciled"
                            ),
                            prev=prev,
                            activation_source=cur_source,
                            durable=cur_durable,
                            recovery_required=True,
                        )
                    return self._failed_reload_result(
                        reason_code="AUDIT_WRITE_FAILED",
                        reason="could not write PolicyReloaded audit record; active policy unchanged",
                        prev=prev,
                        activation_source=cur_source,
                        durable=cur_durable,
                    )

                # Phase 3: Finalize committed state (best-effort clear of pending_audit marker;
                # audit + pending_audit(promotion_id) already agree new_pol committed).
                committed_bytes = (json.dumps(
                    self._encode_payload(
                        target_policy,
                        target_proof,
                        new_pol.sha256,
                        new_pol.version,
                        actor,
                        promotion_id=promotion_id,
                        commit_state="committed",
                    ),
                    indent=2,
                    ensure_ascii=False,
                ) + "\n").encode("utf-8")
                try:
                    self._write_state_bytes(committed_bytes)
                except OSError:
                    pass

                self.policy = new_pol
                self._active_policy_path = target_policy
                self._active_proof_path = target_proof
                self._activation_source = "promoted_state"
                self._durable = True
            return ReloadResult(
                ok=True,
                reason_code="POLICY_ACTIVATED",
                reason=f"activated {new_pol.module_name} v{new_pol.version}",
                active_policy=new_pol.module_name,
                active_policy_version=new_pol.version,
                active_policy_sha256=new_pol.sha256,
                previous_policy_version=prev.version,
                previous_policy_sha256=prev.sha256,
                proof_required=self.cfg.proof_required,
                proof_status=str(new_pol.proof_info.get("proof_status") or ""),
                proof_scope=new_pol.proof_info.get("proof_scope"),
                proof_engine_version=new_pol.proof_info.get("proof_engine_version"),
                activation_source="promoted_state",
                durable=True,
            )

    def decide_approval(self, aid: str, approve: bool, by: str) -> dict:
        with self._lock:
            if self._recovery_required:
                raise ValueError(
                    f"recovery required: {self._recovery_reason}; "
                    "policy-controlled actions are paused until state and audit are reconciled"
                )
            v = self.approvals.decide(aid, approve, by)
            if not self.audit({"event": "ApprovalDecided", "approval_id": v["id"], "fingerprint": v["fingerprint"],
                               "approved": approve, "by": by}):
                if self._recovery_required:
                    raise RuntimeError(
                        f"recovery required: {self._recovery_reason}; "
                        "policy-controlled actions are paused until state and audit are reconciled"
                    )
                raise RuntimeError("could not write the audit log")
            return v

    def close(self) -> None:
        for s in list(self._clients):
            self._drop(s)
