"""
VectoCheck host runtime (`agent_harness.py`), v0.3

This module holds the HOST side only: the things a contract cannot do for itself. The harness
logic (what happens in a step) is not here. It lives in the `.air` contract and is executed by
`vectocheck_runtime.lang` (see `ContractHarness` in `lang/host.py`).

  1. Algebraic Result[T, E] (`Ok` / `Err`) used by every host capability.
  2. `HashChainedAuditLog`: append-only, hash-chained, optionally HMAC-keyed, with a head anchor
     that detects truncation and rollback.
  3. `LocalKnowledgeBase`: Markdown vault + SQLite FTS5, hardened against path traversal,
     symlinks, special files and FTS injection.
  4. `make_openai_compatible_reasoner`: LLM client that resolves the endpoint once, vets every
     address, and connects to the vetted address (no second DNS lookup, no proxies, no redirects).
"""
from __future__ import annotations
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import stat
from typing import Any, Callable, Generic, Iterator, TypeVar, Union
import urllib.parse

T = TypeVar("T")
E = TypeVar("E")

HARD_MAX_STEPS = 20
MAX_NOTE_BYTES = 131_072          # 128 KiB max per Markdown note
MAX_LLM_RESPONSE_BYTES = 262_144  # 256 KiB max HTTP payload from LLM endpoint
MIN_AUDIT_KEY_BYTES = 16
SAFE_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")

@dataclass(frozen=True)
class Ok(Generic[T]):
    value: T

@dataclass(frozen=True)
class Err(Generic[E]):
    error: E

Result = Union[Ok[T], Err[E]]

def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)

@dataclass(frozen=True)
class ToolCall:
    tool_name: str
    arguments: dict[str, str]

@dataclass(frozen=True)
class InvokeTool:
    call: ToolCall

@dataclass(frozen=True)
class FinalAnswer:
    answer: str

AgentAction = Union[InvokeTool, FinalAnswer]

@dataclass(frozen=True)
class HarnessState:
    goal: str
    step: int
    max_steps: int
    context_chunks: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    done: bool = False

@dataclass
class Capabilities:
    llm_reason: Callable[[str, list[str]], Result[AgentAction, str]]
    kb_list: Callable[[], Result[list[str], str]]
    kb_search: Callable[[str, int], Result[list[str], str]]
    kb_write: Callable[[str, str], Result[None, str]]
    approve_mutation: Callable[[str, str], Result[bool, str]]
    audit_log: Callable[[dict[str, Any]], Result[None, str]]


class HashChainedAuditLog:
    """Append-only hash-chained audit log with optional JSONL persistence.

    Integrity model:
      * Every record carries `seq`, `prev_hash` and `hash`, so editing, reordering or dropping a
        record in the middle breaks the chain.
      * With `hmac_key`, `hash` is HMAC-SHA256 under a key the agent never sees. Someone who can
        write the file but does not hold the key cannot forge or rebuild the chain. Without a
        key the chain is plain SHA-256, which only detects accidental or naive edits.
      * A head anchor `<log>.head` records how many events exist and the last hash. A log that
        is shorter than its anchor (tail truncated, file emptied or deleted) is refused.
      * Rolling back the log AND the anchor together to an older genuine pair cannot be detected
        from this directory alone. Pass `on_head` to export each new head somewhere the agent
        cannot write, and `expected_count` / `expected_head` when verifying, to close that too.
    """
    def __init__(
        self,
        jsonl_path: Path | str | None = None,
        hmac_key: bytes | None = None,
        on_head: Callable[[int, str], None] | None = None,
    ) -> None:
        if hmac_key is not None:
            if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < MIN_AUDIT_KEY_BYTES:
                raise ValueError(f"hmac_key must be at least {MIN_AUDIT_KEY_BYTES} bytes")
            hmac_key = bytes(hmac_key)
        self._key: bytes | None = hmac_key
        self._on_head = on_head
        self._events: list[dict[str, Any]] = []
        self._prev_hash: str = "0" * 64
        # Resolve the directory but NOT the final component: a symlinked log must be seen as one.
        self._jsonl_path: Path | None = None
        if jsonl_path:
            raw = Path(jsonl_path)
            self._jsonl_path = raw.parent.resolve() / raw.name
        if self._jsonl_path is not None:
            if self._jsonl_path.is_symlink():
                raise RuntimeError(f"Audit log '{self._jsonl_path}' is a symlink")
            if self._jsonl_path.exists():
                loaded = self.verify_and_load_jsonl(self._jsonl_path, hmac_key=self._key)
                if isinstance(loaded, Err):
                    raise RuntimeError(f"Corrupted existing audit log '{self._jsonl_path}': {loaded.error}")
                self._events = loaded.value
                if self._events:
                    self._prev_hash = self._events[-1]["hash"]
            else:
                anchor = self._read_anchor(self._anchor_path(self._jsonl_path), self._key)
                if isinstance(anchor, Err):
                    raise RuntimeError(f"Audit anchor for '{self._jsonl_path}' is unreadable: {anchor.error}")
                if anchor.value is not None and anchor.value[0] > 0:
                    raise RuntimeError(
                        f"Audit log '{self._jsonl_path}' is missing but its anchor records {anchor.value[0]} events"
                    )

    # -- hashing
    @staticmethod
    def _digest(key: bytes | None, data: bytes) -> str:
        if key is None:
            return hashlib.sha256(data).hexdigest()
        return hmac.new(key, data, hashlib.sha256).hexdigest()

    @staticmethod
    def _anchor_path(log_path: Path) -> Path:
        return log_path.with_name(log_path.name + ".head")

    @classmethod
    def _anchor_mac(cls, key: bytes | None, count: int, head: str) -> str:
        return cls._digest(key, f"vectocheck-audit-head:{count}:{head}".encode("utf-8"))

    @classmethod
    def _read_anchor(cls, anchor_path: Path, key: bytes | None) -> Result[tuple[int, str] | None, str]:
        """Ok(None) if there is no anchor, Ok((count, head)) if it is valid, Err otherwise."""
        if anchor_path.is_symlink():
            return Err("AuditAnchorSymlinkBlocked")
        if not anchor_path.exists():
            return Ok(None)
        try:
            obj = json.loads(anchor_path.read_text(encoding="utf-8"))
            count, head, mac = obj["count"], obj["head"], obj["mac"]
        except Exception as exc:
            return Err(f"AuditAnchorParseError: {type(exc).__name__}")
        if not _is_strict_int(count) or count < 0 or not isinstance(head, str) or not isinstance(mac, str):
            return Err("AuditAnchorMalformed")
        if not hmac.compare_digest(mac.encode("utf-8"), cls._anchor_mac(key, count, head).encode("utf-8")):
            return Err("AuditAnchorTampered")
        return Ok((count, head))

    def _write_anchor(self) -> Result[None, str]:
        assert self._jsonl_path is not None
        anchor_path = self._anchor_path(self._jsonl_path)
        count, head = len(self._events), self._prev_hash
        payload = json.dumps({"count": count, "head": head, "mac": self._anchor_mac(self._key, count, head)}, sort_keys=True)
        tmp = anchor_path.with_name(f".{anchor_path.name}.{secrets.token_hex(8)}.tmp")
        try:
            if anchor_path.is_symlink():
                return Err("AuditAnchorSymlinkBlocked")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, payload.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, anchor_path)
        except OSError as exc:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            return Err(f"AuditAnchorIOError: {exc}")
        return Ok(None)

    # -- append
    def head(self) -> tuple[int, str]:
        """(number of events, hash of the last one). Export this to anchor the log externally."""
        return len(self._events), self._prev_hash

    def append(self, event: dict[str, Any]) -> Result[None, str]:
        if not isinstance(event, dict):
            return Err("AuditEventMustBeDict")
        for reserved in ("seq", "prev_hash", "hash"):
            if reserved in event:
                return Err(f"ReservedAuditFieldForbidden: '{reserved}'")

        payload = dict(event)
        payload["seq"] = len(self._events)
        payload["prev_hash"] = self._prev_hash
        try:
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError) as exc:
            return Err(f"AuditSerializationError: {exc}")

        digest = self._digest(self._key, canonical)
        payload["hash"] = digest

        if self._jsonl_path is not None:
            try:
                if self._jsonl_path.is_symlink():
                    return Err("AuditLogSymlinkBlocked")
                line_bytes = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                fd = os.open(self._jsonl_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    os.write(fd, line_bytes)
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                return Err(f"AuditPersistenceIOError: {exc}")

        self._prev_hash = digest
        self._events.append(payload)

        # The record is durable. A failure to move the anchor is still reported as a failed
        # audit, so the episode stops; on restart the log is one event ahead of its anchor,
        # which verification accepts (the chain vouches for the extra record).
        if self._jsonl_path is not None:
            anchored = self._write_anchor()
            if isinstance(anchored, Err):
                return anchored
        if self._on_head is not None:
            try:
                self._on_head(len(self._events), digest)
            except Exception as exc:
                return Err(f"AuditAnchorCallbackError: {type(exc).__name__}")
        return Ok(None)

    def events(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._events]

    # -- verification
    @classmethod
    def _verify_chain(cls, records: list[dict[str, Any]], key: bytes | None = None) -> bool:
        expected_prev = "0" * 64
        for idx, ev in enumerate(records):
            if not isinstance(ev, dict):
                return False
            if not _is_strict_int(ev.get("seq")) or ev.get("seq") != idx or ev.get("prev_hash") != expected_prev:
                return False
            claimed_hash = ev.get("hash")
            if not isinstance(claimed_hash, str) or len(claimed_hash) != 64:
                return False
            check_copy = {k: v for k, v in ev.items() if k != "hash"}
            try:
                canonical = json.dumps(check_copy, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, RecursionError):
                return False
            if not hmac.compare_digest(cls._digest(key, canonical).encode("utf-8"), claimed_hash.encode("utf-8")):
                return False
            expected_prev = claimed_hash
        return True

    def verify_integrity(self) -> bool:
        return self._verify_chain(self._events, self._key)

    @classmethod
    def verify_and_load_jsonl(
        cls,
        path: Path | str,
        hmac_key: bytes | None = None,
        expected_count: int | None = None,
        expected_head: str | None = None,
    ) -> Result[list[dict[str, Any]], str]:
        """Verifies the chain, the head anchor and (if given) an externally stored head."""
        p = Path(path)
        if p.is_symlink():
            return Err("AuditLogSymlinkBlocked")
        if not p.exists():
            return Err("AuditLogNotFound")
        records: list[dict[str, Any]] = []
        try:
            raw_lines = p.read_text(encoding="utf-8").splitlines()
            for line in raw_lines:
                if not line.strip():
                    continue
                records.append(json.loads(line))
        except Exception as exc:
            return Err(f"AuditParseError: {exc}")
        if not cls._verify_chain(records, hmac_key):
            return Err("AuditHashChainTampered")

        anchor = cls._read_anchor(cls._anchor_path(p), hmac_key)
        if isinstance(anchor, Err):
            return anchor
        if anchor.value is None:
            if records:
                return Err("AuditAnchorMissing")
        else:
            count, head = anchor.value
            if count > len(records) or (count > 0 and records[count - 1]["hash"] != head):
                return Err("AuditLogTruncatedOrRolledBack")

        if expected_count is not None or expected_head is not None:
            n = len(records) if expected_count is None else expected_count
            if not _is_strict_int(n) or n < 0 or n > len(records):
                return Err("AuditExternalAnchorMismatch")
            if expected_head is not None and (n == 0 or records[n - 1]["hash"] != expected_head):
                return Err("AuditExternalAnchorMismatch")
        return Ok(records)

class LocalKnowledgeBase:
    """Markdown vault + SQLite FTS5 search hardened against path traversal, dangling symlinks, TOCTOU, & FTS injection."""
    def __init__(self, vault_dir: Path | str) -> None:
        raw_vault = Path(vault_dir)
        if raw_vault.is_symlink():
            raise ValueError(f"Vault directory cannot be a symlink: {vault_dir}")
        self.vault_dir = raw_vault.resolve()
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.vault_dir / ".vectocheck_index.sqlite"
        if self.db_path.is_symlink():
            raise ValueError("SQLite index cannot be a symlink")
        self._init_db()
        self.reindex()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """One transaction on a connection that is always closed (sqlite3's own context manager
        commits but never closes, which leaks a file handle per call)."""
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(slug, body)")

    @staticmethod
    def sanitize_slug(raw_title: str) -> Result[str, str]:
        if not isinstance(raw_title, str) or "\x00" in raw_title:
            return Err("InvalidSlugNullOrType")
        cleaned = raw_title.strip()
        if cleaned.endswith(".md"):
            cleaned = cleaned[:-3]
        if "/" in cleaned or "\\" in cleaned or ".." in cleaned:
            return Err(f"PathTraversalBlocked: '{raw_title}'")
        if not SAFE_SLUG_RE.match(cleaned):
            return Err(f"InvalidSlugFormat: '{raw_title}'")
        return Ok(cleaned)

    def _safe_note_path(self, slug: str) -> Result[Path, str]:
        slug_res = self.sanitize_slug(slug)
        if isinstance(slug_res, Err):
            return slug_res
        raw_candidate = self.vault_dir / f"{slug_res.value}.md"
        # IMPORTANT: Check is_symlink() BEFORE resolve() so dangling symlinks are caught!
        if raw_candidate.is_symlink():
            return Err(f"SymlinkBlocked: '{slug}'")
        resolved = raw_candidate.resolve()
        if resolved.parent != self.vault_dir:
            return Err(f"PathEscapeBlocked: '{slug}'")
        return Ok(raw_candidate)

    def reindex(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM notes_fts")
            for p in sorted(self.vault_dir.glob("*.md")):
                if p.is_symlink() or p.resolve().parent != self.vault_dir:
                    continue
                body = self._read_no_follow(p)
                if isinstance(body, Ok):
                    conn.execute("INSERT INTO notes_fts(slug, body) VALUES (?, ?)", (p.stem, body.value))

    @staticmethod
    def _read_no_follow(path: Path) -> Result[str, str]:
        # O_NONBLOCK: a FIFO planted in the vault must not hang the harness on open().
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            return Err(f"SafeOpenError: {exc}")
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return Err("NotARegularFile")
            raw = os.read(fd, MAX_NOTE_BYTES + 1)
            if len(raw) > MAX_NOTE_BYTES:
                return Err("NoteExceedsMaxBytes")
            return Ok(raw.decode("utf-8", errors="replace"))
        except OSError as exc:
            return Err(f"SafeReadError: {exc}")
        finally:
            os.close(fd)

    def list_notes(self) -> Result[list[str], str]:
        notes: list[str] = []
        try:
            for p in sorted(self.vault_dir.glob("*.md")):
                if not p.is_symlink() and p.resolve().parent == self.vault_dir:
                    notes.append(p.stem)
        except OSError as exc:
            return Err(f"VaultListIOError: {exc}")
        return Ok(notes)

    def read_note(self, slug: str) -> Result[str, str]:
        path_res = self._safe_note_path(slug)
        if isinstance(path_res, Err):
            return path_res
        if not path_res.value.exists():
            return Err(f"NoteNotFound: '{slug}'")
        return self._read_no_follow(path_res.value)

    def write_note(self, title: str, body: str) -> Result[None, str]:
        if not isinstance(body, str) or "\x00" in body:
            return Err("InvalidNoteBody")
        encoded = body.encode("utf-8")
        if len(encoded) > MAX_NOTE_BYTES:
            return Err(f"NoteTooLarge: exceeds {MAX_NOTE_BYTES} bytes")

        path_res = self._safe_note_path(title)
        if isinstance(path_res, Err):
            return path_res
        target = path_res.value

        # Atomic temp-file write + symlink re-check before os.replace (closes TOCTOU)
        tmp_name = f".tmp_{target.stem}_{secrets.token_hex(8)}"
        tmp_path = self.vault_dir / tmp_name
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, encoded)
                os.fsync(fd)
            finally:
                os.close(fd)

            if target.is_symlink():
                tmp_path.unlink(missing_ok=True)
                return Err(f"SymlinkBlocked: '{title}'")
            os.replace(tmp_path, target)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            return Err(f"VaultWriteIOError: {exc}")

        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM notes_fts WHERE slug = ?", (target.stem,))
                conn.execute("INSERT INTO notes_fts(slug, body) VALUES (?, ?)", (target.stem, body))
        except sqlite3.Error as exc:
            # The note is on disk; only the search index is stale (rebuilt by reindex()).
            return Err(f"NoteSavedButIndexFailed: {exc}")
        return Ok(None)

    def search(self, query: str, limit: int = 5) -> Result[list[str], str]:
        if not _is_strict_int(limit) or limit < 1 or limit > 20:
            return Err("InvalidSearchLimit")
        if not isinstance(query, str) or "\x00" in query:
            return Err("InvalidSearchQuery")
        tokens = re.findall(r"[a-zA-Z0-9_]+", query)
        if not tokens:
            return Ok([])
        tokens = [t[:64] for t in tokens[:12]]
        safe_fts_query = " OR ".join(f'"{t}"' for t in tokens)
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT slug, body FROM notes_fts WHERE notes_fts MATCH ? LIMIT ?",
                    (safe_fts_query, limit),
                ).fetchall()
        except sqlite3.Error as exc:
            return Err(f"VaultIndexError: {exc}")
        return Ok([f"{slug}: {self._snippet(body, tokens)}" for slug, body in rows])

    @staticmethod
    def _snippet(body: str, tokens: list[str], width: int = 160) -> str:
        """A bounded excerpt around the first hit. (FTS5's own snippet() takes seconds on a
        note that repeats the search term thousands of times, which a note author controls.)"""
        lowered = body.lower()
        hits = [i for i in (lowered.find(t.lower()) for t in tokens) if i >= 0]
        start = max(0, (min(hits) if hits else 0) - width // 4)
        excerpt = " ".join(body[start:start + width].split())
        return ("..." if start > 0 else "") + excerpt + ("..." if start + width < len(body) else "")

# Cloud metadata and platform control endpoints that are NOT link-local, so the range checks
# below would let them through when private addresses are allowed (the default, for local LLMs).
_METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "100.100.100.200",   # Alibaba Cloud metadata
    "192.0.0.192",       # Oracle Cloud metadata
    "168.63.129.16",     # Azure WireServer
    "fd00:ec2::254",     # AWS IMDS over IPv6
    "fd20:ce::254",      # GCP metadata over IPv6
))
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPAT_PREFIX = ipaddress.ip_network("::/96")

def _embedded_addresses(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[Any]:
    """The address itself plus every IPv4 address an IPv6 transition format smuggles inside it."""
    out: list[Any] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            out.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            out.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            out.extend(ip_obj.teredo)
        as_int = int(ip_obj)
        if ip_obj in _NAT64_PREFIX or (ip_obj in _V4_COMPAT_PREFIX and as_int > 1):
            out.append(ipaddress.IPv4Address(as_int & 0xFFFFFFFF))
    return out

def check_ip_allowed(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private_localhost: bool) -> Result[None, str]:
    for cand in _embedded_addresses(ip_obj):
        # ALWAYS blocked: link-local (169.254.0.0/16, fe80::/10, where instance metadata lives),
        # unspecified, multicast, and the named metadata endpoints above.
        if cand.is_link_local or cand.is_unspecified or cand.is_multicast or cand in _METADATA_ADDRESSES:
            return Err(f"BlockedDangerousIpRange: {cand}")
        if cand is not ip_obj and isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is None:
            # NAT64 / 6to4 / Teredo / IPv4-compatible wrappers have no place in an LLM endpoint.
            return Err(f"BlockedIpv6TransitionAddress: {ip_obj}")
        if not allow_private_localhost and not cand.is_global:
            return Err(f"BlockedPrivateOrLoopbackIp: {cand}")
    return Ok(None)

@dataclass(frozen=True)
class _VettedEndpoint:
    scheme: str
    host: str          # as written in the URL: used for the Host header and TLS verification
    port: int
    path: str
    addresses: tuple[str, ...]   # vetted IPs to connect to; empty until DNS is resolved

def _vet_llm_endpoint(base_url: str, allow_private_localhost: bool, resolve_dns: bool) -> Result[_VettedEndpoint, str]:
    if not isinstance(base_url, str) or "\x00" in base_url:
        return Err("InvalidUrlType")
    cleaned = base_url.strip()
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in cleaned) or "\\" in cleaned:
        return Err("UrlControlOrBackslashForbidden")
    try:
        parsed = urllib.parse.urlparse(cleaned)
        port = parsed.port
    except ValueError:
        return Err(f"InvalidUrlSchemeOrHost: '{base_url}'")
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        return Err(f"InvalidUrlSchemeOrHost: '{base_url}'")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return Err("UrlCredentialsForbidden")
    if parsed.query or parsed.fragment or parsed.params:
        return Err("UrlQueryOrFragmentForbidden")
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if not (1 <= port <= 65535):
        return Err("InvalidUrlPort")

    host = parsed.hostname
    path = parsed.path.rstrip("/") + "/chat/completions"
    addresses: list[str] = []

    # Literal IPs. Bare decimal integers (2130706433) and every other legacy spelling
    # (0x7f000001, 0251.0376.0251.0376, 127.1) are resolved by the C library but not by
    # `ipaddress`, so they are refused outright rather than treated as host names.
    if host.isdigit():
        return Err(f"NumericDecimalHostForbidden: '{host}'")
    literal: Any = None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            socket.inet_aton(host)
            return Err(f"NonCanonicalIpv4HostForbidden: '{host}'")
        except (OSError, UnicodeError):
            pass
    if literal is not None:
        chk = check_ip_allowed(literal, allow_private_localhost)
        if isinstance(chk, Err):
            return chk
        if getattr(literal, "scope_id", None):
            return Err("Ipv6ZoneIdForbidden")
        addresses.append(str(literal))
    else:
        if not host.isascii() or not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.?", host) or ".." in host:
            return Err(f"InvalidHostName: '{host}'")
        if not allow_private_localhost and host.lower().rstrip(".") in ("localhost", "localhost.localdomain"):
            return Err("BlockedLocalhostDomain")
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            except (socket.gaierror, UnicodeError) as exc:
                return Err(f"DnsResolutionFailed: {exc}")
            for info in infos:
                try:
                    resolved_ip = ipaddress.ip_address(info[4][0])
                except ValueError:
                    return Err("DnsReturnedUnparseableAddress")
                chk = check_ip_allowed(resolved_ip, allow_private_localhost)
                if isinstance(chk, Err):
                    return chk          # one bad record poisons the whole name
                if str(resolved_ip) not in addresses:
                    addresses.append(str(resolved_ip))
            if not addresses:
                return Err("DnsResolutionFailed: no addresses")
    return Ok(_VettedEndpoint(parsed.scheme, host, port, path, tuple(addresses)))

def validate_llm_endpoint_url(base_url: str, allow_private_localhost: bool = True, resolve_dns: bool = False) -> Result[str, str]:
    """Validates LLM endpoint scheme, host spelling and IP ranges. Returns the chat-completions URL."""
    vetted = _vet_llm_endpoint(base_url, allow_private_localhost, resolve_dns)
    if isinstance(vetted, Err):
        return vetted
    return Ok(base_url.strip().rstrip("/") + "/chat/completions")

class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to an already-vetted IP. The URL's host is still sent in the Host header."""
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """As above, with the certificate verified against the URL's host name, not the IP."""
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        self._tls = ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=self._tls)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise

def make_openai_compatible_reasoner(
    base_url: str,
    api_key: str,
    model: str,
    timeout_sec: int = 30,
    allow_private_localhost: bool = True,
) -> Callable[[str, list[str]], Result[AgentAction, str]]:
    url_check = _vet_llm_endpoint(base_url, allow_private_localhost, resolve_dns=False)
    if isinstance(url_check, Err):
        raise ValueError(url_check.error)

    def _reason(prompt: str, allowed_tools: list[str]) -> Result[AgentAction, str]:
        # Resolve once per call, vet every address, then connect to a vetted address directly.
        # There is no second lookup for a DNS-rebinding attacker to answer differently, no
        # proxy from the environment, and no redirect following (http.client never follows).
        vetted = _vet_llm_endpoint(base_url, allow_private_localhost, resolve_dns=True)
        if isinstance(vetted, Err):
            return vetted
        ep = vetted.value

        sys_msg = (
            "Respond ONLY with strict JSON matching either "
            '{"type":"tool","tool_name":"...","arguments":{...}} or '
            '{"type":"final","answer":"..."}.'
        )
        body = json.dumps({
            "model": model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": sys_msg},
                {"role": "user", "content": prompt},
            ],
        }).encode("utf-8")
        conn_cls = _PinnedHTTPSConnection if ep.scheme == "https" else _PinnedHTTPConnection
        conn = conn_cls(ep.host, ep.port, ep.addresses[0], timeout_sec)
        try:
            conn.request("POST", ep.path, body=body, headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            })
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                return Err(f"SsrfProtectionRedirectBlocked: HTTP {resp.status}")
            if resp.status != 200:
                return Err(f"ModelHttpError: HTTP {resp.status}")
            raw_bytes = resp.read(MAX_LLM_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_LLM_RESPONSE_BYTES:
                return Err("ModelResponseTooLarge")
            raw = json.loads(raw_bytes.decode("utf-8"))
            content = raw["choices"][0]["message"]["content"].strip()
            obj = json.loads(content)
            if obj.get("type") == "final" and isinstance(obj.get("answer"), str):
                return Ok(FinalAnswer(obj["answer"]))
            if obj.get("type") == "tool" and isinstance(obj.get("tool_name"), str):
                args = obj.get("arguments") if isinstance(obj.get("arguments"), dict) else {}
                return Ok(InvokeTool(ToolCall(obj["tool_name"], {str(k): str(v) for k, v in args.items()})))
            return Err("MalformedModelActionSchema")
        except Exception as exc:
            return Err(f"ModelTransportOrParseError: {type(exc).__name__}: {str(exc)[:256]}")
        finally:
            conn.close()

    return _reason
