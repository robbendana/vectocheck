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
import copy
from dataclasses import dataclass
import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import stat
import threading
import time
from typing import Any, Callable, Generic, Iterator, TypeVar, Union
import unicodedata
import urllib.parse

T = TypeVar("T")
E = TypeVar("E")

HARD_MAX_STEPS = 20
MAX_LIST_LEN = 1_024              # matches interpreter/checker List cap
MAX_NOTE_BYTES = 131_072          # 128 KiB max per Markdown note
MAX_ANCHOR_BYTES = 4_096          # 4 KiB max for .head anchor JSON
MAX_AUDIT_BYTES = 16_777_216      # 16 MiB max per JSONL audit log
MAX_LLM_RESPONSE_BYTES = 262_144  # 256 KiB max HTTP payload from LLM endpoint
MIN_AUDIT_KEY_BYTES = 16
SAFE_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")
_WINDOWS_RESERVED_SLUGS = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def _write_all(fd: int, data: bytes) -> None:
    """Write every byte in `data` to `fd`, retrying partial writes."""
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write: os.write returned 0 bytes")
        written += n


def _read_fd_bounded(
    fd: int,
    max_bytes: int,
    too_large_err: str,
    not_reg_err: str,
    reject_hardlinks: bool = False,
) -> Result[bytes, str]:
    """Read an already-opened regular file descriptor to EOF within `max_bytes`."""
    try:
        st = os.fstat(fd)
    except OSError as exc:
        return Err(f"SafeStatError: {exc}")
    if not stat.S_ISREG(st.st_mode):
        return Err(not_reg_err)
    if reject_hardlinks and st.st_nlink > 1:
        return Err("HardlinkBlocked")
    if st.st_size > max_bytes:
        return Err(too_large_err)
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            chunk = os.read(fd, min(65_536, max_bytes + 1 - total))
        except OSError as exc:
            return Err(f"SafeReadError: {exc}")
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            return Err(too_large_err)
    return Ok(b"".join(chunks))


def _open_regular_ro(
    path: Path,
    symlink_err: str,
    not_found_err: str | None,
    not_reg_err: str,
    io_err_prefix: str,
) -> Result[int | None, str]:
    """Open `path` read-only after verifying lstat shows a regular non-symlink file."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return Ok(None) if not_found_err is None else Err(not_found_err)
    except OSError as exc:
        return Err(f"{io_err_prefix}: {type(exc).__name__}")
    if stat.S_ISLNK(st.st_mode):
        return Err(symlink_err)
    if not stat.S_ISREG(st.st_mode):
        return Err(not_reg_err)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        return Ok(os.open(path, flags))
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", -1):
            return Err(symlink_err)
        if exc.errno == errno.ENOENT:
            return Ok(None) if not_found_err is None else Err(not_found_err)
        return Err(f"{io_err_prefix}: {type(exc).__name__}")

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
        defer_anchor_sync: bool = False,
    ) -> None:
        if hmac_key is not None:
            if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < MIN_AUDIT_KEY_BYTES:
                raise ValueError(f"hmac_key must be at least {MIN_AUDIT_KEY_BYTES} bytes")
            hmac_key = bytes(hmac_key)
        self._key: bytes | None = hmac_key
        self._on_head = on_head
        self._lock = threading.Lock()
        self._unanchored_tail = False
        self._write_uncertain = False
        self._recovered_unanchored_seq: int | None = None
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
            anchor_path = self._anchor_path(self._jsonl_path)
            if self._jsonl_path.exists():
                loaded = self.verify_and_load_jsonl(self._jsonl_path, hmac_key=self._key)
                if isinstance(loaded, Err):
                    raise RuntimeError(f"Corrupted existing audit log '{self._jsonl_path}': {loaded.error}")
                self._events = loaded.value
                if self._events:
                    self._prev_hash = self._events[-1]["hash"]
                anchor = self._read_anchor(anchor_path, self._key)
                if isinstance(anchor, Err):
                    raise RuntimeError(f"Audit anchor for '{self._jsonl_path}' is unreadable: {anchor.error}")
                # If we recovered a 1-event-ahead tail (or an empty log with no anchor yet), sync now unless deferred.
                if anchor.value is None or anchor.value[0] < len(self._events):
                    is_unanchored_tail = anchor.value is not None and anchor.value[0] < len(self._events)
                    if is_unanchored_tail:
                        self._recovered_unanchored_seq = len(self._events) - 1
                    if defer_anchor_sync and is_unanchored_tail:
                        self._unanchored_tail = True
                    else:
                        synced = self._write_anchor(len(self._events), self._prev_hash)
                        if isinstance(synced, Err):
                            raise RuntimeError(f"Could not sync audit anchor for '{self._jsonl_path}': {synced.error}")
            else:
                anchor = self._read_anchor(anchor_path, self._key)
                if isinstance(anchor, Err):
                    raise RuntimeError(f"Audit anchor for '{self._jsonl_path}' is unreadable: {anchor.error}")
                if anchor.value is not None and anchor.value[0] > 0:
                    raise RuntimeError(
                        f"Audit log '{self._jsonl_path}' is missing but its anchor records {anchor.value[0]} events"
                    )
                if anchor.value is None and self._jsonl_path.parent.is_dir():
                    init_anchor = self._write_anchor(0, self._prev_hash)
                    if isinstance(init_anchor, Err):
                        raise RuntimeError(f"Could not initialize audit anchor for '{self._jsonl_path}': {init_anchor.error}")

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
        opened = _open_regular_ro(
            anchor_path,
            "AuditAnchorSymlinkBlocked",
            None,
            "AuditAnchorNotRegularFile",
            "AuditAnchorParseError",
        )
        if isinstance(opened, Err):
            return opened
        if opened.value is None:
            return Ok(None)
        fd = opened.value
        try:
            raw_res = _read_fd_bounded(fd, MAX_ANCHOR_BYTES, "AuditAnchorTooLarge", "AuditAnchorNotRegularFile")
        finally:
            os.close(fd)
        if isinstance(raw_res, Err):
            return raw_res
        try:
            obj = json.loads(raw_res.value.decode("utf-8"))
            count, head, mac = obj["count"], obj["head"], obj["mac"]
        except Exception as exc:
            return Err(f"AuditAnchorParseError: {type(exc).__name__}")
        if (
            not _is_strict_int(count)
            or count < 0
            or not isinstance(head, str)
            or len(head) != 64
            or not isinstance(mac, str)
            or (count == 0 and head != "0" * 64)
        ):
            return Err("AuditAnchorMalformed")
        if not hmac.compare_digest(mac.encode("utf-8"), cls._anchor_mac(key, count, head).encode("utf-8")):
            return Err("AuditAnchorTampered")
        return Ok((count, head))

    def _write_anchor(self, count: int, head: str) -> Result[None, str]:
        assert self._jsonl_path is not None
        anchor_path = self._anchor_path(self._jsonl_path)
        payload = json.dumps({"count": count, "head": head, "mac": self._anchor_mac(self._key, count, head)}, sort_keys=True)
        tmp = anchor_path.with_name(f".{anchor_path.name}.{secrets.token_hex(8)}.tmp")
        try:
            if anchor_path.is_symlink():
                return Err("AuditAnchorSymlinkBlocked")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                _write_all(fd, payload.encode("utf-8"))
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
        with self._lock:
            return len(self._events), self._prev_hash

    @property
    def unanchored_tail(self) -> bool:
        """True if this instance appended to JSONL on disk cleanly but failed to update its checkpoint."""
        with self._lock:
            return self._unanchored_tail

    @property
    def write_uncertain(self) -> bool:
        """True if a disk write/fsync/close failed after opening/writing audit JSONL."""
        with self._lock:
            return self._write_uncertain

    @property
    def audit_write_uncertain(self) -> bool:
        """True if an append's on-disk persistence or checkpoint update could not be verified."""
        with self._lock:
            return self._write_uncertain or self._unanchored_tail

    @property
    def recovered_unanchored_seq(self) -> int | None:
        """Sequence number of a 1-event-ahead unanchored tail detected during __init__, if any."""
        with self._lock:
            return self._recovered_unanchored_seq

    def sync_unanchored_tail(self) -> Result[None, str]:
        """Flush a deferred startup 1-event-ahead tail checkpoint to `<log>.head` and clear lockout."""
        with self._lock:
            if self._write_uncertain:
                return Err("AuditLogWriteUncertain")
            if self._jsonl_path is None or not self._unanchored_tail:
                return Ok(None)
            if self._recovered_unanchored_seq is None or self._recovered_unanchored_seq != len(self._events) - 1:
                return Err("AuditLogAnchorOutOfSync")
            synced = self._write_anchor(len(self._events), self._prev_hash)
            if isinstance(synced, Err):
                return synced
            self._unanchored_tail = False
            return Ok(None)

    def append(self, event: dict[str, Any]) -> Result[None, str]:
        if not isinstance(event, dict):
            return Err("AuditEventMustBeDict")
        for reserved in ("seq", "prev_hash", "hash"):
            if reserved in event:
                return Err(f"ReservedAuditFieldForbidden: '{reserved}'")
        try:
            payload = copy.deepcopy(event)
        except Exception as exc:
            return Err(f"AuditSerializationError: {exc}")

        with self._lock:
            if self._write_uncertain:
                return Err("AuditLogWriteUncertain")
            if self._unanchored_tail:
                return Err("AuditLogAnchorOutOfSync")
            next_seq = len(self._events)
            payload["seq"] = next_seq
            payload["prev_hash"] = self._prev_hash
            try:
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, RecursionError) as exc:
                return Err(f"AuditSerializationError: {exc}")

            digest = self._digest(self._key, canonical)
            payload["hash"] = digest
            next_count = next_seq + 1

            if self._jsonl_path is not None:
                try:
                    if self._jsonl_path.is_symlink():
                        return Err("AuditLogSymlinkBlocked")
                    line_bytes = (json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
                    fd = os.open(self._jsonl_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
                except OSError as exc:
                    return Err(f"AuditPersistenceIOError: {exc}")

                try:
                    try:
                        _write_all(fd, line_bytes)
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                except OSError as exc:
                    self._write_uncertain = True
                    return Err(f"AuditPersistenceUncertainIOError: {exc}")

                # Record is durable on disk. Update the local anchor before committing in-memory
                # state; if anchor persistence fails, the instance locks out further appends so
                # disk cannot drift more than one event ahead of the anchor.
                anchored = self._write_anchor(next_count, digest)
                if isinstance(anchored, Err):
                    self._unanchored_tail = True
                    return anchored

            if self._on_head is not None:
                try:
                    self._on_head(next_count, digest)
                except Exception as exc:
                    if self._jsonl_path is not None:
                        self._unanchored_tail = True
                    return Err(f"AuditAnchorCallbackError: {type(exc).__name__}")

            self._prev_hash = digest
            self._events.append(payload)
            return Ok(None)

    def events(self) -> list[dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(e) for e in self._events]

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
        with self._lock:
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
        if hmac_key is not None:
            if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < MIN_AUDIT_KEY_BYTES:
                return Err(f"InvalidHmacKey: must be at least {MIN_AUDIT_KEY_BYTES} bytes")
            hmac_key = bytes(hmac_key)
        p = Path(path)
        opened = _open_regular_ro(
            p,
            "AuditLogSymlinkBlocked",
            "AuditLogNotFound",
            "AuditLogNotRegularFile",
            "AuditParseError",
        )
        if isinstance(opened, Err):
            return opened
        assert opened.value is not None
        fd = opened.value
        try:
            raw_res = _read_fd_bounded(fd, MAX_AUDIT_BYTES, "AuditLogTooLarge", "AuditLogNotRegularFile")
        finally:
            os.close(fd)
        if isinstance(raw_res, Err):
            return raw_res

        records: list[dict[str, Any]] = []
        try:
            raw_text = raw_res.value.decode("utf-8")
            if raw_text == "":
                raw_lines: list[str] = []
            elif raw_text.endswith("\n"):
                raw_lines = raw_text[:-1].split("\n")
            else:
                raw_lines = raw_text.split("\n")
            for line in raw_lines:
                if not line.strip():
                    return Err("AuditParseError: blank line")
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
            if count > len(records) or len(records) - count > 1:
                return Err("AuditLogTruncatedOrRolledBack")
            if count == 0:
                if head != "0" * 64:
                    return Err("AuditLogTruncatedOrRolledBack")
            elif records[count - 1]["hash"] != head:
                return Err("AuditLogTruncatedOrRolledBack")

        if expected_count is not None or expected_head is not None:
            n = len(records) if expected_count is None else expected_count
            if not _is_strict_int(n) or n < 0 or n > len(records):
                return Err("AuditExternalAnchorMismatch")
            if expected_head is not None:
                actual_head = "0" * 64 if n == 0 else records[n - 1]["hash"]
                if actual_head != expected_head:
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
        self._check_sqlite_files()
        self._init_db()
        self._case_insensitive = self._detect_case_insensitive()
        self.reindex()

    def _check_sqlite_files(self) -> None:
        for suffix in ("", "-wal", "-shm", "-journal"):
            p = Path(f"{self.db_path}{suffix}")
            if p.is_symlink():
                raise ValueError(f"SQLite index file cannot be a symlink: {p.name}")
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                raise ValueError(f"SQLite index file must be a single regular file: {p.name}")

    def _detect_case_insensitive(self) -> bool:
        alt = self.vault_dir / self.db_path.name.upper()
        try:
            return alt.exists() and os.path.samefile(self.db_path, alt)
        except OSError:
            return False

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """One transaction on a connection that is always closed (sqlite3's own context manager
        commits but never closes, which leaks a file handle per call)."""
        self._check_sqlite_files()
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
        if cleaned.upper() in _WINDOWS_RESERVED_SLUGS:
            return Err(f"ReservedDeviceSlugForbidden: '{raw_title}'")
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

    def _iter_safe_notes(self) -> Iterator[Path]:
        for p in sorted(self.vault_dir.glob("*.md")):
            if p.is_symlink() or not p.is_file() or p.resolve().parent != self.vault_dir:
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                continue
            yield p

    def reindex(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM notes_fts")
            for p in self._iter_safe_notes():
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
            raw_res = _read_fd_bounded(
                fd,
                MAX_NOTE_BYTES,
                "NoteExceedsMaxBytes",
                "NotARegularFile",
                reject_hardlinks=True,
            )
            if isinstance(raw_res, Err):
                return raw_res
            return Ok(raw_res.value.decode("utf-8", errors="replace"))
        finally:
            os.close(fd)

    def list_notes(self) -> Result[list[str], str]:
        notes: list[str] = []
        try:
            for p in self._iter_safe_notes():
                notes.append(p.stem)
                if len(notes) >= MAX_LIST_LEN:
                    break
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

        try:
            st_target = os.lstat(target)
        except FileNotFoundError:
            st_target = None
        except OSError as exc:
            return Err(f"VaultWriteIOError: {exc}")
        if st_target is not None:
            if stat.S_ISLNK(st_target.st_mode):
                return Err(f"SymlinkBlocked: '{title}'")
            if not stat.S_ISREG(st_target.st_mode):
                return Err(f"NotARegularFile: '{title}'")
            if st_target.st_nlink > 1:
                return Err(f"HardlinkBlocked: '{title}'")

        # Atomic temp-file write + symlink/hardlink re-check before os.replace (closes TOCTOU)
        tmp_name = f".tmp_{target.stem}_{secrets.token_hex(8)}"
        tmp_path = self.vault_dir / tmp_name
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                _write_all(fd, encoded)
                os.fsync(fd)
            finally:
                os.close(fd)

            if target.is_symlink():
                tmp_path.unlink(missing_ok=True)
                return Err(f"SymlinkBlocked: '{title}'")
            try:
                st_now = os.lstat(target)
            except FileNotFoundError:
                st_now = None
            if st_now is not None and (not stat.S_ISREG(st_now.st_mode) or st_now.st_nlink > 1):
                tmp_path.unlink(missing_ok=True)
                return Err(f"HardlinkBlocked: '{title}'" if st_now.st_nlink > 1 else f"NotARegularFile: '{title}'")
            os.replace(tmp_path, target)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            return Err(f"VaultWriteIOError: {exc}")

        try:
            with self._connect() as conn:
                if self._case_insensitive:
                    canonical_slug = target.stem
                    try:
                        for p in self._iter_safe_notes():
                            if p.stem.lower() == target.stem.lower():
                                canonical_slug = p.stem
                                break
                    except OSError:
                        pass
                    conn.execute("DELETE FROM notes_fts WHERE slug = ? COLLATE NOCASE", (canonical_slug,))
                    conn.execute("INSERT INTO notes_fts(slug, body) VALUES (?, ?)", (canonical_slug, body))
                else:
                    conn.execute("DELETE FROM notes_fts WHERE slug = ?", (target.stem,))
                    conn.execute("INSERT INTO notes_fts(slug, body) VALUES (?, ?)", (target.stem, body))
        except (sqlite3.Error, ValueError) as exc:
            # The note is on disk; only the search index is stale (rebuilt by reindex()).
            return Err(f"NoteSavedButIndexFailed: {exc}")
        return Ok(None)

    def search(self, query: str, limit: int = 5) -> Result[list[str], str]:
        if not _is_strict_int(limit) or limit < 1 or limit > 20:
            return Err("InvalidSearchLimit")
        if not isinstance(query, str) or "\x00" in query:
            return Err("InvalidSearchQuery")
        tokens = re.findall(r"\w+", unicodedata.normalize("NFC", query))
        if not tokens:
            return Ok([])
        tokens = [t[:64] for t in tokens[:12]]
        safe_fts_query = " OR ".join(f'"{t}"' for t in tokens)
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT slug, body FROM notes_fts WHERE notes_fts MATCH ? ORDER BY bm25(notes_fts), slug LIMIT ?",
                    (safe_fts_query, limit),
                ).fetchall()
        except (sqlite3.Error, ValueError) as exc:
            return Err(f"VaultIndexError: {exc}")
        return Ok([f"{slug}: {self._snippet(body, tokens)}" for slug, body in rows])

    @staticmethod
    def _snippet(body: str, tokens: list[str], width: int = 160) -> str:
        """A bounded excerpt around the first hit. (FTS5's own snippet() takes seconds on a
        note that repeats the search term thousands of times, which a note author controls.)"""
        nonempty = [t for t in tokens if t]
        hit = 0
        if nonempty:
            pat = re.compile("|".join(re.escape(t) for t in nonempty), re.IGNORECASE)
            match = pat.search(body)
            if match is not None:
                hit = match.start()
        start = max(0, hit - width // 4)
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
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_LIMITED_BROADCAST = ipaddress.ip_address("255.255.255.255")
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")
_V4_COMPAT_PREFIX = ipaddress.ip_network("::/96")
_V4_TRANSLATED_PREFIX = ipaddress.ip_network("::ffff:0:0:0/96")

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
        if (
            ip_obj in _NAT64_PREFIX
            or ip_obj in _V4_TRANSLATED_PREFIX
            or (ip_obj in _V4_COMPAT_PREFIX and as_int > 1)
        ):
            out.append(ipaddress.IPv4Address(as_int & 0xFFFFFFFF))
    return out

def check_ip_allowed(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private_localhost: bool) -> Result[None, str]:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _NAT64_LOCAL_PREFIX:
        return Err(f"BlockedIpv6TransitionAddress: {ip_obj}")
    for cand in _embedded_addresses(ip_obj):
        # ALWAYS blocked: link-local (169.254.0.0/16, fe80::/10, where instance metadata lives),
        # unspecified, multicast, "this network" (0.0.0.0/8), limited broadcast (255.255.255.255),
        # and the named metadata endpoints above.
        if (
            cand.is_link_local
            or cand.is_unspecified
            or cand.is_multicast
            or cand in _THIS_NETWORK
            or cand == _LIMITED_BROADCAST
            or cand in _METADATA_ADDRESSES
        ):
            return Err(f"BlockedDangerousIpRange: {cand}")
        if cand is not ip_obj and isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is None:
            # NAT64 / 6to4 / Teredo / IPv4-compatible / IPv4-translated wrappers have no place in an LLM endpoint.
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
        if getattr(literal, "scope_id", None):
            return Err("Ipv6ZoneIdForbidden")
        chk = check_ip_allowed(literal, allow_private_localhost)
        if isinstance(chk, Err):
            return chk
        addresses.append(str(literal))
    else:
        if not host.isascii() or not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.?", host) or ".." in host:
            return Err(f"InvalidHostName: '{host}'")
        host_norm = host.lower().rstrip(".")
        if host_norm == "metadata.google.internal" or host_norm.endswith(".metadata.google.internal"):
            return Err("BlockedMetadataDomain")
        if not allow_private_localhost and (
            host_norm in ("localhost", "localhost.localdomain")
            or host_norm.endswith(".localhost")
            or host_norm.endswith(".localhost.localdomain")
        ):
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
                if getattr(resolved_ip, "scope_id", None) or (len(info[4]) >= 4 and bool(info[4][3])):
                    return Err("Ipv6ZoneIdForbidden")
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
    timeout_sec: float = 30,
    allow_private_localhost: bool = True,
) -> Callable[[str, list[str]], Result[AgentAction, str]]:
    if not isinstance(timeout_sec, (int, float)) or isinstance(timeout_sec, bool) or not math.isfinite(timeout_sec) or timeout_sec <= 0:
        raise ValueError("timeout_sec must be a positive finite number")
    if not isinstance(api_key, str) or "\x00" in api_key or "\r" in api_key or "\n" in api_key:
        raise ValueError("InvalidApiKey")
    url_check = _vet_llm_endpoint(base_url, allow_private_localhost, resolve_dns=False)
    if isinstance(url_check, Err):
        raise ValueError(url_check.error)
    if not allow_private_localhost and api_key and url_check.value.scheme != "https":
        raise ValueError("PlaintextHttpWithApiKeyForbidden")

    def _reason(prompt: str, allowed_tools: list[str]) -> Result[AgentAction, str]:
        # Resolve once per call, vet every address, then connect to a vetted address directly.
        # There is no second lookup for a DNS-rebinding attacker to answer differently, no
        # proxy from the environment, and no redirect following (http.client never follows).
        vetted = _vet_llm_endpoint(base_url, allow_private_localhost, resolve_dns=True)
        if isinstance(vetted, Err):
            return vetted
        ep = vetted.value
        if not allow_private_localhost and api_key and ep.scheme != "https":
            return Err("PlaintextHttpWithApiKeyForbidden")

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
        conn: http.client.HTTPConnection | None = None
        try:
            last_exc: OSError | None = None
            for addr in ep.addresses:
                candidate = conn_cls(ep.host, ep.port, addr, timeout_sec)
                try:
                    candidate.connect()
                    conn = candidate
                    break
                except ssl.SSLError:
                    candidate.close()
                    raise
                except OSError as exc:
                    candidate.close()
                    last_exc = exc
            if conn is None:
                assert last_exc is not None
                raise last_exc

            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            deadline = time.monotonic() + timeout_sec
            if getattr(conn, "sock", None) is not None:
                conn.sock.settimeout(timeout_sec)
            conn.request("POST", ep.path, body=body, headers=headers)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return Err("ModelResponseTimeout")
            if getattr(conn, "sock", None) is not None:
                conn.sock.settimeout(remaining)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                return Err(f"SsrfProtectionRedirectBlocked: HTTP {resp.status}")
            if resp.status != 200:
                return Err(f"ModelHttpError: HTTP {resp.status}")

            chunks: list[bytes] = []
            total = 0
            read_chunk = getattr(resp, "read1", resp.read)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return Err("ModelResponseTimeout")
                if getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(remaining)
                to_read = min(16_384, MAX_LLM_RESPONSE_BYTES + 1 - total)
                chunk = read_chunk(to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_LLM_RESPONSE_BYTES:
                    return Err("ModelResponseTooLarge")
            raw_bytes = b"".join(chunks)

            raw = json.loads(raw_bytes.decode("utf-8"))
            content = raw["choices"][0]["message"]["content"].strip()
            obj = json.loads(content)
            if not isinstance(obj, dict):
                return Err("MalformedModelActionSchema")
            if obj.get("type") == "final" and type(obj.get("answer")) is str:
                return Ok(FinalAnswer(obj["answer"]))
            if obj.get("type") == "tool" and type(obj.get("tool_name")) is str:
                args = obj.get("arguments")
                if not isinstance(args, dict) or not all(type(k) is str and type(v) is str for k, v in args.items()):
                    return Err("MalformedModelActionSchema")
                return Ok(InvokeTool(ToolCall(obj["tool_name"], dict(args))))
            return Err("MalformedModelActionSchema")
        except TimeoutError:
            return Err("ModelResponseTimeout")
        except Exception as exc:
            return Err(f"ModelTransportOrParseError: {type(exc).__name__}: {str(exc)[:256]}")
        finally:
            if conn is not None:
                conn.close()

    return _reason
