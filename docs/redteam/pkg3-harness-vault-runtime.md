# Red-Team Audit Report — Package 3 (`vectocheck-zip3-harness-vault-runtime`)

## Pass 1: Filesystem Escape, Dangling Symlinks, & Contract Type Confusion
- **Vulnerability 1.1 (Dangling Symlink Escape & Write TOCTOU):** Checking `candidate.exists() and candidate.is_symlink()` missed **dangling symlinks** (where `exists()` is `False` while `is_symlink()` is `True`), allowing `write_text()` to create arbitrary files at the symlink target outside the vault!
- **Fix Applied:** `_safe_note_path()` checks `raw_candidate.is_symlink()` *prior* to `.resolve()`, reads notes with `os.O_RDONLY | os.O_NOFOLLOW`, and writes notes via `0o600` `os.O_CREAT | os.O_EXCL` temp files followed by symlink re-verification and atomic `os.replace()`.
- **Vulnerability 1.2 (Python `bool`-is-`int` & Negative Step Underflow):** `isinstance(True, int)` is `True` in Python. Enforced `_is_strict_int()`, `0 <= step < max_steps <= 20`, immutable tuple checks, and postcondition immutability on `max_steps` and `allowed_tools`.

## Pass 2: SQLite FTS5 Crash Injection & SSRF / Redirect / IPv6-Mapped Smuggling
- **Vulnerability 2.1 (FTS5 `MATCH` Syntax Crash):** Adversarial queries like `'roadmap" * NEAR(('` threw uncaught `sqlite3.OperationalError`.
- **Fix Applied:** Extracted clean alphanumeric tokens and quoted each token (`"term1" OR "term2"`), guaranteeing zero SQLite exceptions on arbitrary untrusted strings.
- **Vulnerability 2.2 (HTTP 302 Redirect SSRF, Decimal IPs, & IPv4-Mapped IPv6 `[::ffff:169.254.169.254]`):** Default `urllib` follows `302` redirects to internal cloud metadata or `file://`, and string checks missed decimal IPs (`2130706433`) and IPv6-mapped IPv4 addresses.
- **Fix Applied:** Installed `_NoRedirectHandler` (blocks all 3xx redirects), added `validate_llm_endpoint_url()` using `ipaddress` with `.ipv4_mapped` unwrapping to block `169.254.0.0/16` and `fe80::/10` unconditionally, and capped HTTP body reads at `262_144` bytes.

## Pass 3: Unrecorded Actions Under Audit Faults & JSONL Tampering
- **Vulnerability 3.1 (Silent Audit Drop on Error Branches):** Earlier drafts ignored `Err` returned by `caps.audit_log(...)` inside `Blocked` and `DeniedByHuman` branches, meaning disk-full or injected audit failures allowed unrecorded security events.
- **Fix Applied:** Added fail-closed `_must_audit()` across *every* branch, banned reserved hash keys (`seq`, `prev_hash`, `hash`) in caller events, and added `O_APPEND | O_NOFOLLOW` `fsync` JSONL persistence with `verify_and_load_jsonl()`.
