# Red-Team Audit Report — Package 4 (`vectocheck-pkg4-dashboard-inspector`)

## Pass 1: Localhost DNS-Rebinding, CSRF, & Cross-Site Fetch Audit
- **Vulnerability 1.1 (DNS Rebinding Stealing CSRF Token from `GET /`):** Binding to `127.0.0.1` alone does NOT stop DNS rebinding: an attacker domain `rebind.evil.com` resolving to `127.0.0.1` can `GET /`, read the inline `SESSION_TOKEN` under Same-Origin Policy, and then `POST /api/run`!
- **Fix Applied:** Added `validate_host_header()` rejecting any HTTP `Host` header other than `127.0.0.1[:port]` / `localhost[:port]` with HTTP `421` (`DnsRebindingHostRejected`), paired with `Sec-Fetch-Site` enforcement (`same-origin` / `none`) and 192-bit constant-time `X-VectoCheck-Token` verification.

## Pass 2: Stored XSS, Unsafe-Inline CSP, & Slowloris Exhaustion Audit
- **Vulnerability 2.1 (`'unsafe-inline'` CSP Weakness & Clickjacking):** Allowing `script-src 'unsafe-inline'` weakens defense-in-depth if any DOM injection ever appears, and missing `frame-ancestors` allows iframe clickjacking on the Human Approval checkbox.
- **Fix Applied:** Replaced `'unsafe-inline'` with per-response cryptographic CSP nonces (`script-src 'nonce-...'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`), kept `textContent`-only DOM rendering, added `SOCKET_TIMEOUT_SEC = 10.0`, and enforced `MAX_POST_BYTES = 65_536`.

## Pass 3: Unverified `.air` Drift & Non-Finite JSON Smuggling Audit
- **Vulnerability 3.1 (Spec-to-Runtime Drift & Python `NaN` JSON Acceptance):** Python's `json.loads` accepts non-standard `NaN`/`Infinity` by default, and running the dashboard without re-verifying the `.air` contract risked executing an unverified spec.
- **Fix Applied:** Added `_reject_non_finite_constant` hook to `json.loads`, whitelisted `ALLOWED_CAP_NAMES`, and added mandatory pre-flight `parse_and_verify_air(air_spec_source)` before executing any episode.
