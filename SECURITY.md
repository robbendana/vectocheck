# Security Policy

## Scope and Threat Model

VectoCheck is built around strict capability containment, decidable execution, and fail-closed auditing. Before reporting a finding, please review the current boundaries and known non-goals in:

- [`docs/GATEWAY.md`](docs/GATEWAY.md) (Threat model in one page)
- [`docs/CONNECTOR.md`](docs/CONNECTOR.md) (Hosted stateless MCP connector limits)
- [`docs/INDEPENDENT_ASSESSMENT.md`](docs/INDEPENDENT_ASSESSMENT.md) (Hardening record and open limits)

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.5.x` | Yes |
| `< 0.5.0` | No |

## Reporting a Vulnerability

If you discover a verifier bypass, interpreter divergence, audit-log tamper vector, SSRF bypass, or gateway enforcement flaw:

1. **Do not** open a public GitHub issue with working exploit payloads against the live hosted connector (`https://vectocheck.vercel.app`) or downstream systems.
2. Open a [GitHub Security Advisory](https://github.com/robbendana/vectocheck/security/advisories/new) on this repository with:
   - A minimal `.air` snippet or policy reproduction case
   - The expected error code or behavior vs. actual output
   - Version or commit SHA tested
3. Never commit secrets, API keys, vault data, or `.jsonl` audit logs in reports or pull requests.

Once confirmed, every fixed verifier bypass is added to `tests/fixtures/invalid_vectors/` alongside its expected error code so both the Python and Rust engines reject it permanently.
