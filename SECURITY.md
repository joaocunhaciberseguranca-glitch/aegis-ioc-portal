# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `3.3.x` | Yes |
| `< 3.3.0` | Security fixes applied on latest release only |

## Security Architecture & Safe-by-Default Guarantees
`aegis-ioc-portal` is engineered with strict application security controls (OWASP Top 10):
- **Safe-by-Default Operation:** `DEMO_MODE=true`, `ENABLE_LIVE_SYNC=false`, and `ENABLE_EDL_FEEDS=false` by default — zero outbound firewall connections or exposed EDL endpoints until explicitly enabled.
- **Authentication, MFA & Session Hardening:** Salted password hashing (Werkzeug), forced initial password change, encrypted TOTP MFA secrets (Fernet with 10-minute pending TTL), replay protection, session fixation rotation (`session.clear()`), token-version revocation, and SQLite-backed rate limiting + lockout.
- **Request & Injection Defenses:** CSRF tokens + `Origin` / `Sec-Fetch-Site` enforcement, strict Content Security Policy (CSP without `unsafe-inline`), parameterized SQLite queries, defense-in-depth IP/FQDN/group-name validation before emitting any 1-by-1 firewall CLI script, and constant-time Bearer token validation (`hmac.compare_digest`) for opt-in EDL feeds.
- **SSRF & TLS Protection (Live Sync):** Explicit `FORTIGATE_ALLOWED_HOSTS` allowlist, literal IPv4 enforcement in live mode, mandatory TLS verification (`FORTIGATE_CA_BUNDLE`), and typed human confirmation (`SINCRONIZAR`).
- **Tamper-Evident Auditability:** HMAC-chained `audit.log` with optional external anchor verification (`AUDIT_ANCHOR_FILE`).

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)
If you discover a security vulnerability in `aegis-ioc-portal`:
1. **Do NOT open a public GitHub issue** with exploit details or real credentials.
2. Report privately via **GitHub Security Advisories** (**Security -> Advisories -> Report a vulnerability**) on this repository.
3. Include a minimal **synthetic** reproduction case (RFC 5737 test IPs only).

### Response Targets
- **Initial acknowledgement:** within **72 hours**
- **Triage & severity assessment:** within **7 days**
- **Fix & coordinated disclosure:** target `< 14 days` for Critical/High findings

## Trademark & Compliance Disclaimer
`aegis-ioc-portal` is an independent open-source project and is **not affiliated with, endorsed by, or sponsored by Fortinet, Inc.** or any other firewall vendor. It is a lab/portfolio and defense-enabling tool and is not formally certified for production compliance by itself.
