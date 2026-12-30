# Changelog

All notable changes to `aegis-ioc-portal` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [3.3.0] - 2026-12-30
### Added
- **Universal 1-by-1 Firewall CLI Script Exporter (`firewall_exporters.py`, `POST /export/firewall`):** Injection-safe, idempotent 1-by-1 CLI blocklist generation for 9 targets: FortiGate CLI, Palo Alto PAN-OS CLI, Cisco ASA/FTD CLI, MikroTik RouterOS, OPNsense/pfSense CSV, Linux `nftables`, Windows Defender Firewall (PowerShell), plain-text EDL, and a **Custom Any-Firewall Template** (`{value}`, `{obj_name}`, `{group}`).
- **Opt-In Authenticated EDL / Threat Feeds (`GET /feeds/ips.txt`, `/feeds/domains.txt`, `/feeds/all.txt`):** Disabled by default (`ENABLE_EDL_FEEDS=false`); requires a `>= 24`-character `EDL_FEED_TOKEN` via `Authorization: Bearer` with constant-time validation, per-IP rate limiting, and HMAC audit logging.
- **Automated Security Verification (`tests/test_universal_firewalls.py`):** Expanded suite to `24/24` pytest security/regression tests + Bandit SAST on `app.py` and `firewall_exporters.py` + `aegis-open` reusable GitHub Action (`SARIF 2.1.0`).
- **OpenSSF Best Practices Governance:** Added `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, and CI/License badges.

### Changed
- Rebranded repository from `fortigate-ioc-portal` to **`aegis-ioc-portal`** (vendor-agnostic multi-firewall positioning with explicit Fortinet® trademark independence notice).
- Upgraded GitHub Actions workflow to Node.js 24 (`actions/checkout@v6`, `actions/setup-python@v6`).

## [3.2.0] - 2026-12-27
### Added
- Hardened Flask IoC management portal with safe-by-default `DEMO_MODE=true` and `ENABLE_LIVE_SYNC=false`, TOTP MFA, replay protection, CSRF + Origin/Fetch Metadata checks, strict CSP, SSRF literal-IPv4 allowlist, HMAC tamper-evident audit chain with external anchor support, and `20/20` automated `pytest` security tests.
