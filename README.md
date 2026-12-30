# `aegis-ioc-portal` — Vendor-Agnostic Firewall IoC Management Portal (1-by-1 CLI Exporters & EDL Threat Feeds)

[![CI](https://github.com/joaocunhaciberseguranca-glitch/aegis-ioc-portal/actions/workflows/ci.yml/badge.svg)](https://github.com/joaocunhaciberseguranca-glitch/aegis-ioc-portal/actions/workflows/ci.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19098/badge)](https://www.bestpractices.dev/projects/19098)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Security](https://img.shields.io/badge/OWASP-Hardened%20%7C%2024%20Security%20Tests-brightgreen.svg)](#testing--security-checks)

> **Governance & Docs:** [SECURITY.md](./SECURITY.md) · [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)

Hardened Python/Flask portal for managing Indicators of Compromise (IoCs) across **any firewall** via **1-by-1 CLI script exporters** (FortiGate, Palo Alto PAN-OS, Cisco ASA/FTD, MikroTik, OPNsense/pfSense, Linux `nftables`, Windows Defender Firewall + Custom Template), **opt-in authenticated EDL Threat Feeds**, and an optional Fortinet FortiGate® lab API connector — built with a **safe-by-default demo mode**, TOTP MFA, SQLite persistence, HMAC tamper-evident audit logging, and automated security testing.

> **Trademark & Independence Notice:** `aegis-ioc-portal` is an independent open-source project and is **not affiliated with, endorsed by, or sponsored by Fortinet, Inc.** FortiGate® and Fortinet® are registered trademarks of Fortinet, Inc.

> **Security notice:** `DEMO_MODE=true` and `ENABLE_LIVE_SYNC=false` are the defaults. Demo mode never contacts a firewall. Live synchronization modifies firewall objects, groups, and policies and must only be used in an explicitly authorized lab after configuration review and backup. This project is an educational/portfolio artifact and is **not certified for production**.

## Key Security Controls
- **Universal 1-by-1 Firewall Script Exporter (`firewall_exporters.py`):** Generates injection-safe, idempotent 1-by-1 CLI blocklists for **FortiGate CLI**, **Palo Alto PAN-OS**, **Cisco ASA/FTD**, **MikroTik RouterOS**, **OPNsense/pfSense CSV**, **Linux `nftables`**, **Windows Defender Firewall (PowerShell)**, plain-text EDL, and a **Custom Any-Firewall Template** (`{value}`, `{obj_name}`, `{group}`) — zero firewall admin credentials required.
- **Opt-In Authenticated EDL / Threat Feeds (`/feeds/ips.txt`, `/feeds/domains.txt`, `/feeds/all.txt`):** Disabled by default (`ENABLE_EDL_FEEDS=false`). When enabled with a `>= 24`-character `EDL_FEED_TOKEN`, firewalls supporting External Dynamic Lists (FortiGate Threat Feeds, Palo Alto EDL, OPNsense/pfSense, Sophos, Check Point) can poll blocklists over `Authorization: Bearer` with constant-time validation, rate limiting, and HMAC audit logging.
- **Authentication & MFA:** Salted password hashing (Werkzeug), forced initial password change, TOTP MFA (pending secrets encrypted in SQLite via Fernet with 10-minute expiry), replay protection, and account lockout + SQLite-backed rate limiting.
- **Session & Request Hardening:** CSRF token validation, Origin/Fetch Metadata checks, `fetch()`-based login flow, restrictive Content Security Policy (CSP), and session revocation via `token_version`.
- **SSRF & TLS Protection (Live Sync):** Explicit host allowlist (`FORTIGATE_ALLOWED_HOSTS`), literal IPv4 enforcement in live mode (mitigating DNS rebinding), mandatory TLS verification (`FORTIGATE_CA_BUNDLE`), and explicit typed confirmation (`SINCRONIZAR`).
- **Tamper-Evident Audit Logging:** HMAC-chained audit log (`audit.log`) with optional external anchor export (`exportar_ancora_auditoria()`) and verification (`AUDIT_ANCHOR_FILE`).
- **Automated Verification:** Regression and security test suites (`pytest`), static analysis (`bandit`), and dependency auditing (`pip-audit`).

## Quick Start (Demo Mode)

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
export FLASK_COOKIE_SECURE=false
export DEMO_MODE=true
python app.py
```

### Windows (PowerShell)
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
$env:FLASK_COOKIE_SECURE = "false"
$env:DEMO_MODE = "true"
python app.py
```

Open `http://127.0.0.1:5000`. On first startup, the default user is `admin` and a temporary password is printed once to the terminal (unless `ADMIN_PASSWORD` is set). Change the password and configure TOTP MFA.

## Testing & Security Checks
```bash
python -m pytest -v
bandit -r app.py
pip-audit -r requirements.txt
```

`tests/conftest.py` isolates each test run in a temporary SQLite database and closes rotating log handlers cleanly on teardown (Windows-safe).

## External Dynamic List (EDL / Threat Feed) Mode (Opt-In)
To let any EDL-capable firewall poll `1 IoC per line` automatically without exposing firewall admin credentials:
- Set `ENABLE_EDL_FEEDS=true`
- Set `EDL_FEED_TOKEN=<random-token-at-least-24-chars>`
- Point your firewall Threat Feed / EDL client over HTTPS with header `Authorization: Bearer <token>` to:
  - `/feeds/ips.txt` (IPv4 IoCs only)
  - `/feeds/domains.txt` (FQDN IoCs only)
  - `/feeds/all.txt` (both IPs and FQDNs)

## Live Sync Configuration (Authorized Lab Only)
Live synchronization is disabled by default. To test against an authorized lab FortiGate:
- Set `DEMO_MODE=false`
- Set `ENABLE_LIVE_SYNC=true`
- Set `FORTIGATE_ALLOWED_HOSTS=192.0.2.10:443` (replace with the authorized lab IPv4 address)
- Configure a valid TLS certificate (and `FORTIGATE_CA_BUNDLE` if using a private CA)
- Never disable TLS verification

## Audit Anchor Export
The HMAC chain detects in-place tampering; pair it with an externally stored anchor to detect full-history replacement:
```bash
python -c "import app; print(app.exportar_ancora_auditoria(), end='')" > anchor.txt
```
Store `anchor.txt` in immutable external storage and point `AUDIT_ANCHOR_FILE` to a read-only copy.

## Known Limitations
- Rate limiting uses local SQLite (for multi-host deployments, use centralized Redis).
- Live-sync concurrency lock is per-process (use a distributed lock with multiple workers).
- Direct dependencies are pinned in `requirements.txt`; generate a full hash-locked lockfile before production use.

## Part of the Aegis Open-Source Cyber Defense Suite
`aegis-ioc-portal` serves as the **human-in-the-loop perimeter containment layer** alongside:
- **[aegis-open](https://github.com/joaocunhaciberseguranca-glitch/aegis-open)** — Export external IoCs (`python -m aegis_open.cli ndr --input eve.json --out-iocs iocs.txt`) and import them here for human review and FortiGate synchronization. `aegis-open` also audits this repository automatically in CI.
- **[soc-shield](https://github.com/joaocunhaciberseguranca-glitch/soc-shield)** — Offline log pseudonymization before external review.
- **[endpoint-usb-dlp](https://github.com/joaocunhaciberseguranca-glitch/endpoint-usb-dlp)** & **[sysmon-wazuh-lab](https://github.com/joaocunhaciberseguranca-glitch/sysmon-wazuh-lab)** — Endpoint telemetry sources.

## Privacy & Portfolio Note
This repository is an independent open-source project and is **not affiliated with, endorsed by, or sponsored by Fortinet, Inc.** It contains no production keys, databases, logs, or real organizational data.

## License
Released under the [MIT License](./LICENSE).
