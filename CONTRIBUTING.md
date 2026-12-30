# Contributing to `aegis-ioc-portal`

Thank you for helping improve open-source, human-in-the-loop firewall IoC defense!

## Non-Negotiable Security & Engineering Rules
Every Pull Request MUST preserve these security invariants:
1. **Safe-by-Default Posture:** `DEMO_MODE=true`, `ENABLE_LIVE_SYNC=false`, and `ENABLE_EDL_FEEDS=false` must remain the defaults.
2. **Zero Injection & Strict Validation:** Never use `str.format` or shell interpolation on user input. All IPs, FQDNs, object names, group names, and custom templates must pass strict allowlist validation.
3. **OWASP Request & Auth Controls:** Preserve CSRF tokens, `Origin`/`Sec-Fetch-Site` verification, CSP headers without `unsafe-inline`, constant-time secret comparison (`hmac.compare_digest`), and HMAC audit logging for security-relevant actions.
4. **Tests Required for New Features:** Any new firewall exporter, feed format, or endpoint must include automated `pytest` security and regression tests in `tests/`.
5. **Synthetic Data Only:** Never commit real firewall IPs, credentials, `.db` files, `audit.log`, or `.coverage`. Use RFC 5737 test IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Mandatory Local Verification Before Submitting a PR
```powershell
# 1. Run full pytest security & regression test suite (24+ tests)
python -m pytest -v

# 2. Static security analysis (Bandit SAST)
python -m bandit -r app.py firewall_exporters.py -ll

# 3. Dependency vulnerability audit (optional, in venv)
pip-audit -r requirements.txt
```

All checks must pass with **0 errors** before merge.
