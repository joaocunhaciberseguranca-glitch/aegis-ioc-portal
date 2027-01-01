import re

import pytest
from werkzeug.security import generate_password_hash

from firewall_exporters import SUPPORTED_VENDORS, render_firewall_script


SAMPLE_RECORDS = [
    {"value": "198.51.100.42", "type": "IP", "obj_name": "IOC_IP_1"},
    {"value": "evil-c2.example.net", "type": "DOMAIN", "obj_name": "IOC_DNS_2"},
]


def _login_operator(portal, username="fw_export_op", password="ExportOpPass#2026!"):
    with portal.db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO users(username, password_hash, role, active, must_change_password, totp_enabled) "
            "VALUES (?, ?, 'operador', 1, 0, 1)",
            (username, generate_password_hash(password)),
        )
        uid = conn.execute("SELECT id, token_version FROM users WHERE username=?", (username,)).fetchone()
    c = portal.app.test_client()
    with c.session_transaction() as sess:
        sess["logged_in"] = True
        sess["uid"] = uid["id"]
        sess["tv"] = uid["token_version"]
        sess["login_ts"] = 9999999999.0
        sess["csrf_token"] = "a" * 64
    return c, "a" * 64


def test_all_builtin_vendor_exporters_render_1_by_1_scripts():
    for vendor in SUPPORTED_VENDORS:
        if vendor == "custom":
            txt, fname = render_firewall_script(
                "custom",
                SAMPLE_RECORDS,
                group_name="SOC_BLK",
                custom_ip_tpl="deny ip {value} name {obj_name} grp {group}",
                custom_domain_tpl="deny fqdn {value} name {obj_name} grp {group}",
            )
            assert "deny ip 198.51.100.42 name IOC_IP_1 grp SOC_BLK" in txt
            assert "deny fqdn evil-c2.example.net name IOC_DNS_2 grp SOC_BLK" in txt
            assert fname.endswith(".txt")
        else:
            txt, fname = render_firewall_script(vendor, SAMPLE_RECORDS, group_name="SOC_BLK")
            assert re.search(r"(?<![0-9.])198\.51\.100\.42(?![0-9.])", txt)
            assert re.search(r"(?<![A-Za-z0-9.-])evil-c2\.example\.net\.?(?![A-Za-z0-9.-])", txt)
            assert fname


def test_firewall_exporter_rejects_command_injection_and_bad_templates():
    with pytest.raises(ValueError):
        render_firewall_script("mikrotik_cli", SAMPLE_RECORDS, group_name="GRP; rm -rf /")
    with pytest.raises(ValueError):
        render_firewall_script("custom", SAMPLE_RECORDS, custom_ip_tpl="deny {__class__}")
    with pytest.raises(ValueError):
        render_firewall_script("unknown_fw", SAMPLE_RECORDS)


def test_export_firewall_route_requires_auth_and_works_with_csrf(portal):
    # Unauthenticated POST without CSRF is rejected
    c_anon = portal.app.test_client()
    assert c_anon.post("/export/firewall", data={"vendor": "mikrotik_cli"}).status_code == 400

    # Seed IoCs and test authenticated export
    with portal.db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO iocs(value, type, source, obj_name, created_by) VALUES (?, ?, ?, ?, ?)",
            ("198.51.100.77", "IP", "LAB", "IOC_IP_77", "fw_export_op"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO iocs(value, type, source, obj_name, created_by) VALUES (?, ?, ?, ?, ?)",
            ("beacon.example.org", "DOMAIN", "LAB", "IOC_DNS_77", "fw_export_op"),
        )

    c, csrf = _login_operator(portal)
    r = c.post(
        "/export/firewall",
        data={"csrf_token": csrf, "vendor": "paloalto_cli", "group_name": "AEGIS_GRP"},
        headers={"Origin": "http://localhost"},
    )
    assert r.status_code == 200
    body = r.data.decode("utf-8")
    assert "set address IOC_IP_77 ip-netmask 198.51.100.77/32" in body
    assert "set address IOC_DNS_77 fqdn beacon.example.org" in body
    assert "set address-group AEGIS_GRP static" in body

    # Malicious group name returns 400
    r_bad = c.post(
        "/export/firewall",
        data={"csrf_token": csrf, "vendor": "mikrotik_cli", "group_name": "BAD;DROP"},
        headers={"Origin": "http://localhost"},
    )
    assert r_bad.status_code == 400


def test_edl_feeds_disabled_by_default_and_require_bearer_when_enabled(portal, monkeypatch):
    c = portal.app.test_client()

    # Disabled by default -> 404 (safe-by-default)
    monkeypatch.setattr(portal, "ENABLE_EDL_FEEDS", False)
    assert c.get("/feeds/ips.txt").status_code == 404

    # Enable with strong token (>= 24 chars)
    token = "StrongRandomEDLFeedToken#2026!"
    monkeypatch.setattr(portal, "ENABLE_EDL_FEEDS", True)
    monkeypatch.setattr(portal, "EDL_FEED_TOKEN", token)

    # Missing or invalid Bearer token -> 401
    assert c.get("/feeds/ips.txt").status_code == 401
    assert c.get("/feeds/ips.txt", headers={"Authorization": "Bearer wrong-token"}).status_code == 401

    # Valid Bearer token -> 200 plain-text 1 IoC per line
    r_ips = c.get("/feeds/ips.txt", headers={"Authorization": f"Bearer {token}"})
    assert r_ips.status_code == 200
    ip_lines = r_ips.data.decode("utf-8").splitlines()
    assert "198.51.100.77" in ip_lines
    assert "beacon.example.org" not in ip_lines

    r_doms = c.get("/feeds/domains.txt", headers={"Authorization": f"Bearer {token}"})
    assert r_doms.status_code == 200
    dom_lines = r_doms.data.decode("utf-8").splitlines()
    assert "beacon.example.org" in dom_lines
    assert "198.51.100.77" not in dom_lines

    # Unknown feed path -> 404
    assert c.get("/feeds/secret.txt", headers={"Authorization": f"Bearer {token}"}).status_code == 404
