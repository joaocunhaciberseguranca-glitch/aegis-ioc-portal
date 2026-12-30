"""Universal 1-by-1 Firewall Script Exporter & Custom Template Generator for aegis-ioc-portal.

100% Python stdlib, strictly offline, injection-safe.
Generates idempotent 1-by-1 CLI scripts (plus rollback guidance) for firewalls that require
individual IP/FQDN object creation:
- FortiGate CLI (Fortinet FortiGate® syntax)
- Palo Alto PAN-OS CLI
- Cisco ASA / FTD CLI
- MikroTik RouterOS CLI
- OPNsense / pfSense Bulk Alias CSV
- Linux nftables
- Windows Defender Firewall (PowerShell)
- Plain-text EDL / Threat Feed (1 IoC per line)
- Custom Any-Firewall Template ({value}, {obj_name}, {group})
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable, Mapping

SAFE_GROUP_RE = re.compile(r"^[A-Za-z0-9_.-]{1,63}$")
SAFE_OBJ_RE = re.compile(r"^[A-Za-z0-9_.-]{1,79}$")
SAFE_DNS_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
ALLOWED_TPL_TOKENS = re.compile(r"\{(value|obj_name|group)\}")

SUPPORTED_VENDORS: dict[str, tuple[str, str]] = {
    "fortigate_cli": ("FortiGate CLI (1-by-1 IP & FQDN)", "fortigate_blocklist.conf"),
    "paloalto_cli": ("Palo Alto PAN-OS CLI (1-by-1 IP & FQDN)", "paloalto_blocklist.txt"),
    "cisco_asa_cli": ("Cisco ASA / FTD CLI (1-by-1 IP & FQDN)", "cisco_asa_blocklist.txt"),
    "mikrotik_cli": ("MikroTik RouterOS CLI (1-by-1 IP & DNS)", "mikrotik_blocklist.rsc"),
    "opnsense_csv": ("OPNsense / pfSense Alias CSV", "opnsense_aliases.csv"),
    "nftables_cli": ("Linux nftables (IPv4 Blocklist Set)", "nftables_blocklist.nft"),
    "windows_firewall_ps1": ("Windows Defender Firewall (PowerShell)", "windows_fw_blocklist.ps1"),
    "edl_plain": ("Plain-Text EDL / Threat Feed (1 per line)", "aegis_edl_feed.txt"),
    "custom": ("Custom Firewall Template (Any Firewall)", "custom_firewall_blocklist.txt"),
}


def _validate_group(group_name: str) -> str:
    g = (group_name or "").strip()
    if not SAFE_GROUP_RE.match(g):
        raise ValueError("Invalid group name: use 1-63 alphanumeric, '.', '_' or '-' characters.")
    return g


def _validate_template_line(tpl: str, label: str) -> str:
    t = (tpl or "").strip()
    if not t:
        return ""
    if len(t) > 240 or CTRL_RE.search(t):
        raise ValueError(f"Invalid {label}: exceeds 240 chars or contains control characters.")
    rem = ALLOWED_TPL_TOKENS.sub("", t)
    if "{" in rem or "}" in rem:
        raise ValueError(f"Invalid {label}: only {{value}}, {{obj_name}}, and {{group}} placeholders are allowed.")
    return t


def _sanitize_iocs(records: Iterable[Mapping[str, str]]) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Defense-in-depth re-validation of IPs and FQDNs before emitting any CLI script."""
    ips: list[tuple[str, str]] = []
    domains: list[tuple[str, str]] = []
    seen: set[str] = set()

    for rec in records:
        val = str(rec["value"]).strip().lower()
        typ = str(rec["type"]).strip().upper()
        raw_obj = str(rec["obj_name"]).strip()
        obj = re.sub(r"[^A-Za-z0-9_.-]", "_", raw_obj)[:79] or "IOC_OBJ"
        if not val or val in seen or CTRL_RE.search(val):
            continue

        if typ == "IP":
            try:
                ip = ipaddress.IPv4Address(val)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
                continue
            seen.add(val)
            ips.append((str(ip), obj))
        elif typ == "DOMAIN":
            labels = val.split(".")
            if len(val) <= 253 and len(labels) >= 2 and not labels[-1].isdigit():
                if all(SAFE_DNS_LABEL_RE.match(lbl) for lbl in labels):
                    seen.add(val)
                    domains.append((val, obj))
    return ips, domains


def render_firewall_script(
    vendor: str,
    records: Iterable[Mapping[str, str]],
    group_name: str = "AEGIS_BLOCKLIST",
    custom_ip_tpl: str = "",
    custom_domain_tpl: str = "",
) -> tuple[str, str]:
    """Render a vendor-specific 1-by-1 firewall script and return (content, suggested_filename)."""
    v = (vendor or "").strip().lower()
    if v not in SUPPORTED_VENDORS:
        raise ValueError(f"Unsupported firewall export target: {vendor!r}")

    grp = _validate_group(group_name)
    ips, domains = _sanitize_iocs(records)
    filename = SUPPORTED_VENDORS[v][1]

    if not ips and not domains:
        return "# aegis-ioc-portal: No validated IoCs currently stored.\n", filename

    if v == "edl_plain":
        lines = [ip for ip, _ in ips] + [dom for dom, _ in domains]
        return "\n".join(lines) + "\n", filename

    if v == "fortigate_cli":
        lines = [
            f"# aegis-ioc-portal — FortiGate CLI 1-by-1 Script (group={grp})",
            "# Review in staging before pasting into FortiGate CLI.",
            "config firewall address",
        ]
        members: list[str] = []
        for ip, obj in ips:
            lines.extend([
                f'    edit "{obj}"',
                "        set type ipmask",
                f"        set subnet {ip} 255.255.255.255",
                '        set comment "aegis-ioc-portal"',
                "    next",
            ])
            members.append(obj)
        for dom, obj in domains:
            lines.extend([
                f'    edit "{obj}"',
                "        set type fqdn",
                f'        set fqdn "{dom}"',
                '        set comment "aegis-ioc-portal"',
                "    next",
            ])
            members.append(obj)
        lines.append("end")
        lines.append("config firewall addrgrp")
        lines.append(f'    edit "{grp}"')
        quoted_members = " ".join(f'"{m}"' for m in members)
        lines.append(f"        set member {quoted_members}")
        lines.append('        set comment "aegis-ioc-portal"')
        lines.append("    next")
        lines.append("end")
        lines.append(f'# Rollback: config firewall addrgrp -> delete "{grp}"')
        return "\n".join(lines) + "\n", filename

    if v == "paloalto_cli":
        lines = [
            f"# aegis-ioc-portal — Palo Alto PAN-OS CLI 1-by-1 Script (group={grp})",
            "configure",
        ]
        members = []
        for ip, obj in ips:
            lines.append(f"set address {obj} ip-netmask {ip}/32 description aegis-ioc-portal")
            members.append(obj)
        for dom, obj in domains:
            lines.append(f"set address {obj} fqdn {dom} description aegis-ioc-portal")
            members.append(obj)
        lines.append(f"set address-group {grp} static [ {' '.join(members)} ]")
        lines.append("# Review diff with 'show' then run 'commit'")
        return "\n".join(lines) + "\n", filename

    if v == "cisco_asa_cli":
        lines = [
            f"! aegis-ioc-portal — Cisco ASA / FTD CLI 1-by-1 Script (group={grp})",
            "configure terminal",
        ]
        members = []
        for ip, obj in ips:
            lines.extend([f"object network {obj}", f" host {ip}", " exit"])
            members.append(obj)
        for dom, obj in domains:
            lines.extend([f"object network {obj}", f" fqdn {dom}", " exit"])
            members.append(obj)
        lines.append(f"object-group network {grp}")
        for m in members:
            lines.append(f" network-object object {m}")
        lines.extend(["exit", "! Apply to ACL after staging review"])
        return "\n".join(lines) + "\n", filename

    if v == "mikrotik_cli":
        lines = [
            f"# aegis-ioc-portal — MikroTik RouterOS 1-by-1 Script (list={grp})",
        ]
        for ip, obj in ips:
            lines.append(f'/ip firewall address-list add list={grp} address={ip} comment="{obj}"')
        for dom, obj in domains:
            lines.append(f'/ip firewall address-list add list={grp} address={dom} comment="{obj}"')
        lines.append(f'# Drop rule example: /ip firewall filter add chain=forward dst-address-list={grp} action=drop')
        return "\n".join(lines) + "\n", filename

    if v == "opnsense_csv":
        lines = ["value,type,obj_name,group,description"]
        for ip, obj in ips:
            lines.append(f"{ip},IP,{obj},{grp},aegis-ioc-portal")
        for dom, obj in domains:
            lines.append(f"{dom},DOMAIN,{obj},{grp},aegis-ioc-portal")
        return "\n".join(lines) + "\n", filename

    if v == "nftables_cli":
        lines = [
            f"# aegis-ioc-portal — Linux nftables IPv4 Blocklist (set={grp})",
            "add table inet aegis_blocklist",
            f"add set inet aegis_blocklist {grp} {{ type ipv4_addr; flags interval; }}",
        ]
        for ip, _ in ips:
            lines.append(f"add element inet aegis_blocklist {grp} {{ {ip} }}")
        if domains:
            lines.append("# Note: nftables matches IPs at L3; block FQDNs via DNS RPZ / Unbound / Pi-hole:")
            for dom, _ in domains:
                lines.append(f"# local-zone: \"{dom}.\" always_nxdomain")
        return "\n".join(lines) + "\n", filename

    if v == "windows_firewall_ps1":
        lines = [
            f"# aegis-ioc-portal — Windows Defender Firewall PowerShell Script (group={grp})",
            "# DRY-RUN REVIEW REQUIRED: Test in staging before running as Administrator.",
        ]
        for ip, obj in ips:
            lines.append(
                f"New-NetFirewallRule -DisplayName '{grp}_{obj}' -Direction Outbound -Action Block -RemoteAddress {ip}"
            )
        if domains:
            lines.append("# Note: Windows Defender Firewall blocks IP addresses; block FQDNs at DNS / Proxy / hosts:")
            for dom, _ in domains:
                lines.append(f"# 0.0.0.0 {dom}")
        lines.append(f"# Rollback: Get-NetFirewallRule -DisplayName '{grp}_*' | Remove-NetFirewallRule")
        return "\n".join(lines) + "\n", filename

    # Custom Any-Firewall Template
    ip_tpl = _validate_template_line(custom_ip_tpl, "IP template")
    dom_tpl = _validate_template_line(custom_domain_tpl, "Domain template")
    if not ip_tpl and not dom_tpl:
        raise ValueError("Provide at least one custom template (IP or Domain) using {value}, {obj_name}, or {group}.")

    def _fill(tpl: str, val: str, obj: str) -> str:
        return tpl.replace("{value}", val).replace("{obj_name}", obj).replace("{group}", grp)

    lines = [f"# aegis-ioc-portal — Custom Firewall 1-by-1 Script (group={grp})"]
    if ip_tpl:
        for ip, obj in ips:
            lines.append(_fill(ip_tpl, ip, obj))
    if dom_tpl:
        for dom, obj in domains:
            lines.append(_fill(dom_tpl, dom, obj))
    return "\n".join(lines) + "\n", filename
