from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def audit_snapshot(snapshot: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    sshd = parse_key_values(snapshot.get("sshd_config", ""))
    sysctl = parse_key_values(snapshot.get("sysctl", ""))
    passwd = str(snapshot.get("passwd", ""))

    if sshd.get("permitrootlogin", "prohibit-password").lower() in {"yes", "without-password"}:
        findings.append(finding("high", "Root SSH login allowed", "Set PermitRootLogin no."))
    if sshd.get("passwordauthentication", "no").lower() == "yes":
        findings.append(finding("medium", "SSH password authentication enabled", "Prefer key-based auth with MFA or centralized access controls."))
    if sysctl.get("net.ipv4.ip_forward", "0") == "1":
        findings.append(finding("medium", "IPv4 forwarding enabled", "Disable forwarding unless this host is intentionally routing traffic."))

    uid_zero_accounts = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) > 2 and parts[2] == "0":
            uid_zero_accounts.append(parts[0])
    if len(uid_zero_accounts) > 1:
        findings.append(finding("critical", "Multiple UID 0 accounts", f"Review privileged accounts: {', '.join(uid_zero_accounts)}."))
    return findings


def parse_key_values(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, value = line.split("=", 1)
        else:
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key, value = parts
        values[key.strip().lower()] = value.strip()
    return values


def finding(severity: str, title: str, remediation: str) -> dict[str, str]:
    return {"severity": severity, "title": title, "remediation": remediation}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit a local Linux hardening snapshot JSON file.")
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args(argv)
    snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
    print(json.dumps(audit_snapshot(snapshot), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
