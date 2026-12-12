#!/usr/bin/env python3
"""Read-only Azure posture audit from Azure CLI JSON exports.

This script never talks to Azure and never changes anything. You export
configuration with read-only `az` commands, then audit the JSON offline:

    az role assignment list --all --output json > evidence/role-assignments.json
    az network nsg list --output json > evidence/nsgs.json
    az storage account list --output json > evidence/storage.json
    python3 scripts/audit_azure.py evidence/role-assignments.json \
        evidence/nsgs.json evidence/storage.json

Checks (lab baseline, not a compliance verdict):
  - Owner/Contributor assigned at subscription scope (broad privilege)
  - NSG inbound Allow for SSH/RDP (22/3389) from Internet, * or 0.0.0.0/0
  - Storage: anonymous blob access allowed, TLS below 1.2,
    shared-key access enabled, public network access enabled

Exit code: 0 = no findings, 1 = findings, 2 = input error.
"""

import argparse
import json
import sys
from pathlib import Path

BROAD_ROLES = {"owner", "contributor"}
OPEN_SOURCES = {"*", "internet", "0.0.0.0/0", "any"}
ADMIN_PORTS = {"22", "3389", "*"}


def _load(path: str) -> list:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data if isinstance(data, list) else [data]


def audit_role_assignments(items: list[dict]) -> list[dict]:
    findings = []
    for item in items:
        role = str(item.get("roleDefinitionName", "")).lower()
        scope = str(item.get("scope", ""))
        # Subscription scope looks like /subscriptions/<id> with nothing after.
        is_subscription_scope = scope.count("/") <= 2 and scope.startswith(
            "/subscriptions/"
        )
        if role in BROAD_ROLES and is_subscription_scope:
            findings.append(
                {
                    "severity": "high",
                    "type": "broad_rbac_subscription_scope",
                    "detail": f"{item.get('principalName', 'unknown')} has "
                    f"{item.get('roleDefinitionName')} at {scope}",
                    "reason": "Privileged role at subscription scope; "
                    "prefer a job-function role at resource-group scope.",
                }
            )
    return findings


def audit_nsgs(items: list[dict]) -> list[dict]:
    findings = []
    for nsg in items:
        rules = nsg.get("securityRules") or nsg.get("rules") or []
        for rule in rules:
            if str(rule.get("direction", "")).lower() != "inbound":
                continue
            if str(rule.get("access", "")).lower() != "allow":
                continue
            source = str(
                rule.get("sourceAddressPrefix")
                or (rule.get("sourceAddressPrefixes") or [""])[0]
            ).lower()
            ports = str(
                rule.get("destinationPortRange")
                or ",".join(rule.get("destinationPortRanges") or [])
            )
            port_set = {p.strip() for p in ports.split(",") if p.strip()}
            if source in OPEN_SOURCES and port_set & ADMIN_PORTS:
                findings.append(
                    {
                        "severity": "high",
                        "type": "nsg_admin_port_open_to_internet",
                        "detail": f"{nsg.get('name', 'nsg')}/{rule.get('name', 'rule')} "
                        f"allows {ports} from {source}",
                        "reason": "SSH/RDP open to the internet invites "
                        "brute-force; restrict source or use Bastion/JIT.",
                    }
                )
    return findings


def audit_storage(items: list[dict]) -> list[dict]:
    findings = []
    for account in items:
        name = account.get("name", "storage")
        if account.get("allowBlobPublicAccess") is True:
            findings.append(
                {
                    "severity": "high",
                    "type": "storage_anonymous_blob_access",
                    "detail": f"{name}: allowBlobPublicAccess=true",
                    "reason": "Containers may be public; disable anonymous access.",
                }
            )
        tls = str(account.get("minimumTlsVersion", ""))
        if tls and tls not in ("TLS1_2", "TLS1_3"):
            findings.append(
                {
                    "severity": "medium",
                    "type": "storage_weak_tls",
                    "detail": f"{name}: minimumTlsVersion={tls}",
                    "reason": "Require TLS 1.2 or higher.",
                }
            )
        if account.get("allowSharedKeyAccess") is True:
            findings.append(
                {
                    "severity": "medium",
                    "type": "storage_shared_key_enabled",
                    "detail": f"{name}: allowSharedKeyAccess=true",
                    "reason": "Prefer Entra ID / managed identity over shared keys.",
                }
            )
        if str(account.get("publicNetworkAccess", "")).lower() == "enabled":
            findings.append(
                {
                    "severity": "low",
                    "type": "storage_public_network_access",
                    "detail": f"{name}: publicNetworkAccess=Enabled",
                    "reason": "Consider private endpoints and disabling public access.",
                }
            )
    return findings


def audit_files(paths: list[str]) -> list[dict]:
    findings: list[dict] = []
    for path in paths:
        items = _load(path)
        # Route by shape, so file order does not matter.
        for item in items:
            if "roleDefinitionName" in item:
                findings += audit_role_assignments([item])
            elif "securityRules" in item or "rules" in item:
                findings += audit_nsgs([item])
            elif "allowBlobPublicAccess" in item or "minimumTlsVersion" in item:
                findings += audit_storage([item])
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Azure CLI JSON exports")
    parser.add_argument("files", nargs="+", help="JSON files from read-only az commands")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = parser.parse_args()

    for path in args.files:
        if not Path(path).exists():
            print(f"File not found: {path}", file=sys.stderr)
            return 2

    findings = audit_files(args.files)

    if args.json:
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    else:
        print(f"=== Azure Posture Audit | {len(findings)} finding(s) ===")
        for finding in findings:
            print(f"[{finding['severity'].upper()}] {finding['type']}: "
                  f"{finding['detail']}")
            print(f"    {finding['reason']}")
        if not findings:
            print("No findings against the lab baseline.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
