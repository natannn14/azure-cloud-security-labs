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
  - Owner, Contributor or User Access Administrator at subscription,
    management-group or root scope (broad privilege)
  - NSG inbound Allow reaching SSH/RDP (22/3389) from the Internet, `*`,
    0.0.0.0/0 or ::/0, including port ranges such as 20-30 or 0-65535 and
    source lists where the internet is not the first entry. An Allow is
    skipped when a lower-priority-number Deny for the same port and an open
    source comes before it.
  - Storage: anonymous blob access, shared-key access, TLS below 1.2,
    public network access. A field that is *unset* is not assumed safe: ARM
    documents a null allowBlobPublicAccess / allowSharedKeyAccess as enabled.
    An unset TLS version or network setting cannot be verified, and is reported.

Not covered (so "no findings" is not "secure"): default NSG rules, application
security groups and service tags other than Internet, subnet-level NSG vs
NIC-level NSG interplay, Azure Policy, PIM eligible vs active assignments.

Exit code: 0 = no findings, 1 = findings, 2 = input error. Input that contains
nothing the script recognizes is an error, never "no findings".
"""

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

BROAD_ROLES = {"owner", "contributor", "user access administrator"}
OPEN_SOURCES = {"*", "internet", "0.0.0.0/0", "::/0", "any"}
ADMIN_PORTS = (22, 3389)
STORAGE_KEYS = {
    "allowBlobPublicAccess",
    "minimumTlsVersion",
    "allowSharedKeyAccess",
    "publicNetworkAccess",
    "primaryEndpoints",
}
STORAGE_KINDS = {"storagev2", "storage", "blobstorage", "filestorage", "blockblobstorage"}


def _load(path: str) -> list:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data if isinstance(data, list) else [data]


# ---------------------------------------------------------------- RBAC

def _scope_level(scope: str) -> str:
    s = scope.strip().rstrip("/").lower()
    if scope.strip() == "/":
        return "root"
    if re.fullmatch(r"/subscriptions/[^/]+", s):
        return "subscription"
    if re.fullmatch(r"/providers/microsoft\.management/managementgroups/[^/]+", s):
        return "management_group"
    return "narrower"


def audit_role_assignments(items: list[dict]) -> list[dict]:
    findings = []
    for item in items:
        role = str(item.get("roleDefinitionName", "")).lower()
        scope = str(item.get("scope", ""))
        level = _scope_level(scope)
        if role not in BROAD_ROLES or level == "narrower":
            continue
        who = item.get("principalName") or item.get("principalId") or "unknown"
        reason = (
            "Privileged role at subscription scope; "
            "prefer a job-function role at resource-group scope."
        )
        if level != "subscription":
            reason = (
                f"Privileged role at {level.replace('_', ' ')} scope, wider than a "
                "subscription: it is inherited by every subscription below it."
            )
        if role == "user access administrator":
            reason += " It can grant any role, including Owner, to itself or others."
        findings.append(
            {
                "severity": "high",
                "type": "broad_rbac_subscription_scope"
                if level == "subscription"
                else "broad_rbac_management_group_scope",
                "detail": f"{who} has {item.get('roleDefinitionName')} at {scope}",
                "reason": reason,
            }
        )
    return findings


# ---------------------------------------------------------------- NSG

def _port_spans(rule: dict) -> list[tuple[int, int]]:
    """Every (low, high) port span a rule's destination covers."""
    tokens = []
    if rule.get("destinationPortRange"):
        tokens.append(str(rule["destinationPortRange"]))
    tokens += [str(p) for p in rule.get("destinationPortRanges") or []]
    spans = []
    for token in tokens:
        for part in token.split(","):
            part = part.strip()
            if part == "*":
                spans.append((0, 65535))
            elif re.fullmatch(r"\d+", part):
                spans.append((int(part), int(part)))
            elif m := re.fullmatch(r"(\d+)-(\d+)", part):
                spans.append((int(m[1]), int(m[2])))
    return spans


def _admin_ports_covered(rule: dict) -> set[int]:
    return {
        port
        for port in ADMIN_PORTS
        if any(low <= port <= high for low, high in _port_spans(rule))
    }


def _sources(rule: dict) -> list[str]:
    values = []
    if rule.get("sourceAddressPrefix"):
        values.append(str(rule["sourceAddressPrefix"]))
    values += [str(p) for p in rule.get("sourceAddressPrefixes") or []]
    return [v.strip().lower() for v in values]


def _is_open_source(source: str) -> bool:
    if source in OPEN_SOURCES:
        return True
    try:
        return ipaddress.ip_network(source, strict=False).prefixlen == 0
    except ValueError:
        return False


def _open_sources(rule: dict) -> list[str]:
    return [s for s in _sources(rule) if _is_open_source(s)]


def _priority(rule: dict):
    try:
        return int(rule.get("priority"))
    except (TypeError, ValueError):
        return None


def audit_nsgs(items: list[dict]) -> list[dict]:
    findings = []
    for nsg in items:
        rules = [
            r
            for r in (nsg.get("securityRules") or nsg.get("rules") or [])
            if str(r.get("direction", "")).lower() == "inbound"
        ]
        denies = [r for r in rules if str(r.get("access", "")).lower() == "deny"]
        for rule in rules:
            if str(rule.get("access", "")).lower() != "allow":
                continue
            open_sources = _open_sources(rule)
            exposed = _admin_ports_covered(rule)
            if not open_sources or not exposed:
                continue
            # A Deny evaluated first (lower priority number) for the same port
            # and an open source makes this Allow ineffective for that port.
            priority = _priority(rule)
            if priority is not None:
                for deny in denies:
                    deny_priority = _priority(deny)
                    if deny_priority is not None and deny_priority < priority and _open_sources(deny):
                        exposed -= _admin_ports_covered(deny)
            if not exposed:
                continue
            ports = ",".join(str(p) for p in sorted(exposed))
            findings.append(
                {
                    "severity": "high",
                    "type": "nsg_admin_port_open_to_internet",
                    "detail": f"{nsg.get('name', 'nsg')}/{rule.get('name', 'rule')} "
                    f"allows {ports} from {', '.join(open_sources)}",
                    "reason": "SSH/RDP open to the internet invites "
                    "brute-force; restrict source or use Bastion/JIT.",
                }
            )
    return findings


# ---------------------------------------------------------------- Storage

def audit_storage(items: list[dict]) -> list[dict]:
    findings = []
    for account in items:
        name = account.get("name", "storage")

        blob = account.get("allowBlobPublicAccess")
        if blob is True:
            findings.append(
                {
                    "severity": "high",
                    "type": "storage_anonymous_blob_access",
                    "detail": f"{name}: allowBlobPublicAccess=true",
                    "reason": "Containers may be public; disable anonymous access.",
                }
            )
        elif blob is None:
            findings.append(
                {
                    "severity": "medium",
                    "type": "storage_anonymous_blob_access",
                    "detail": f"{name}: allowBlobPublicAccess is unset",
                    "reason": "ARM treats an unset value as allowed; set it to false explicitly.",
                }
            )

        tls = account.get("minimumTlsVersion")
        if tls is None:
            findings.append(
                {
                    "severity": "low",
                    "type": "storage_tls_unverified",
                    "detail": f"{name}: minimumTlsVersion is unset in the export",
                    "reason": "Cannot confirm TLS 1.2 or higher; check the account or re-export.",
                }
            )
        elif str(tls) not in ("TLS1_2", "TLS1_3"):
            findings.append(
                {
                    "severity": "medium",
                    "type": "storage_weak_tls",
                    "detail": f"{name}: minimumTlsVersion={tls}",
                    "reason": "Require TLS 1.2 or higher.",
                }
            )

        shared = account.get("allowSharedKeyAccess")
        if shared is True or shared is None:
            unset = " (unset, which ARM treats as enabled)" if shared is None else ""
            findings.append(
                {
                    "severity": "medium",
                    "type": "storage_shared_key_enabled",
                    "detail": f"{name}: allowSharedKeyAccess={'null' if shared is None else 'true'}{unset}",
                    "reason": "Prefer Entra ID / managed identity over shared keys.",
                }
            )

        network = account.get("publicNetworkAccess")
        if network is None:
            findings.append(
                {
                    "severity": "low",
                    "type": "storage_public_network_unverified",
                    "detail": f"{name}: publicNetworkAccess is unset in the export",
                    "reason": "Cannot confirm public access is off; check the account or re-export.",
                }
            )
        elif str(network).lower() == "enabled":
            findings.append(
                {
                    "severity": "low",
                    "type": "storage_public_network_access",
                    "detail": f"{name}: publicNetworkAccess=Enabled",
                    "reason": "Consider private endpoints and disabling public access.",
                }
            )
    return findings


# ---------------------------------------------------------------- driver

def _is_storage(item: dict) -> bool:
    return (
        bool(STORAGE_KEYS & item.keys())
        or str(item.get("kind", "")).lower() in STORAGE_KINDS
        or str(item.get("type", "")).lower() == "microsoft.storage/storageaccounts"
    )


def audit_files_with_stats(paths: list[str]) -> tuple[list[dict], int, int]:
    """Return (findings, recognized_items, unrecognized_items)."""
    findings: list[dict] = []
    recognized = unrecognized = 0
    for path in paths:
        for item in _load(path):
            # Route by shape, so file order does not matter.
            if not isinstance(item, dict):
                unrecognized += 1
            elif "roleDefinitionName" in item:
                findings += audit_role_assignments([item])
                recognized += 1
            elif "securityRules" in item or "rules" in item:
                findings += audit_nsgs([item])
                recognized += 1
            elif _is_storage(item):
                findings += audit_storage([item])
                recognized += 1
            else:
                unrecognized += 1
    return findings, recognized, unrecognized


def audit_files(paths: list[str]) -> list[dict]:
    return audit_files_with_stats(paths)[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Azure CLI JSON exports")
    parser.add_argument("files", nargs="+", help="JSON files from read-only az commands")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = parser.parse_args()

    for path in args.files:
        if not Path(path).exists():
            print(f"File not found: {path}", file=sys.stderr)
            return 2

    findings, recognized, unrecognized = audit_files_with_stats(args.files)

    if recognized == 0:
        print(
            "No role assignments, NSGs or storage accounts were recognized in the "
            "input, so nothing was audited. Refusing to report 'no findings'.",
            file=sys.stderr,
        )
        return 2
    if unrecognized:
        print(f"Warning: {unrecognized} item(s) were not recognized and were NOT audited.",
              file=sys.stderr)

    if args.json:
        print(json.dumps({"findings": findings, "count": len(findings),
                          "audited": recognized, "not_audited": unrecognized}, indent=2))
    else:
        print(f"=== Azure Posture Audit | {len(findings)} finding(s) in {recognized} item(s) ===")
        for finding in findings:
            print(f"[{finding['severity'].upper()}] {finding['type']}: "
                  f"{finding['detail']}")
            print(f"    {finding['reason']}")
        if not findings:
            print("No findings against the lab baseline.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
