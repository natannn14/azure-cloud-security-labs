# Azure Cloud Security Labs

**Cloud Security · Microsoft Entra ID · Azure RBAC · NSG · Key Vault · Defender for Cloud**

![CI](https://github.com/natannn14/azure-cloud-security-labs/actions/workflows/ci.yml/badge.svg)
![Azure](https://img.shields.io/badge/Microsoft%20Azure-Cloud%20Security-blue)
![Entra ID](https://img.shields.io/badge/Entra%20ID-Identity-green)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![KQL](https://img.shields.io/badge/KQL-Log%20Analytics-orange)

Hands-on Azure security labs: identity governance, least-privilege
RBAC, network perimeter defense, storage/Key Vault hardening, and
posture/log telemetry. Built with the Azure Crew — C³ (Cloud
Computing Club) at IF Goiano, and documented so each claim links to
evidence.

> **In 30 seconds:** I built a read-only Azure posture audit in Python
> that flags broad RBAC at subscription scope, SSH/RDP open to the
> internet in NSGs, and public/weak-TLS storage, tested against
> sample exports. The Bicep baseline was deployed
> once, audited and deleted ([evidence](evidence/deployment-2026-12-31.json)); modules are marked honestly as tooling-ready
> or planned until sanitized evidence exists.

**Author:** [Natã Borges](https://github.com/natannn14) · Goiânia, Brazil ·
Computer Engineering, IF Goiano · Targeting SOC / Blue Team and cloud security roles

## The problem this solves

Small Azure environments break in predictable places: an Owner role at subscription scope, SSH open to the internet, storage reachable by anyone. The person who set it up rarely sees it, because nothing complains. This lab builds the habit of auditing posture before an attacker does, starting read-only.

## What I deliberately did NOT build

- No live deployment yet, and the README says so. The Bicep baseline is validated with ARM preflight, not a deployed environment; claiming otherwise would be the fastest way to lose trust in an interview.
- No write-capable automation against a real subscription. The audit tool is read-only by design.
- No paid resources left running. Cost and safety guardrails come before the first deploy, not after the first bill.

## Decisions that matter

- Identity is the perimeter: RBAC least privilege and Entra ID design come before network rules.
- Guards are proven by negative tests: parameter validation rejects internet-wide SSH prefixes, and CI scans compiled ARM JSON and proves an open SSH source is rejected.
- Every claim links to evidence in the repo; modules are marked tooling-ready or planned until sanitized live evidence exists.

## Security from the base

- Storage without public access, TLS 1.2 minimum, Key Vault soft-delete; purge protection is a parameter so a disposable lab can still be torn down.
- Sample data is sanitized; the audit runs against exports, so no real subscription data is needed to test it.

## Iterations from use

| Feedback / finding | What changed | Why |
|---|---|---|
| Bicep assert for the SSH prefix did not compile without an experimental feature | Removed it; protection moved to what-if review plus the audit check | A guard that does not build guards nothing |
| A negative CI proof using `!` under `bash -e` could pass silently | Rewrote as explicit `if ...; then exit 1; fi` | The proof has to be able to fail |

## Current state

Audit tooling ready and tested in CI. The Bicep baseline passed ARM preflight ([evidence](evidence/preflight-2026-12-31.json)), then was deployed once to an empty lab group on 2026-12-31, audited, and deleted about 4.5 hours later ([evidence](evidence/deployment-2026-12-31.json)). Nothing from it is running now. The audit returned one finding, an `Owner` role at subscription scope (my own account), and none for the NSG or storage. The steps are in the [deploy, audit, and teardown runbook](docs/deploy-audit-teardown-runbook.md).

## Skills Demonstrated

| Skill | Evidence in this repo |
| :--- | :--- |
| Azure RBAC / least privilege | `01-governance-rbac/`, `scripts/audit_azure.py` |
| Entra ID, MFA, Conditional Access | `02-identity-entra-id/` (design, live pending) |
| VNet / NSG perimeter defense | `03-networking-nsg-bastion/`, NSG audit checks |
| Storage & Key Vault hardening | `04-storage-keyvault/`, storage audit checks |
| Defender / Log Analytics / KQL | `05-monitoring-defender/`, `queries/kql/` |
| Python automation & testing | `scripts/audit_azure.py`, `scripts/check_ssh_template.py`, `tests/` (108 unit tests) |
| Cost & safety discipline | `docs/cost-and-safety.md` |
| Infrastructure as Code (Bicep) | `infra/main.bicep` secure NSG/Storage/Key Vault baseline (deployed once, audited, deleted) |

## The Audit Tool

Read-only by design: export configuration with `az` list/show
commands, audit the JSON offline. Nothing here changes Azure.

```bash
az role assignment list --all --output json > evidence/role-assignments.json
az network nsg list --output json > evidence/nsgs.json
az storage account list --output json > evidence/storage.json
python3 scripts/audit_azure.py evidence/role-assignments.json \
    evidence/nsgs.json evidence/storage.json
make test
```

Try it now with the sanitized samples:

```bash
python3 scripts/audit_azure.py evidence/sample-role-assignments.json \
    evidence/sample-nsgs.json evidence/sample-storage.json
# 6 findings: Owner at subscription scope, SSH open to Internet,
# anonymous blob access, TLS 1.0, shared key, public network access.
# The hardened sample storage account produces no findings.
```

It does not assume a missing setting is safe: a null `allowSharedKeyAccess` or
`allowBlobPublicAccess` counts as enabled (that is how ARM reads it), a missing TLS or
network setting is reported as *unverified*, and an export with nothing it recognizes
exits `2` instead of printing "no findings". The unit tests include the cases that
used to slip through: port ranges such as `20-30`, the internet as a later entry in a
source list, an earlier partial Deny that must not hide an Allow, `User Access
Administrator`, and Owner at management-group scope.

SSH is TCP and RDP is TCP and UDP, so a UDP Allow is reported only for 3389, and an
ICMP, ESP or AH Allow for neither port. A missing or unrecognized Allow protocol is
treated as `*`.

An earlier Deny cancels an internet Allow on SSH or RDP only when it blocks all of it:
protocol, source, destination and source port. A Deny
from `0.0.0.0/0` does not cancel an Allow from `*` or `Internet`, because IPv6 is left
open; this is reported even if the network has no IPv6 today.

CI also checks the compiled ARM template for inbound Allow rules on TCP/22. It rejects
internet-wide sources, CIDRs broader than `/24` for IPv4 or `/48` for IPv6 (the limits of
the deployment parameter guard), source sets that together cover an IP family's internet,
and anything it cannot read: loops, unresolved expressions, and service tags other than
`VirtualNetwork` and `AzureLoadBalancer`. This is a template-only check: it says nothing about NSGs already
in Azure or the value supplied for `adminSourcePrefix` at deployment time. It checks
SSH only, not other ports. It does not model Deny-rule shadowing, so an Allow that
would be blocked by another rule may still be reported.

## Lab Roadmap

| Module | Topic | Core services | Status |
| :--- | :--- | :--- | :--- |
| 01 | Governance, hierarchy & RBAC | Subscriptions, resource groups, tags, budgets, RBAC | Tooling ready, live pending |
| 02 | Identity as the perimeter | Entra ID, MFA, Conditional Access, managed identities | Planned, design ready |
| 03 | Virtual networking & perimeter | VNet, subnets, NSGs, Bastion, VPN | Tooling ready, live pending |
| 04 | Data protection & secrets | Storage, SAS, Key Vault | Tooling ready, live pending |
| 05 | Posture & log telemetry | Defender for Cloud, Monitor, Log Analytics (KQL) | Planned, queries ready |
| 06 | Multicloud baseline | Azure vs AWS vs GCP identity/network | Planned |

## Methodology

Every module follows the same workflow:
1. **Architecture & deployment** via Azure CLI and/or Portal, in one
   tagged lab resource group with a budget alert set first.
2. **Misconfiguration review:** how default/permissive settings get abused.
3. **Hardening & verification:** apply the baseline, validate with the
   audit tool and logs, sanitize evidence, tear down to control cost.

## Repository Structure

```text
azure-cloud-security-labs/
├── README.md
├── LICENSE
├── Makefile
├── scripts/            # audit, parameter guard, evidence sanitizer
├── tests/
├── evidence/           # samples and sanitized preflight results
├── queries/kql/
├── docs/cost-and-safety.md
├── infra/main.bicep
├── 01-governance-rbac/
├── 02-identity-entra-id/
├── 03-networking-nsg-bastion/
├── 04-storage-keyvault/
└── 05-monitoring-defender/
```

## Ethics & Scope

Only my own lab tenant/subscription. Sample data uses example names
and a zeroed subscription ID. No secrets, tenant IDs, or real
resource data are committed; evidence is sanitized before it lands here.

## Limitations

The Bicep template was deployed once, for about 4.5 hours, and deleted. That checked configuration, not behavior: there was no VM, so no allow or deny rule was tested with real traffic, and the admin address was a documentation example. The audit script does not cover Key Vault; its settings were checked by hand.

The audit is a lab baseline, not a compliance verdict. It does not evaluate default NSG
rules, application security groups, service tags other than `Internet`, subnet-level vs
NIC-level NSG interplay, Azure Policy, or PIM eligible vs active assignments, so "no findings"
means "none of these checks fired", not "secure". It has been run against sample exports and once against a real export of this small lab.

Deny rules that split protocol or IP version between them are added up. Denies that only
together cover the destinations, source ports or source CIDRs are not combined, and
service tags such as `VirtualNetwork` are not expanded, so those Allows are still
reported even if Azure would block them.
