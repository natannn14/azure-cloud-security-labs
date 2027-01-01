# Azure Cloud Security Labs

**Azure Cloud Security · RBAC · VNet/NSG · Storage · Key Vault**

![CI](https://github.com/natannn14/azure-cloud-security-labs/actions/workflows/ci.yml/badge.svg)
![Azure](https://img.shields.io/badge/Microsoft%20Azure-Cloud%20Security-blue)
![Python](https://img.shields.io/badge/Python-3.12-blue)

Azure security labs for read-only posture auditing, RBAC review, network
perimeter defense, and storage/Key Vault configuration. Identity and
monitoring work that has not been run is marked planned below. Built with
the Azure Crew, C³ (Cloud Computing Club) at IF Goiano.

> **In 30 seconds:** I built a read-only Azure posture audit in Python
> that flags broad RBAC at subscription scope, SSH/RDP open to the
> internet in NSGs, and public/weak-TLS storage, tested against
> sample exports. The Bicep baseline was deployed twice, audited and
> deleted ([first run](evidence/deployment-2026-12-31.json),
> [second run](evidence/monitoring-2027-01-01.json)); live scope
> and planned work are distinguished module by module below.

**Author:** [Natã Borges](https://github.com/natannn14) · Goiânia, Brazil ·
Computer Engineering, IF Goiano · Targeting SOC / Blue Team and cloud security roles

## The problem this solves

Small Azure environments break in predictable places: an Owner role at subscription scope, SSH open to the internet, storage reachable by anyone. The person who set it up rarely sees it, because nothing complains. This lab builds the habit of auditing posture before an attacker does, starting read-only.

## What I deliberately did NOT build

- No VM, traffic test, captured logs, SAS test, Bastion, or VPN. Two
  short deployments were made. In both, the VNet, NSG, storage account,
  and Key Vault were deployed and their settings read; role assignments
  were exported and audited.
- No write-capable audit automation against a real subscription. The posture audit is read-only; the Bicep templates were deployed in individually approved steps.
- No paid resources left running. Cost and safety guardrails were used for the deployment and are required before any repeat.

## Decisions that matter

- RBAC review comes before network rules; Entra ID work remains planned.
- Guards are proven by negative tests: parameter validation rejects internet-wide SSH prefixes, and CI scans compiled ARM JSON and proves an open SSH source is rejected.
- Live evidence and planned work are distinguished in each module; the deployment evidence records only sanitized results.

## Security from the base

- Storage without public access, TLS 1.2 minimum, Key Vault soft-delete; purge protection is a parameter so a disposable lab can still be torn down.
- Sample data is sanitized; the audit runs against exports, so no real subscription data is needed to test it.

## Iterations from use

| Feedback / finding | What changed | Why |
|---|---|---|
| Bicep assert for the SSH prefix did not compile without an experimental feature | Removed it; protection moved to what-if review plus the audit check | A guard that does not build guards nothing |
| A negative CI proof using `!` under `bash -e` could pass silently | Rewrote as explicit `if ...; then exit 1; fi` | The proof has to be able to fail |

## Current state

Audit tooling ready and tested in CI. The Bicep baseline passed ARM preflight ([evidence](evidence/preflight-2026-12-31.json)), then was deployed once to an empty lab group on 2026-12-31, audited, and deleted about 4.5 hours later ([evidence](evidence/deployment-2026-12-31.json)). Nothing from it is running now. The audit returned one subscription-scope `Owner` finding and none for the NSG or storage. The steps are in the [deploy, audit, and teardown runbook](docs/deploy-audit-teardown-runbook.md).

### Second run: audit logging, 2027-01-01

A new group got the same baseline plus Log Analytics and a Key Vault diagnostic setting ([evidence](evidence/monitoring-2027-01-01.json)).

| Step | Observed result |
|---|---|
| Deployment | `infra/main.bicep` and `infra/monitoring.bicep` both `Succeeded`, about 30 s each |
| Live settings | 20 of 20 expected values read back from Azure; no public IP |
| Live audit | 1 HIGH: my own `Owner` role at subscription scope. None for the NSG or storage |
| `/1` limit | Shown with a local fictional file, never deployed: the audit reports nothing, the parameter guard rejects it |
| Key Vault request | Listing secrets was refused with `Forbidden` because the caller had no Key Vault role. This does **not** prove the network block |
| KQL | Both Key Vault queries ran without error and returned **0 rows** 36 minutes after the first request. I stopped waiting, so log delivery is **not proven** |
| Negative test | An insecure copy of the template is compiled, never deployed, and CI requires the checker to reject it |
| Teardown | Diagnostic setting, workspace, and the whole group deleted the same day, about 45 minutes after deployment; the group no longer exists. The empty Key Vault stays soft-deleted, not purged, until 2027-01-08 |
| Cost | The budget showed US$0 during the run. Cost data is delayed, so this is not a final cost |

**Accepted exception:** the workspace query endpoint allowed public network access, with Entra ID sign-in and RBAC required. Public ingestion was disabled.

## Skills Demonstrated

| Area | Evidence in this repo |
| :--- | :--- |
| RBAC posture auditing | `01-governance-rbac/`, `scripts/audit_azure.py` |
| VNet / NSG configuration review | `03-networking-nsg-bastion/`, NSG audit checks |
| Storage / Key Vault configuration review | `04-storage-keyvault/`, storage audit checks |
| Python automation & testing | `scripts/audit_azure.py`, `scripts/check_ssh_template.py`, `tests/` (142 unit tests) |
| Cost & safety discipline | `docs/cost-and-safety.md` |
| Infrastructure as Code (Bicep) | `infra/main.bicep` secure NSG/Storage/Key Vault baseline (deployed twice, audited, deleted); `infra/monitoring.bicep` audit logging (deployed once, deleted) |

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

The audit combines source CIDRs only when their union covers all public IPv4 or IPv6
addresses (leaving out private or multicast ranges does not hide it), and only for the same NSG, admin port, and transport protocol. A lone `/1`
source covers half an address family and is not reported by this whole-internet check.
Earlier Denies that fully cover an Allow's source ranges still suppress that finding.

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
| 01 | Governance, hierarchy & RBAC | Subscriptions, resource groups, tags, budgets, RBAC | Role assignments exported and audited; scope-reduction exercise not run |
| 02 | Identity as the perimeter | Entra ID, MFA, Conditional Access, managed identities | Planned; design notes only |
| 03 | Virtual networking & perimeter | VNet, subnets, NSGs, Bastion, VPN | VNet and NSG deployed and settings read; no VM or traffic test; no Bastion/VPN |
| 04 | Data protection & secrets | Storage, SAS, Key Vault | Storage and Key Vault deployed and settings read; no SAS test |
| 05 | Posture & log telemetry | Defender for Cloud, Monitor, Log Analytics (KQL) | Key Vault diagnostic setting deployed; two queries ran with 0 rows; no logs captured; Defender not started |
| 06 | Multicloud baseline | Azure vs AWS vs GCP identity/network | Planned |

## Methodology

For a live module, the workflow is:
1. **Architecture & deployment** via Azure CLI and/or Portal, in one
   tagged lab resource group with a budget alert set first.
2. **Misconfiguration review:** how default/permissive settings get abused.
3. **Hardening & verification:** apply the baseline, validate with the
   audit tool and, when monitoring is in scope, logs; sanitize evidence
   and tear down to control cost.

## Repository Structure

```text
azure-cloud-security-labs/
├── README.md
├── LICENSE
├── Makefile
├── scripts/            # audit, parameter guard, evidence sanitizer
├── tests/
├── evidence/           # samples and sanitized run results
├── queries/kql/
├── docs/cost-and-safety.md
├── infra/              # main.bicep, monitoring.bicep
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

## How AI was used

Since mid-December 2026, I have used AI assistants, including Claude Code,
GitHub Copilot, and others, under my direction to write code, tests, and
most documentation here. Some AI-assisted commits name an AI co-author
in the commit trailer; not every AI-assisted commit has one. For the
2026-12-31 and 2027-01-01 deployments, AI assistants ran the Azure
commands, and I approved the resource-group creation, deployment, and
deletion one by one. In the second run, one model wrote code and ran the
deployment scripts, and another reviewed the work in a separate conversation. I merged every pull request.

## Limitations

The Bicep baseline was deployed twice, for a few hours at most. That checked configuration, not behavior: there was no VM, so no allow or deny rule was tested with real traffic, and the admin address was a documentation example. The audit script does not cover Key Vault or Log Analytics; their settings were compared with expected values outside the audit script. No log was captured, and the Key Vault network block was read as a setting, not tested.

The audit is a lab baseline, not a compliance verdict. It does not evaluate default NSG
rules, application security groups, service tags other than `Internet`, subnet-level vs
NIC-level NSG interplay, Azure Policy, or PIM eligible vs active assignments, so "no findings"
means "none of these checks fired", not "secure". It has been run against sample exports and twice against real exports of this small lab.

Deny rules that split protocol or IP version between them are added up. Denies that only
together cover the destinations, source ports or source CIDRs are not combined, and
service tags such as `VirtualNetwork` are not expanded, so those Allows are still
reported even if Azure would block them.
