# ☁️ Azure Cloud Security & Architecture Labs

Hands-on laboratory repository focused on **Microsoft Azure architecture, identity governance, network perimeter security, and cloud hardening**. 

Built as a practical knowledge base for defensive cloud operations and workshop guides developed within the **Azure Crew — C³ (Cloud Computing Club)** at **Instituto Federal Goiano (IF Goiano)**.

---

## 🎯 Objectives

* **Translate On-Premises & M365 Operations to Cloud:** Bridge practical experience in firewalls, Active Directory/Entra ID, and audit logging into native Azure security architectures.
* **Infrastructure as Code & CLI First:** Reproduce configurations using both the Azure Portal and **Azure CLI (`az`)** to build automation-ready habits.
* **Security & Misconfiguration Analysis:** Document common cloud security pitfalls (excessive RBAC permissions, exposed management ports, public blob storage, hardcoded credentials) alongside their remediation steps.

---

## 🗺️ Lab Roadmap & Modules

| Module | Topic | Core Azure Services | Security Focus | Status |
| :--- | :--- | :--- | :--- | :--- |
| **01** | **Governance, Hierarchy & Access Control** | Subscriptions, Resource Groups, Tags, Cost Budgets, Azure RBAC | Principle of Least Privilege (*PoLP*), custom roles, cost guardrails | 🔄 In Progress |
| **02** | **Identity as the Perimeter** | Microsoft Entra ID, MFA, Conditional Access, Managed Identities | Phishing-resistant auth, eliminating hardcoded secrets in workloads | 📅 Planned |
| **03** | **Virtual Networking & Perimeter Defense** | Virtual Networks (VNet), Subnets, NSGs, Azure Bastion, VPN | Stateful traffic filtering, closing public SSH/RDP (`0.0.0.0/0`), zero-trust access | 📅 Planned |
| **04** | **Data Protection & Secrets Management** | Azure Storage Accounts (Blob), SAS Tokens, Azure Key Vault | Preventing public container exposure, encryption at rest/transit, secret rotation | 📅 Planned |
| **05** | **Cloud Posture & Log Telemetry** | Microsoft Defender for Cloud, Azure Monitor, Log Analytics (KQL) | Detecting misconfigurations, audit trail analysis, alert triage | 📅 Planned |
| **06** | **Multicloud Security Baseline** | Azure vs. AWS vs. GCP (Collaborative Lab) | Comparing Identity (`Entra ID` vs. `IAM`) and Network (`NSG` vs. `Security Groups`) | 📅 Planned |

---

## 🛠️ Methodology

Every lab in this repository follows a standardized 3-step engineering workflow:
1. **Architecture & Deployment:** Provisioning the target infrastructure via **Azure CLI** and/or Portal.
2. **Attack Surface / Misconfiguration Review:** Identifying how default or permissive settings could be abused.
3. **Hardening & Verification:** Applying security baselines, validating logs/telemetry, and tearing down resources to optimize cloud credits.

---

## 📂 Repository Structure

```text
azure-cloud-security-labs/
├── 01-governance-rbac/          # Resource hierarchy, budgets, and least-privilege RBAC labs
├── 02-identity-entra-id/        # Conditional Access, MFA, and Managed Identities
├── 03-networking-nsg-bastion/   # VNet segmentation, NSG rules, and secure VM access
├── 04-storage-keyvault/         # Blob access hardening, SAS tokens, and Key Vault integration
├── 05-monitoring-defender/      # Defender for Cloud posture checks and KQL queries
└── README.md
