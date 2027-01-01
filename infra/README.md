# Infrastructure as Code — Secure Baseline (Bicep)

**Status:** Deployed once on 2026-12-31, audited, and deleted
([evidence](../evidence/deployment-2026-12-31.json)), after `validate` and `what-if`
passed ([evidence](../evidence/preflight-2026-12-31.json)). Nothing from this
template is running now. This is DevOps/Infra
proof: the same controls the audit tool checks, expressed as code.

## What it creates
- **NSG** `nsg-lab-vm`, associated to subnet `snet-lab-vm` in
  `vnet-lab` (an unassociated NSG protects nothing): SSH allowed
  only from `adminSourcePrefix`, explicitly denied from the Internet.
  The template itself does not block `0.0.0.0/0` or `*` (Bicep
  `assert` is experimental, so it was removed). The check is
  `scripts/validate_params.py`, run before what-if; anyone calling
  `az` directly can skip it.
- **Storage account:** anonymous blob access off, shared-key access
  off, TLS 1.2 minimum, HTTPS only, public network access disabled.
- **Key Vault:** RBAC authorization, soft-delete on, public network
  access disabled. Purge protection is a parameter defaulting to
  false because it is irreversible and would block same-day lab
  teardown; enable it outside disposable labs. When false, the
  property is omitted from the template, because Azure does not
  accept `false` for it.

The NSG and storage controls match the findings in
`scripts/audit_azure.py`, so the loop is: audit finds it, Bicep
prevents it, audit verifies it. The audit does not check Key Vault.

## Audit logging (`infra/monitoring.bicep`)
Deployed once, on 2027-01-01 ([evidence](../evidence/monitoring-2027-01-01.json)).
No log had arrived when the run stopped. It goes after `infra/main.bicep`,
into the same resource group, and creates a Log Analytics workspace
(30-day retention, approximate 0.1 GB daily cap, local authentication off, public
ingestion disabled) plus a diagnostic setting that sends the Key
Vault `AuditEvent` log to the `AZKVAuditLogs` table. Queries are in
`queries/kql/keyvault-denied-requests.kql` and
`queries/kql/keyvault-operations-summary.kql`.

**Accepted exception:** public query access to the workspace stays
enabled so the KQL can be run from the owner's laptop. Entra ID
sign-in and RBAC are still required. Closing it needs Private Link.

## Template checks
CI runs `scripts/check_data_services_template.py` on the compiled
templates. These settings must be secure literals; a missing value or
an expression counts as insecure:
- Storage: blob public access, shared key, TLS version, HTTPS only,
  public network access, default network action.
- Key Vault: RBAC, soft delete, public network access, default
  network action.
- Workspace: public ingestion and local authentication. Public query
  access is the accepted exception above and is not checked.

Other settings (SFTP, IP rules, the daily cap) are not checked. It
reads the template only, not deployed resources.

## Safe deployment flow

For the step-by-step cost-alert setup and non-deploying preflight
validation (`az deployment group validate`), follow
[docs/budget-and-validate-runbook.md](../docs/budget-and-validate-runbook.md).

The separately gated, same-day deploy, audit, and teardown procedure is in
[docs/deploy-audit-teardown-runbook.md](../docs/deploy-audit-teardown-runbook.md).

```bash
# Refuses an internet-wide admin prefix or a bad storage name.
# Stop here if it reports an error:
python3 scripts/validate_params.py <your-ip>/32 <unique-name>

# Preview only, creates nothing:
az deployment group what-if -g rg-lab-security -f infra/main.bicep \
  --parameters adminSourcePrefix=<your-ip>/32 \
               storageAccountName=<unique-name> \
               keyVaultName=<unique-name>

```

Never pass `0.0.0.0/0` as `adminSourcePrefix`. That would recreate
the exact NSG finding this lab teaches you to fix.
