# Infrastructure as Code — Secure Baseline (Bicep)

**Status:** Validated with ARM preflight, not deployed. `validate` and
`what-if` passed on 2026-12-31
([evidence](../evidence/preflight-2026-12-31.json)); no resource from this
template has been created. This is DevOps/Infra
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

These match the findings in `scripts/audit_azure.py`, so the loop is:
audit finds it, Bicep prevents it, audit verifies it.

## Safe deployment flow

For the step-by-step cost-alert setup and non-deploying preflight
validation (`az deployment group validate`), follow
[docs/budget-and-validate-runbook.md](../docs/budget-and-validate-runbook.md).

```bash
az account show --output table   # confirm lab subscription first
az group create --name rg-lab-security --location brazilsouth \
  --tags owner=lab purpose=security-lab expiry=YYYY-MM-DD

# Refuses an internet-wide admin prefix or a bad storage name.
# Stop here if it reports an error:
python3 scripts/validate_params.py <your-ip>/32 <unique-name>

# Preview only, creates nothing:
az deployment group what-if -g rg-lab-security -f infra/main.bicep \
  --parameters adminSourcePrefix=<your-ip>/32 \
               storageAccountName=<unique-name> \
               keyVaultName=<unique-name>

# Deploy only after reviewing the what-if output and cost.
# Tear down the same day:
az group delete --name rg-lab-security --yes --no-wait
```

Never pass `0.0.0.0/0` as `adminSourcePrefix`. That would recreate
the exact NSG finding this lab teaches you to fix.
