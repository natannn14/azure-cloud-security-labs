# Infrastructure as Code — Secure Baseline (Bicep)

**Status:** Template ready, not yet deployed. This is DevOps/Infra
proof: the same controls the audit tool checks, expressed as code.

## What it creates
- **NSG** `nsg-lab-vm`: SSH allowed only from `adminSourcePrefix`,
  explicitly denied from the Internet.
- **Storage account:** anonymous blob access off, shared-key access
  off, TLS 1.2 minimum, HTTPS only, public network access disabled.
- **Key Vault:** RBAC authorization, soft-delete and purge protection
  on, public network access disabled.

These match the findings in `scripts/audit_azure.py`, so the loop is:
audit finds it, Bicep prevents it, audit verifies it.

## Safe deployment flow
```bash
az account show --output table   # confirm lab subscription first
az group create --name rg-lab-security --location brazilsouth \
  --tags owner=lab purpose=security-lab expiry=YYYY-MM-DD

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
