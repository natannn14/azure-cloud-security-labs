# Module 04 — Data Protection & Secrets Management

**Status:** Tooling ready, live execution pending.
**Security focus:** no public blob access, TLS 1.2+, Entra ID over shared keys,
Key Vault with soft-delete/purge protection and managed identity access.

## Read-only audit
```bash
az storage account list \
  --query "[].{name:name,publicBlob:allowBlobPublicAccess,https:enableHttpsTrafficOnly,tlsMin:minimumTlsVersion,sharedKey:allowSharedKeyAccess}" \
  --output table
az storage account list --output json > evidence/storage.json
python3 scripts/audit_azure.py evidence/storage.json
```

## Hardening targets
```bash
az storage account update -n <account> -g rg-lab-security --allow-blob-public-access false
az storage account update -n <account> -g rg-lab-security --min-tls-version TLS1_2
# Only after private endpoints are in place:
# az storage account update -n <account> -g rg-lab-security --public-network-access Disabled
```

## Evidence checklist
- [ ] Storage audit before/after (anonymous access off, TLS 1.2+)
- [ ] Key Vault soft-delete + purge protection verified
- [ ] App reads a secret via managed identity, no secret in code/config
