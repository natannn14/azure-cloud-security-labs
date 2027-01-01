# Module 04 — Data Protection & Secrets Management

**Status:** Storage and Key Vault were deployed and their settings read. No SAS flow was tested.
**Security focus:** no public blob access, TLS 1.2+, shared-key access disabled,
and Key Vault network and retention settings.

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
