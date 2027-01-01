# Module 01 — Governance, Hierarchy & Access Control

**Status:** Role assignments were exported and audited during the 2026-12-31 deployment. No test-group assignment or scope-reduction exercise was run.
**Security focus:** least privilege, smallest useful RBAC scope, cost guardrails.

## Objective
Understand subscription → resource group → resource hierarchy, and why
Owner/Contributor at subscription scope is a finding, not a convenience.

## Read-only audit (safe first step)
```bash
az account show --output table
az role assignment list --all --include-inherited \
  --query "[].{principal:principalName,type:principalType,role:roleDefinitionName,scope:scope}" \
  --output table
az role assignment list --all --output json > evidence/role-assignments.json
python3 scripts/audit_azure.py evidence/role-assignments.json
```

## Lab plan
1. Create resource group `rg-lab-security` with tags (owner, purpose, expiry).
2. Set a cost budget/alert before creating anything billable.
3. Assign Reader at resource-group scope to a test group; verify what it
   cannot do. Compare with Contributor/Owner scope in the audit output.
4. Document inherited vs direct assignments.

## Evidence checklist
- [ ] Sanitized role-assignment export (no tenant/subscription IDs)
- [ ] Audit output before/after scope reduction
- [ ] Budget alert screenshot (sanitized)
