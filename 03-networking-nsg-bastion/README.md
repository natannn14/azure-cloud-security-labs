# Module 03 — Virtual Networking & Perimeter Defense

**Status:** Tooling ready, live execution pending.
**Security focus:** NSG least privilege, no SSH/RDP from the internet, Bastion/JIT.

## Read-only audit
```bash
az network nsg list --query "[].{name:name,group:resourceGroup}" --output table
az network nsg list --output json > evidence/nsgs.json
python3 scripts/audit_azure.py evidence/nsgs.json
```
A source of `*`, `Internet` or `0.0.0.0/0` on ports 22/3389 is a
priority finding.

## Lab plan
1. VNet with separate subnets for workload and management.
2. NSG: deny admin ports from the internet, allow only my lab IP or Bastion.
3. Prove the deny: SSH attempt fails from an unauthorized source, succeeds
   through the approved path. Record both.
4. Tear down the resource group the same day to control cost.

## Evidence checklist
- [ ] NSG rules export before/after hardening
- [ ] Deny/allow test output with UTC timestamps
- [ ] Architecture diagram updated in the main README
