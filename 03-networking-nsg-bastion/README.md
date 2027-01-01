# Module 03 — Virtual Networking & Perimeter Defense

**Status:** VNet and NSG were deployed and their settings read. No VM or traffic test was run; Bastion and VPN were not deployed.
**Security focus:** NSG least privilege, no SSH/RDP from the internet, Bastion/JIT.

## Read-only audit
```bash
az network nsg list --query "[].{name:name,group:resourceGroup}" --output table
az network nsg list --output json > evidence/nsgs.json
python3 scripts/audit_azure.py evidence/nsgs.json
```
A source set covering the full IPv4 or IPv6 internet on ports 22/3389 is a
priority finding. A single `/1` is half an address family and is not reported.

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
