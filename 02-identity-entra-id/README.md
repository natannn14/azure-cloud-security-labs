# Module 02 — Identity as the Perimeter

**Status:** Planned, design notes ready.
**Security focus:** MFA, Conditional Access, managed identities, no hardcoded secrets.

## Objective
Treat identity as the control plane: phishing-resistant MFA for
privileged accounts, Conditional Access by risk/device/location, and
managed identities for workloads instead of stored credentials.

## Design decisions to document live
- Security defaults vs Conditional Access (licensing matters; record which)
- Break-glass account handling and exclusions, with an owner for each exclusion
- Managed identity scope: smallest role, smallest resource scope
- Privileged access: eligible/just-in-time where available, not permanent

## Evidence checklist
- [ ] Conditional Access policy export/screenshot (sanitized)
- [ ] Sign-in log query result for failed/risky sign-ins (`queries/kql/`)
- [ ] Managed identity assignment with least-privilege justification
