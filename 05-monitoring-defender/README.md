# Module 05 — Cloud Posture & Log Telemetry

**Status:** Planned. KQL queries are written but have never been run; no logs were captured.
**Security focus:** Defender for Cloud posture, Log Analytics, alert triage.

## Objective
Close the loop: misconfigurations from Modules 01–04 should be visible
as posture findings and log events I can query and triage like a SOC.

## Queries
See `queries/kql/` for failed sign-ins, role-assignment changes, and
NSG/storage configuration changes in AzureActivity.

## Evidence checklist
- [ ] Defender for Cloud recommendations export (sanitized), with my
      triage decision per finding: fix, accept, or false positive, and why
- [ ] KQL query + result screenshot for one real lab event
- [ ] Timeline from change → log → alert, in UTC
