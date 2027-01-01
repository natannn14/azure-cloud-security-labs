# Module 05 — Cloud Posture & Log Telemetry

**Status:** Partly run on 2027-01-01. A Key Vault diagnostic setting and a workspace were deployed, and the two Key Vault queries ran with 0 rows; no logs were captured ([evidence](../evidence/monitoring-2027-01-01.json)). The other queries have never been run, and Defender for Cloud is not started.
**Security focus:** Defender for Cloud posture, Log Analytics, alert triage.

## Objective
Close the loop: misconfigurations from Modules 01–04 should be visible
as posture findings and log events I can query and triage like a SOC.

## Queries
See `queries/kql/` for failed sign-ins, role-assignment changes, and
NSG/storage configuration changes in AzureActivity, and for denied
requests and operation counts in the Key Vault audit log.

Next time, allow at least 90 minutes: Microsoft's documentation gives
that as the time for logs to start flowing after a diagnostic setting
is created. The 2027-01-01 run stopped after about 36 minutes.

## Evidence checklist
- [ ] Defender for Cloud recommendations export (sanitized), with my
      triage decision per finding: fix, accept, or false positive, and why
- [ ] KQL query + result screenshot for one real lab event
- [ ] Timeline from change → log → alert, in UTC
