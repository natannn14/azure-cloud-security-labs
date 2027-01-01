# Cost & Safety Guardrails

Cloud labs fail in two expensive ways: a bill and an exposed resource.
These rules come before any lab in this repo.

1. **Confirm context first:** `az account show` before every session.
   Never run lab commands against a work/production subscription.
2. **One lab resource group:** everything in `rg-lab-security`, tagged
   with owner, purpose and expiry date.
3. **Budget before resources:** set a cost budget and alert first
   (see [docs/budget-and-validate-runbook.md](budget-and-validate-runbook.md)
   for portal steps, Free Trial spending-limit notes, and preflight
   `validate` without deploying).
4. **Read-only first:** audit with `list`/`show` commands, export JSON,
   review offline with `scripts/audit_azure.py`.
5. **No public admin ports:** SSH/RDP never from `0.0.0.0/0`/`Internet`.
6. **No secrets in git:** no keys, tokens, SAS URLs, tenant/subscription
   IDs, or screenshots with them. Sanitize evidence before committing.
7. **Teardown same day:** use the explicitly gated confirmation and synchronous deletion procedure in
   [`docs/deploy-audit-teardown-runbook.md`](deploy-audit-teardown-runbook.md). Do not delete a group
   until its subscription, exact name, tags, and complete resource list have been reviewed.
