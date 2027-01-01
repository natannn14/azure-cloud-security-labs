# Deploy, Audit, and Teardown Runbook

**Status:** `infra/main.bicep` was **deployed on 2026-12-31, audited, and deleted** ([evidence](../evidence/deployment-2026-12-31.json)). A second run on 2027-01-01 used separate commands and added `infra/monitoring.bicep` ([evidence](../evidence/monitoring-2027-01-01.json)). The run followed this procedure with the owner's approval at each gate. It started a day earlier than the date written below, so only the date check and the deployment name were changed; the deletion finished after midnight local time. `rg-lab-security` no longer exists, so a new run needs a new empty group and new dates. Do not begin unless the owner explicitly approves each gate. Plan all three gates for the same day. The date check applies to creation only: teardown must never be blocked by the calendar.

This runbook expects an existing, empty, dedicated `rg-lab-security` group in `brazilsouth`. It does not create a resource group. Keep Azure output, names, IDs, errors, and exports in a private local directory outside the repository. Never commit subscription/tenant IDs, emails, resource-instance names, or another group's name.

## Preparation — private working directory and consistent names

Run this on **2027-01-01**. First type `bash` to open a child shell: a STOP below uses `exit`, which then closes only that child, not your terminal. Run this block once; a rerun generates different names and invalidates the preflight.

```bash
set -eu
test "$(date +%F)" = "2027-01-01" || {
  echo "STOP: this runbook is authorized only for 2027-01-01"
  exit 1
}
umask 077
RAW="$(mktemp -d "$HOME/azure-lab-private.XXXXXX")"
SUFFIX="$(python3 -c 'import secrets,string; print("".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(10)))')"
STORAGE_NAME="lab${SUFFIX}"
KEYVAULT_NAME="lab-${SUFFIX}"
ADMIN_PREFIX="203.0.113.10/32"
OTHER_GROUP="$(read -r -p 'Other group name (kept local): ' value; printf '%s' "$value")"
if [[ -z "$OTHER_GROUP" || "$OTHER_GROUP" == "rg-lab-security" ]]; then
  echo "STOP: enter the separate group, not the lab target"
  exit 1
fi
declare -p RAW STORAGE_NAME KEYVAULT_NAME ADMIN_PREFIX OTHER_GROUP > "$RAW/session.env"
printf 'Private files: %s\n' "$RAW"
```

If the shell closes, do not repeat the block above. Open `bash` again, go to the repository root, and reload the same values, replacing the path with the one printed earlier:

```bash
set -eu
umask 077
source "$HOME/azure-lab-private.REPLACE_ME/session.env"
```

- **What it does:** Enforces the execution date, creates a private temporary directory, and generates valid random names once. The sample admin prefix is a documentation-only address; there is no VM and no real client IP is needed.
- **Effect/cost:** Local files and shell variables only; no Azure call and no cloud cost. The other-group value is read locally for a before/after comparison; do not print or commit it.
- **Success:** The shell continues and shows only the private directory path.
- **Stop:** If the date is wrong, a name is regenerated, or the private directory cannot be created. If the shell is lost, reload `session.env`. Do not reuse stale preflight results.

## Gate 1 — READ ONLY: collect evidence, validate, and preview

**Do not deploy without explicit “OK 2.”** Confirm each item below; any mismatch means stop and do not proceed.

### Confirm account, spending limit, and the empty target group

```bash
az account show --output table
```

- **What/effect/cost:** Shows the selected account and subscription context; read-only, no direct cost.
- **Success:** The owner privately verifies this is the intended personal Free Trial subscription and that it is enabled. Do not copy the table into the repository.
- **Stop:** Wrong account/subscription, disabled state, or uncertain context.

```bash
SUB_STATE="$(az rest --method get \
  --url 'https://management.azure.com/subscriptions/{subscriptionId}?api-version=2021-01-01' \
  --query '[state, subscriptionPolicies.spendingLimit]' -o tsv | paste -sd' ' -)"
printf 'State and spending limit: %s\n' "$SUB_STATE"
if [[ "$SUB_STATE" != "Enabled On" ]]; then
  echo "STOP: expected an enabled subscription with the spending limit On"
  exit 1
fi
```

- **What/effect/cost:** Reads the subscription state and spending limit; read-only, no direct cost.
- **Success:** Prints `Enabled On`. Separately confirm the remaining credit and its expiration in the portal; this command does not return them.
- **Stop:** Any other value, or doubt about the credit. The spending limit is not a same-day cost estimate.

```bash
az group exists --name rg-lab-security
az group show --name rg-lab-security \
  --query '{name:name,location:location,tags:tags,state:properties.provisioningState}' -o json
az resource list --resource-group rg-lab-security -o json > "$RAW/lab-before.json"
python3 - "$RAW/lab-before.json" <<'PY'
import json, sys
items = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"Target resource count: {len(items)}")
if items:
    raise SystemExit("STOP: the target group is not empty")
PY
```

- **What/effect/cost:** Confirms existence, location, tags, state, and emptiness; the first three Azure commands are read-only and free of direct cost. The resource-list JSON remains private.
- **Success:** `exists` is `true`; location is `brazilsouth`; state is `Succeeded`; tags match the values approved when the group was created (`owner=lab`, `purpose=security-lab`, and an `expiry` that covers 2027-01-01); resource count is `0`. Compare the expiry with the approved value; do not retag here.
- **Stop:** Missing group, wrong location/state/tag, or any listed resource. Do not create or retag a group here.

Record whether Azure's separate `NetworkWatcherRG` already exists, so it can be distinguished from anything this run might cause:

```bash
NW_EXISTS="$(az group exists --name NetworkWatcherRG)"
printf '%s\n' "$NW_EXISTS" > "$RAW/network-watcher-exists-before.txt"
case "$NW_EXISTS" in
  true) az resource list --resource-group NetworkWatcherRG -o json > "$RAW/network-watcher-before.json" ;;
  false) printf '[]\n' > "$RAW/network-watcher-before.json" ;;
  *) echo "STOP: could not determine Network Watcher group state"; exit 1 ;;
esac
az resource list --resource-group "$OTHER_GROUP" -o json > "$RAW/other-before.json"
```

- **What/effect/cost:** Checks whether the Azure-managed Network Watcher group exists, captures its resources if present (otherwise records an empty list), and captures the owner's separate-group baseline; read-only, no direct cost.
- **Success:** Both JSON files are private and available for comparison after deployment.
- **Stop:** Any access error, uncertainty about which separate group was entered, or any intention to modify either group. Never use the separate group's name in committed evidence.

### Validate names and build the template locally

```bash
python3 scripts/validate_params.py "$ADMIN_PREFIX" "$STORAGE_NAME"
case "$KEYVAULT_NAME" in
  lab-??????????) ;;
  *) echo "STOP: invalid generated Key Vault name"; exit 1 ;;
esac
az bicep build --file infra/main.bicep --stdout > "$RAW/main.json"
python3 scripts/check_purge_protection.py "$RAW/main.json"
```

- **What/effect/cost:** Validates the documentation CIDR and storage name, checks the generated vault name shape, compiles Bicep locally, and checks the compiled Key Vault purge-protection expression. Local only; no Azure account calls and no cost.
- **Success:** Parameter validator and purge-protection checker both exit `0`; the checker reports a Key Vault checked.
- **Stop:** Any nonzero exit, unexpected name shape, or build/check error. Do not continue to Azure preflight.

### Run ARM preflight and enforce exactly four Creates

```bash
az deployment group validate \
  --resource-group rg-lab-security \
  --mode Incremental \
  --template-file infra/main.bicep \
  --parameters adminSourcePrefix="$ADMIN_PREFIX" \
               storageAccountName="$STORAGE_NAME" \
               keyVaultName="$KEYVAULT_NAME" \
  -o json > "$RAW/validate.json"
```

- **What/effect/cost:** Sends an ARM validation request for the template; read-only (creates no resources), with no direct deployment cost.
- **Success:** Exit `0`, `properties.provisioningState` is `Succeeded`, and `properties.validatedResources` contains the four declared template resource types.
- **Stop:** Any command error, validation state other than `Succeeded`, or missing/unexpected validated type. Do not proceed to what-if.

```bash
az deployment group what-if \
  --resource-group rg-lab-security \
  --mode Incremental \
  --template-file infra/main.bicep \
  --parameters adminSourcePrefix="$ADMIN_PREFIX" \
               storageAccountName="$STORAGE_NAME" \
               keyVaultName="$KEYVAULT_NAME" \
  --no-pretty-print -o json > "$RAW/what-if.json"
python3 - "$RAW/what-if.json" <<'PY'
import json, sys
expected = {
    "microsoft.network/networksecuritygroups",
    "microsoft.network/virtualnetworks",
    "microsoft.storage/storageaccounts",
    "microsoft.keyvault/vaults",
}
data = json.load(open(sys.argv[1], encoding="utf-8"))
changes = data.get("changes", [])
actual = []
for change in changes:
    suffix = change["resourceId"].split("/providers/")[-1].split("/")
    actual.append(("/".join(suffix[:2]).lower(), change["changeType"].lower()))
if data.get("status") != "Succeeded" or len(actual) != 4:
    raise SystemExit("STOP: what-if did not succeed with exactly four resource changes")
if {kind for kind, _ in actual} != expected or any(action != "create" for _, action in actual):
    raise SystemExit("STOP: expected exactly four template Creates and no other action")
print("OK: exactly four Creates; no other changes")
PY
```

- **What/effect/cost:** Predicts the changes ARM would make and locally verifies the JSON; no resources are created and there is no direct cost.
- **Success:** What-if status is `Succeeded`, with exactly one `Create` for each of the four declared types and no other changes.
- **Stop:** Any `Modify`, `Delete`, `Ignore`, extra/missing change, wrong resource type, or parse/command error.

**Gate 1 decision:** only after every check passes, show the private preflight results to the owner and wait for explicit **OK 2**. No command in this gate deploys resources.

## Gate 2 — CREATE: deploy once

<!-- OK 2: CREATE -->

After explicit **OK 2**, run exactly once:

```bash
if az deployment group create \
  --name lab-deploy-20270101 \
  --resource-group rg-lab-security \
  --mode Incremental \
  --template-file infra/main.bicep \
  --parameters adminSourcePrefix="$ADMIN_PREFIX" \
               storageAccountName="$STORAGE_NAME" \
               keyVaultName="$KEYVAULT_NAME" \
  -o json > "$RAW/deployment.json" 2> "$RAW/deployment.stderr"; then
  printf '0\n' > "$RAW/deployment.exit"
  echo "Deployment command succeeded; inspect the private result before audit."
else
  rc=$?
  printf '%s\n' "$rc" > "$RAW/deployment.exit"
  printf 'Deployment command failed with exit code %s; stop and proceed to the OK 3 review.\n' "$rc"
fi
```

- **What/effect/cost:** Creates the four resources from the Bicep template in the dedicated group using the fixed deployment record name and incremental deployment behavior. This is a real Azure write and may incur storage, transaction, or other consumption charges; Free Trial credit is not a guarantee of zero cost.
- **Success:** Exit `0` and private deployment JSON reports a successful provisioning state. Preserve both output files privately for audit/teardown review.
- **Stop:** On any error, partial provisioning, or unexpected result, do not retry or rerun the deployment. Keep the error private, collect the partial-state evidence, and proceed to the audit and **OK 3** review for safe teardown.

## Audit — READ ONLY: export, audit offline, and manually inspect Key Vault

These are read-only Azure list/show operations. Keep every export and the audit output in `$RAW`; resource names, IDs, and role principals can appear in them. They have no direct resource cost.

```bash
EXPORTS_OK=1
if ! az role assignment list --all -o json > "$RAW/role-assignments.json"; then
  echo "STOP: role export failed; keep the error private"
  EXPORTS_OK=0
fi
if ! az network nsg list --resource-group rg-lab-security -o json > "$RAW/nsgs.json"; then
  echo "STOP: NSG export failed; keep the error private"
  EXPORTS_OK=0
fi
if ! az storage account list --resource-group rg-lab-security -o json > "$RAW/storage.json"; then
  echo "STOP: storage export failed; keep the error private"
  EXPORTS_OK=0
fi
if [[ "$EXPORTS_OK" == "1" ]]; then
  set +e
  python3 scripts/audit_azure.py \
    "$RAW/role-assignments.json" "$RAW/nsgs.json" "$RAW/storage.json" \
    > "$RAW/audit.txt" 2>&1
  AUDIT_EXIT=$?
  set -e
  printf '%s\n' "$AUDIT_EXIT" > "$RAW/audit.exit"
  printf 'Audit exit code: %s (details remain private)\n' "$AUDIT_EXIT"
else
  printf 'not-run\n' > "$RAW/audit.exit"
  echo "Audit not run because an export failed; include this and the private error in the OK 3 review."
fi
```

- **What/effect/cost:** Exports role assignments, NSGs, and storage accounts to JSON, then audits those local files; the exports are read-only and the offline audit has no Azure cost.
- **Accepted input shape:** The Azure CLI `list -o json` commands return JSON arrays. `audit_azure.py` accepts a JSON list (or one object); it routes role items by `roleDefinitionName`, NSGs by `securityRules`/`rules`, and storage accounts by storage fields, `kind`, or type. This matches the fields the script reads from these CLI list outputs.
- **Expected:** The owner's subscription-scope `Owner` assignment is an expected audit finding. The script therefore normally exits **1** when that finding is present; exit `1` means findings, not command failure. NSG and storage should have no findings. Exit `0` means no findings; exit `2` means input/recognition error and requires stopping to correct the exports. Keep the output and exit code; do not hide an exit `1`.
- **Stop:** Export failure, exit `2`, any NSG/storage finding, or an unexpected role finding. Review privately; do not redeploy or suppress a finding.

The audit script does **not** audit Key Vault. Check the deployed controls manually:

```bash
if az keyvault show --name "$KEYVAULT_NAME" --resource-group rg-lab-security \
  --query 'properties.{enableRbacAuthorization:enableRbacAuthorization,enableSoftDelete:enableSoftDelete,softDeleteRetentionInDays:softDeleteRetentionInDays,enablePurgeProtection:enablePurgeProtection,publicNetworkAccess:publicNetworkAccess,defaultAction:networkAcls.defaultAction,bypass:networkAcls.bypass}' \
  -o json; then
  echo "Review the private controls against the expected values below."
else
  echo "STOP: Key Vault inspection failed; keep the error private for the OK 3 review."
fi
```

- **What/effect/cost:** Reads the Key Vault's RBAC, soft-delete, retention, purge-protection, public-network, and firewall controls; read-only, no direct cost.
- **Expected:** RBAC and soft-delete enabled; retention is 7 days; purge protection is not enabled; public network access is disabled; network default action is `Deny` with `AzureServices` bypass. This is a manual check, not an `audit_azure.py` result.
- **Stop:** Missing vault, query error/null controls, or any mismatch. Record the discrepancy privately and include it in the **OK 3** review.

## Evidence — manually allowlist before anything enters Git

Do not commit `$RAW`, raw CLI output, deployment errors, screenshots, IDs, emails/principals, resource-instance names, or another group's name. Do not commit the Key Vault output.

If sanitized evidence is useful, create it manually from this allowlist only, following the field-allowlist principle in [`scripts/sanitize_preflight.py`](../scripts/sanitize_preflight.py):

- execution date, available Bicep version, and overall status values;
- the four static resource **types** and their planned action (`Create`), not names or IDs;
- audit exit code, finding categories/counts, with no `detail` or principal fields;
- booleans/counts for whether the expected Owner finding appeared and whether NSG/storage were clean;
- Key Vault control values listed above, but no vault name or identifiers.

Reject any unlisted field rather than copying it. Review the final sanitized file locally before staging. The sanitizer in this repository is for preflight only; it does not sanitize deployment, audit, or Key Vault output. No audit-evidence sanitizer is added by this runbook.

## Gate 3 — DELETE: irreversible group teardown

**Do not delete until the owner has reviewed the deployment result (including partial failures), audit and manual Key Vault check, and explicitly given “OK 3.”** Then re-confirm context, tags, and the complete resource list. Any uncertainty means stop before the delete.

<!-- OK 3: DELETE -->

```bash
rm -f "$RAW/teardown-precheck.ok"
az account show --output table
az group show --name rg-lab-security \
  --query '{name:name,location:location,tags:tags}' -o json > "$RAW/lab-group-before-delete.json"
az resource list --resource-group "$OTHER_GROUP" -o json > "$RAW/other-before-delete.json"
az resource list --resource-group rg-lab-security \
  --query '[].{type:type,name:name,id:id}' -o json > "$RAW/lab-before-delete.json"
NW_EXISTS="$(cat "$RAW/network-watcher-exists-before.txt")"
NW_EXISTS_AFTER="$(az group exists --name NetworkWatcherRG)"
printf '%s\n' "$NW_EXISTS_AFTER" > "$RAW/network-watcher-exists-after.txt"
case "$NW_EXISTS_AFTER" in
  true) az resource list --resource-group NetworkWatcherRG -o json > "$RAW/network-watcher-after.json" ;;
  false) printf '[]\n' > "$RAW/network-watcher-after.json" ;;
  *) echo "STOP: could not determine Network Watcher group state"; exit 1 ;;
esac
if [[ "$NW_EXISTS" == "false" && "$NW_EXISTS_AFTER" == "true" ]]; then
  echo "NOTICE: Azure created the separate Network Watcher group during this run; do not delete it."
elif [[ "$NW_EXISTS" == "true" && "$NW_EXISTS_AFTER" == "false" ]]; then
  echo "STOP: Network Watcher group disappeared since the baseline."
  exit 1
fi
python3 - "$RAW/lab-group-before-delete.json" "$RAW/lab-before-delete.json" \
  "$RAW/other-before.json" "$RAW/other-before-delete.json" <<'PY'
import json, sys
group, lab, before, now = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:5])
allowed = {
    "microsoft.network/networksecuritygroups",
    "microsoft.network/virtualnetworks",
    "microsoft.storage/storageaccounts",
    "microsoft.keyvault/vaults",
}
tags = group.get("tags") or {}
if (group.get("name"), group.get("location")) != ("rg-lab-security", "brazilsouth"):
    raise SystemExit("STOP: wrong target group or location")
if (tags.get("owner"), tags.get("purpose")) != ("lab", "security-lab"):
    raise SystemExit("STOP: target tags differ from the approved ones")
types = sorted(item["type"].lower() for item in lab)
print("Resources that would be deleted:", ", ".join(types) or "none")
if len(types) != len(set(types)) or not set(types) <= allowed:
    raise SystemExit("STOP: duplicate or unexpected resource in the target group")
def signature(items):
    return sorted((item["id"], item["type"], item["name"]) for item in items)
if signature(before) != signature(now):
    raise SystemExit("STOP: the separate group's resource list changed")
print("OK: teardown precheck passed")
PY
touch "$RAW/teardown-precheck.ok"
```

- **What/effect/cost:** Reconfirms subscription and target tags, privately lists all target resources, prints only their types, checks Network Watcher separately, and compares the separate group's resource identities with the Gate 1 baseline. These are read-only and have no direct cost.
- **Success:** Correct intended subscription; exact target name, location and tags; the separate group's resource list is unchanged. Check the Network Watcher before/after state and private resource lists separately; a newly Azure-created Network Watcher group is not part of this teardown. Every actual target resource is one of the four template types: `Microsoft.Network/networkSecurityGroups`, `Microsoft.Network/virtualNetworks`, `Microsoft.Storage/storageAccounts`, or `Microsoft.KeyVault/vaults`.
- **Stop:** Any context/tag mismatch, changed separate-group list, unknown target resource/type, duplicate/unexpected resource, or resource that cannot be classified. Do not delete anything outside the target group.

If `Microsoft.Resources/deployments` appears as deployment-history metadata, inspect it separately:

```bash
az deployment group list --resource-group rg-lab-security -o json > "$RAW/deployments.json"
```

- **What/effect/cost:** Reads deployment-history records only; read-only, no direct cost.
- **Success:** The record corresponds to the fixed deployment name used above; keep the output private.
- **Stop:** Any unexpected record or unresolved resource. Deployment metadata is not one of the four Bicep resource types, but is not permission to ignore an unexplained resource.

Network Watcher may create resources in `NetworkWatcherRG` when a VNet is created; compare against the private baseline and do not delete that group or its resources reflexively.

Only after all checks pass and **OK 3** is explicit, synchronously delete exactly the dedicated group:

```bash
if [[ ! -f "$RAW/teardown-precheck.ok" ]]; then
  echo "STOP: run the teardown precheck first"
  exit 1
fi
rm -f "$RAW/teardown-precheck.ok"
az group delete --name rg-lab-security --yes
GROUP_EXISTS="$(az group exists --name rg-lab-security)"
if [[ "$GROUP_EXISTS" != "false" ]]; then
  echo "STOP: target resource group still exists"
  exit 1
fi
az resource list --resource-group "$OTHER_GROUP" -o json > "$RAW/other-after.json"
python3 - "$RAW/other-before.json" "$RAW/other-after.json" <<'PY'
import json, sys
def signature(path):
    with open(path, encoding="utf-8") as handle:
        items = json.load(handle)
    return sorted((item.get("id"), item.get("type"), item.get("name")) for item in items)
if signature(sys.argv[1]) != signature(sys.argv[2]):
    raise SystemExit("STOP: the separate group's resource list changed")
print("OK: the separate group's resource list is unchanged")
PY
```

- **What/effect/cost:** The first command irreversibly deletes the target group and its contents; it waits for Azure to finish. It has no direct deletion fee and prevents future charges from remaining billable resources. The second command confirms whether the group still exists; the third then lists the separate group's resources for a private comparison. These read operations have no direct cost.
- **Success:** Delete exits `0`; `group exists` prints `false`; the private before/after resource identities for the separate group match exactly.
- **Stop:** Delete error, `exists` returns `true`, or separate-group comparison differs. Do not retry blindly, purge a vault, or delete Network Watcher resources.

### What remains after teardown

- The Key Vault is soft-deleted. This template sets its retention to **7 days**, the minimum supported interval; the vault name remains unavailable while soft-deleted. Purging is optional and requires a separate explicit owner approval; this runbook does not purge it.
- Azure may have created `NetworkWatcherRG` because Network Watcher is automatically enabled when a VNet is created. It is separate from the lab group; do not delete it by reflex. Verify whether it existed before this run and compare its resources with the recorded baseline.

## Plan B — credit expires before OK 3

If the Free Trial credit expires and the subscription becomes **Disabled** before OK 3, do not attempt another deployment. Microsoft documents that a disabled subscription blocks create/update/action operations but still allows resource retrieval and deletion (`GET` and `DELETE`). Re-check the account/subscription and target contents read-only, obtain fresh explicit **OK 3**, then use the same synchronous delete and existence check above. If Azure refuses a read or delete, keep the error private and stop; do not retry repeatedly or change the subscription plan.

## References

- [Azure subscription states](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/subscription-states) — disabled subscriptions allow retrieval and deletion.
- [Azure Key Vault soft-delete](https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview) — retention is configurable from 7–90 days; a soft-deleted vault name cannot be reused until retention expires.
- [Enable or disable Azure Network Watcher](https://learn.microsoft.com/en-us/azure/network-watcher/network-watcher-create) — Network Watcher is automatically enabled when a VNet is created/updated, and the default instance uses `NetworkWatcherRG`.
- [Network Watcher FAQ](https://learn.microsoft.com/en-us/azure/network-watcher/frequently-asked-questions) — `NetworkWatcherRG` is automatically created for Network Watcher resources.
- [`az deployment group` CLI reference](https://learn.microsoft.com/en-us/cli/azure/deployment/group) — validate, what-if, and create options.
- [`az keyvault show` CLI reference](https://learn.microsoft.com/en-us/cli/azure/keyvault#az-keyvault-show) — read-only vault inspection.
- [`az group delete` CLI reference](https://learn.microsoft.com/en-us/cli/azure/group#az-group-delete) — synchronous group deletion behavior and parameters.
- [Deploy Bicep files with Azure CLI](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/deploy-cli).
