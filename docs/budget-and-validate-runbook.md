# Budget & Preflight Validate Runbook

**Status:** Template ready, **not yet deployed**. This runbook covers **(A)** configuring a cost budget/alert (or verifying Free Trial credit safeguards) and **(B)** running `az deployment group validate` against `infra/main.bicep` without deploying any resources.

> **Important:** Nothing in this guide has been executed against a live Azure subscription yet. All Azure CLI outputs below describe **expected** results, not recorded runs. Never commit real subscription IDs, tenant IDs, emails, public IPs, or real resource names to this repository.

---

## Context & Guardrails

- **Target subscription:** Personal Azure **Free Trial** with **Spending Limit ON** and no budget configured at last check.
- **Template:** [`infra/main.bicep`](../infra/main.bicep) — **not yet deployed**. Defines `Microsoft.Network/networkSecurityGroups`, `Microsoft.Network/virtualNetworks`, `Microsoft.Storage/storageAccounts`, and `Microsoft.KeyVault/vaults`.
- **Roles in this runbook:**
  - **You (portal):** Actions you click directly in the Azure portal.
  - **Assistant, after your confirmation:** Commands the assistant runs only after your explicit "OK" for each step.
- **Scope boundary:** This runbook stops **before** `az deployment group create`. Resource deployment is out of scope.

---

## Part 0 — What a Budget Does (and Does Not Do)

Before configuring alerts, keep these verified Azure platform behaviors straight:

1. **A budget only notifies; it does NOT stop spending.**
   - Azure Cost Management budgets send emails (or trigger optional Action Groups) when thresholds are crossed. Creating a budget **never** stops, deallocates, or blocks Azure resources on its own ([Tutorial: Create and manage budgets](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets)).
2. **Cost data is delayed (not real-time).**
   - Usage and cost data typically appears in Cost Management within **8 to 24 hours** for EA/MCA agreements and **up to 72 hours** for Pay-As-You-Go offers. Newly created subscriptions can take **up to 48 hours** for Cost Management features and data to initialize ([Understand Cost Management data](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/understand-cost-mgt-data)).
   - Budgets are evaluated **every 24 hours**, and alert emails are normally sent within an hour of evaluation ([Tutorial: Create and manage budgets](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets)).
   - Because of this lag, a budget alert cannot prevent same-day overspend. Always tear down lab resource groups the same day ([`docs/cost-and-safety.md`](cost-and-safety.md)).
3. **Budget vs. Spending Limit:**
   - **Spending Limit** (enabled by default on Free Trial offers) is a platform cap equal to your promotional credit (e.g., USD 200 for 30 days) that **disables services** for the rest of the billing period when credits are exhausted or the trial expires ([Azure spending limit](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/spending-limit)). Some Azure Marketplace and other external services are billed separately even with the limit on (same source). Brief sync delays between metering and billing can still occur, so same-day teardown remains mandatory.
   - **Budget** is a customizable monitoring threshold (`Monthly`, `Quarterly`, or `Annually`) that alerts on **Actual** or **Forecasted** spend without disabling anything.
   - Also note: Cost Management tracks gross consumption and does **not** subtract Free Trial promotional credits from Cost Analysis / budget calculations ([Understand Cost Management data](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/understand-cost-mgt-data)).

### Budgets on a Free Trial: Not Confirmed, and the Alternative

- **What Microsoft documents:** Free Trial (`MS-AZR-0044P`) is in the list of offers **supported** by Cost Management ([Understand Cost Management data](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/understand-cost-mgt-data)). That list is about cost data; it does not say whether budgets work on this offer.
- **What a user reported:** a [Microsoft Q&A thread](https://learn.microsoft.com/en-us/answers/questions/2134000/i-am-not-able-to-create-budget-alert-despite-of-se) shows the portal refusing a budget on a Free Trial with `Cost Management budgets is not supported for this account`. This is a community answer, not product documentation.
- **So:** whether your subscription accepts a budget is **not confirmed** until you try it in the portal.
- **Official alternatives if Budgets are blocked on Free Trial:**
  1. **Keep the Free Trial Spending Limit ON** and monitor remaining promotional credit in the portal under **Cost Management + Billing → Credits** (or **Subscriptions → your Free Trial subscription → Spending rate and forecast / Credits**) ([Azure spending limit](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/spending-limit)).
  2. **Upgrade to Pay-As-You-Go** only if you intentionally want full Cost Management budgets and understand the trade-off: upgrading **removes** the Free Trial Spending Limit, so you must create a budget immediately afterward (and allow up to 24–48 hours if Cost Management data is still initializing) ([Upgrade your Azure subscription](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/upgrade-azure-subscription)).

---

## Execution Order

Follow these steps in strict order:

1. Confirm the active Azure account/subscription (`Assistant, after your confirmation`)
2. Create a cost budget or confirm Free Trial credit safeguards (`You (portal)`) and verify read-only (`Assistant, after your confirmation`)
3. Validate parameters locally with `scripts/validate_params.py` and check `keyVaultName` rules (`Assistant, after your confirmation`)
4. Build `infra/main.bicep` locally and verify Key Vault purge protection (`Assistant, after your confirmation`)
5. Check required Resource Providers (`Assistant, after your confirmation`)
6. Create temporary resource group `rg-lab-security` (`Assistant, after your confirmation`)
7. Run `az deployment group validate` (`Assistant, after your confirmation`)
8. Save sanitized validation output (`Assistant, after your confirmation`)
9. Confirm resource group name and delete `rg-lab-security` (`Assistant, after your confirmation`)
10. **STOP** before `az deployment group what-if` / `az deployment group create`

---

## Step 1 — Confirm the Right Azure Account

### Step 1.1 — Assistant, after your confirmation: Check active subscription

```bash
az account show --output table
```

- **What it does:** Displays the currently selected Azure CLI subscription name, subscription ID, tenant ID, and account state.
- **Read-only or creates/modifies something:** Read-only (queries local CLI context / subscription metadata).
- **Cost:** Free (`$0`).
- **How to undo:** N/A (no state changed).
- **Expected on success:** A table showing your personal Free Trial subscription name, `Enabled` state, and `IsDefault: True`. Confirm it is your personal lab subscription and **not** a work/production subscription.
- **Expected on failure:** `Please run 'az login' to setup account.` if your session expired, or the wrong subscription is active (switch with `az account set --subscription <subscription-name-or-id>` after confirming).

---

## Step 2 — Cost Alert Setup & Read-Only Confirmation

### Step 2.1 — You (portal): Create a Cost Management Budget (or verify Free Trial Spending Limit)

Portal path documented in [Tutorial: Create and manage budgets](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets) (exact live blade layout/labels are **not confirmed** visually in a browser):

1. Sign in to `https://portal.azure.com`.
2. Search for and select **Cost Management + Billing**.
3. Select the **Scope** for your lab (recommended: your **Azure subscription** scope, so all lab resource groups are covered, rather than a single resource group that gets deleted daily).
4. In the left menu under **Cost Management**, select **Budgets**, then click **+ Add** (or **+ Create**).
5. Fill in **Budget details**:
   - **Name:** e.g., `<budget-name>` (such as `budget-lab-security`)
   - **Reset period:** `Monthly` (options: `Monthly`, `Quarterly`, `Annually`)
   - **Creation date / Expiration date:** Today's date and a future end date (for example, 1 year out)
   - **Budget amount:** A small lab ceiling (for example, `50` BRL or `10` USD in your billing currency)
6. Click **Next** and configure **Alert conditions**:
   - **Actual** threshold: e.g., `50%` and `80%` (alerts after usage is processed)
   - **Forecasted** threshold: e.g., `100%` (alerts early if Azure projects you will hit 100% before period end)
   - **Alert recipients (email):** `<your-email@example.com>` (plus optional language and optional **Action Group**)
7. Click **Create**.

**If the portal blocks budget creation on Free Trial** (e.g., `"Cost Management budgets is not supported for this account"`):
1. Do **not** upgrade blindly if you want to keep the Free Trial hard Spending Limit.
2. In **Cost Management + Billing → Credits** (or **Subscriptions → your Free Trial subscription**), verify that the **Spending Limit** is **ON** and check your remaining promotional credit and trial expiration date.

### Step 2.2 — Assistant, after your confirmation: Confirm budget read-only via CLI

```bash
az consumption budget list --output table
```

- **What it does:** Lists budgets defined at the active subscription scope. (If you scoped a budget to a resource group instead, pass `--resource-group <rg-name>`, or run `az consumption budget show --budget-name <budget-name>`.)
- **Read-only or creates/modifies something:** Read-only. Requires at least **Cost Management Reader** (or `Reader` / `Contributor` / `Owner`) at the budget scope ([Assign access to Cost Management data](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/assign-access-acm-data)).
- **Cost:** Free (`$0`).
- **How to undo:** N/A (read-only).
- **Expected on success:** A table listing `<budget-name>`, amount, time grain (`Monthly`), and time period. Note: `az consumption` is marked as **in preview and under development** in `azure-cli` ([`az consumption budget`](https://learn.microsoft.com/en-us/cli/azure/consumption/budget)).
- **Expected on failure:**
  - Empty output if no budget exists (or if created at a different scope).
  - An error indicating budgets are not supported for the offer on this account. If so, verify the **Spending Limit** is active in the portal (Step 2.1 fallback) before proceeding.

---

## Step 3 — Validate Parameters Locally (Placeholders + Naming Rules)

`infra/main.bicep` requires three parameters without defaults:
- `adminSourcePrefix` — your public IP in CIDR form (never `0.0.0.0/0`, `*`, or `Internet`)
- `storageAccountName` — globally unique storage account name
- `keyVaultName` — globally unique Key Vault name

> **Security & privacy rule:** Never store your real public IP, email, or chosen unique resource names in git. Pass them only in your local terminal session using placeholders in docs.

### Step 3.1 — Assistant, after your confirmation: Run `scripts/validate_params.py`

```bash
python3 scripts/validate_params.py <your-public-ip>/32 <unique-storage-name>
```

*(Example using RFC 5737 documentation IP: `python3 scripts/validate_params.py 203.0.113.10/32 labstorage123`.)*

- **What it does:** Runs [`scripts/validate_params.py`](../scripts/validate_params.py) locally to reject internet-wide SSH prefixes (`0.0.0.0/0`, `*`, `Internet`, `::/0`, `0.0.0.0/1`, `128.0.0.0/1`, or prefixes broader than `/24`) and enforce `storageAccountName` rules (`^[a-z0-9]{3,24}$`: 3–24 lowercase letters and numbers, no hyphens or uppercase).
- **Read-only or creates/modifies something:** Read-only local Python script; makes no Azure calls and writes no files.
- **Cost:** Free (`$0`).
- **How to undo:** N/A.
- **Expected on success:** Prints `OK` and exits with code `0`.
- **Expected on failure:** Prints `ERROR: ...` and `<N> error(s)` and exits with code `1` (or prints usage and exits `2` if argument count is not 2). Stop and fix the parameter before continuing.

### Step 3.2 — Manual check for `keyVaultName` (not checked by `scripts/validate_params.py`)

[`scripts/validate_params.py`](../scripts/validate_params.py) validates **only** `adminSourcePrefix` and `storageAccountName` — it does **not** validate `keyVaultName`. Before running `validate`, check your `<unique-keyvault-name>` against official `Microsoft.KeyVault/vaults` naming rules ([Naming rules and restrictions](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-name-rules)):

- **Length:** `3` to `24` characters
- **Allowed characters:** Alphanumerics (`a–z`, `A–Z`, `0–9`) and hyphens (`-`)
- **Start / end:** Must **start with a letter** and **end with a letter or number**
- **Hyphens:** Cannot contain consecutive hyphens (`--`)
- **Uniqueness:** Globally unique across Azure (`<vault-name>.vault.azure.net`)

Also keep `enablePurgeProtection` at its default (`false`) for disposable labs so teardown is not blocked by irreversible purge protection ([`infra/README.md`](../infra/README.md)).

---

## Step 4 — Compile Bicep Locally & Verify Purge Protection

### Step 4.1 — Assistant, after your confirmation: Build Bicep template locally

```bash
az bicep build --file infra/main.bicep --stdout > /tmp/main.json && \
  python3 scripts/check_purge_protection.py /tmp/main.json && \
  rm -f /tmp/main.json
```

- **What it does:** Compiles [`infra/main.bicep`](../infra/main.bicep) to ARM JSON locally, verifies with [`scripts/check_purge_protection.py`](../scripts/check_purge_protection.py) that `enablePurgeProtection` is never serialized as literal `false` (which Azure rejects), and removes the temporary `/tmp/main.json`.
- **Read-only or creates/modifies something:** Local only; writes a temporary file in `/tmp` and removes it immediately. Makes **zero** calls to your Azure account.
- **Cost:** Free (`$0`).
- **How to undo:** `rm -f /tmp/main.json` if interrupted before cleanup.
- **Expected on success:** `OK: 1 Key Vault(s) checked` and exit code `0` (verified locally on `azure-cli 2.94.0`).
- **Expected on failure:** Bicep syntax/diagnostic errors (`BCP...`) or `check_purge_protection.py` exiting non-zero. Stop and fix the template before touching Azure.

---

## Step 5 — Check Resource Providers (Register Only If Needed)

[`infra/main.bicep`](../infra/main.bicep) uses three resource providers:
- `Microsoft.Network` (NSG and VNet)
- `Microsoft.Storage` (Storage account)
- `Microsoft.KeyVault` (Key Vault)

If any of these namespaces is `NotRegistered` on your subscription, `az deployment group validate` (or a caller lacking subscription-level `/register/action` permission) can fail with `MissingSubscriptionRegistration` (`The subscription is not registered to use namespace '...'`) ([Resource providers and types](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-providers-and-types)). Note: `az deployment group create` normally auto-registers explicit template providers when the caller has subscription-level registration permission, whereas preflight `validate` or scoped roles can require prior registration. Whether these three providers are currently registered on your subscription is **not confirmed**.

### Step 5.1 — Assistant, after your confirmation: Check provider registration state (read-only)

```bash
for ns in Microsoft.Network Microsoft.Storage Microsoft.KeyVault; do
  printf "%s: " "$ns"
  az provider show --namespace "$ns" --query registrationState --output tsv
done
```

- **What it does:** Queries the registration state of the three resource providers required by [`infra/main.bicep`](../infra/main.bicep).
- **Read-only or creates/modifies something:** Read-only.
- **Cost:** Free (`$0`).
- **How to undo:** N/A (read-only).
- **Expected on success:** Each namespace prints `Registered` (or `NotRegistered` / `Registering`).
- **Expected on failure:** Authentication or authorization error (`AuthorizationFailed`) if the active account lacks read access on the subscription.

### Step 5.2 — Assistant, after your confirmation (ONLY if any provider is `NotRegistered`): Register missing provider

```bash
az provider register --namespace <missing-namespace> --wait
```

- **What it does:** Registers the missing resource provider namespace on your subscription and waits until registration completes.
- **Read-only or creates/modifies something:** **Mutates subscription state** (enables the resource provider namespace on the subscription). Requires subscription-level **Contributor** or **Owner** (`*/register/action`) ([Resource providers and types](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-providers-and-types)).
- **Cost:** Free (`$0`). Registering a provider incurs no charge until billable resources are created.
- **How to undo:** `az provider unregister --namespace <missing-namespace>` (usually unnecessary; standard providers remain registered with zero cost).
- **Expected on success:** Exits `0` once `registrationState` transitions to `Registered`.
- **Expected on failure:** `AuthorizationFailed` if you lack subscription-level Contributor/Owner permissions, or a disabled/past-due subscription error.

---

## Step 6 — Create Temporary Resource Group for Validation

`az deployment group validate` requires an **existing** target resource group (`--resource-group` / `-g`). Creating a resource group is a real change on the Azure account, so it requires its own explicit confirmation.

### Step 6.1 — Assistant, after your confirmation: Check that the name is free

```bash
az group exists --name rg-lab-security
```

- **What it does:** Prints `true` or `false`. Read-only, free, nothing to undo.
- **`false`:** continue.
- **`true`:** **stop.** The group is not from this runbook. Creating it again would change its tags, and Step 9 would delete whatever is inside it. Decide what it is first.

### Step 6.2 — Assistant, after your confirmation: Create `rg-lab-security`

```bash
az group create \
  --name rg-lab-security \
  --location brazilsouth \
  --tags owner=lab purpose=security-lab expiry=<YYYY-MM-DD>
```

*(Matches [`infra/README.md`](../infra/README.md): name `rg-lab-security`, region `brazilsouth`, tags `owner=lab purpose=security-lab expiry=<YYYY-MM-DD>`. Replace `<YYYY-MM-DD>` with today's date.)*

- **What it does:** Creates an empty Azure resource group container in `brazilsouth` with lab governance tags.
- **Read-only or creates/modifies something:** **Creates a resource group** on your Azure subscription. Requires `Microsoft.Resources/subscriptions/resourceGroups/write` (subscription **Contributor** or **Owner**).
- **Cost:** Free (`$0`). Resource groups are logical containers with no direct fee; charges apply only to billable resources deployed inside them.
- **How to undo:** Run `az group show --name rg-lab-security --output table` to verify the name, then `az group delete --name rg-lab-security --yes --no-wait` (Step 9).
- **Expected on success:** JSON output showing `"name": "rg-lab-security"`, `"location": "brazilsouth"`, `"provisioningState": "Succeeded"`, and the three tags.
- **Expected on failure:** `AuthorizationFailed` (insufficient subscription role), `InvalidLocation` / policy restriction, or `ResourceGroupBeingDeleted` if a previous deletion of `rg-lab-security` is still finishing.

---

## Step 7 — Run `az deployment group validate` (No Deployment)

### How `validate`, `what-if`, and `create` differ

| Command | Creates/modifies resources? | What it checks |
|---|---|---|
| `az deployment group validate` | **No** | Checks ARM/Bicep syntax, expressions, template limits, parameter types/constraints, API versions, and (at default `--validation-level Provider`) contacts Resource Providers for preflight semantic checks (e.g., global name availability) and verifies caller RBAC `*/write` permissions ([`az deployment group`](https://learn.microsoft.com/en-us/cli/azure/deployment/group)). |
| `az deployment group what-if` | **No** | Runs validation **plus** predicts resource state changes (`Create`, `Modify`, `Delete`, `NoChange`) against live resources in the RG ([Deploy Bicep files with Azure CLI](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/deploy-cli)). |
| `az deployment group create` | **Yes** | Runs preflight validation and **deploys/modifies real Azure resources** (incurs resource costs/exposure). **Out of scope here.** |

**What `validate` does NOT guarantee:**
- Passing `validate` does **not** guarantee `create` will succeed: provider-internal runtime errors, certain SKU/quota or cross-resource conflicts, and data-plane failures can still appear only during `create`.
- `validate` does **not** enforce [`scripts/validate_params.py`](../scripts/validate_params.py) rules (`0.0.0.0/0` SSH is valid ARM syntax, which is why Step 3 runs first).
- **Permissions needed for `validate`:** Under default `--validation-level Provider`, you need `Microsoft.Resources/deployments/*` plus `*/write` for every resource type in [`infra/main.bicep`](../infra/main.bicep) (`networkSecurityGroups/write`, `virtualNetworks/write`, `storageAccounts/write`, `vaults/write`) — e.g., **Contributor** or **Owner** on `rg-lab-security` or the subscription. (For read-only preview identities, `--validation-level ProviderNoRbac` checks only `*/read`; `--validation-level Template` runs static syntax checks only, skipping providers and RBAC.)

### Step 7.1 — Assistant, after your confirmation: Run preflight validation

```bash
az deployment group validate \
  --resource-group rg-lab-security \
  --template-file infra/main.bicep \
  --parameters adminSourcePrefix=<your-public-ip>/32 \
               storageAccountName=<unique-storage-name> \
               keyVaultName=<unique-keyvault-name> \
  --output json > /tmp/validate-raw.json
```

*(Exact CLI syntax verified via `az deployment group validate --help`. Raw output goes to `/tmp/validate-raw.json` so sensitive fields are never written directly into the repo.)*

- **What it does:** Compiles [`infra/main.bicep`](../infra/main.bicep) and submits a resource-group preflight validation request to ARM without provisioning any resources.
- **Read-only or creates/modifies something:** Read-only preflight check; creates **no** NSG, VNet, Storage Account, or Key Vault. (Only requires the empty `rg-lab-security` from Step 6.)
- **Cost:** Free (`$0`).
- **How to undo:** `rm -f /tmp/validate-raw.json` (no Azure resources were created).
- **Expected on success:** Exit code `0`; `/tmp/validate-raw.json` contains `"provisioningState": "Succeeded"` (and validated resource definitions/outputs). Exact `azure-cli 2.94.0` JSON field layout against a live subscription is **not confirmed** until executed.
- **Expected on failure:**
  - `StorageAccountAlreadyTaken` / `VaultAlreadyExists`: choose another globally unique name and re-validate.
  - `AccountNameInvalid` / `VaultNameInvalid`: check lowercase/hyphen/length rules (Step 3).
  - `MissingSubscriptionRegistration`: return to Step 5.2 to register the reported namespace.
  - `AuthorizationFailed`: check RG/subscription RBAC role (`Contributor` or `Owner` required for default `--validation-level Provider`).

---

## Step 8 — Save a Sanitized Validation Result (Optional Evidence)

Before keeping or committing any validation output in the repository, strip **all** identifiers and sensitive values: subscription IDs, tenant IDs, object IDs, email/UPNs, `<your-public-ip>/32`, and any names you do not want published.

If you skip this step, still run `rm -f /tmp/validate-raw.json`: the raw file contains your IP and subscription ID.

### Step 8.1 — Assistant, after your confirmation: Sanitize and inspect before saving

```bash
python3 -c '
import json
data = json.load(open("/tmp/validate-raw.json", encoding="utf-8"))
print(json.dumps({"provisioningState": data.get("properties", {}).get("provisioningState"), "errorCode": (data.get("error") or {}).get("code")}, indent=2))
' > evidence/validate-result.json && rm -f /tmp/validate-raw.json
```

- **What it does:** Keeps only `provisioningState` and the error code (error messages can contain resource names) in `evidence/validate-result.json`, and deletes `/tmp/validate-raw.json`.
- **Read-only or creates/modifies something:** Writes `evidence/validate-result.json` locally in the repository and deletes the raw `/tmp` file. Makes **no** Azure calls.
- **Cost:** Free (`$0`).
- **How to undo:** `rm -f evidence/validate-result.json` (or `git checkout -- evidence/validate-result.json` if previously tracked).
- **Expected on success:** `evidence/validate-result.json` shows `"provisioningState": "Succeeded"` and `"errorCode": null`, with zero real IDs, IPs, or emails. Manually review the file before any `git add`.
- **Expected on failure:** `FileNotFoundError` or `JSONDecodeError` if Step 7 failed or `/tmp/validate-raw.json` is empty. Keep `/tmp/validate-raw.json` out of git and inspect the CLI error text without committing secrets.

---

## Step 9 — Confirm RG Name & Delete Temporary Resource Group

Always inspect the target resource group before deleting it, matching [`docs/cost-and-safety.md`](cost-and-safety.md).

### Step 9.1 — Assistant, after your confirmation: Verify RG name and contents

```bash
az group show --name rg-lab-security --output table && \
  az resource list --resource-group rg-lab-security --output table
```

- **What it does:** Confirms `rg-lab-security` is the intended lab resource group and checks whether any resources exist inside it (should be empty because `validate` creates nothing).
- **Read-only or creates/modifies something:** Read-only.
- **Cost:** Free (`$0`).
- **How to undo:** N/A (read-only).
- **Expected on success:** `rg-lab-security` (`brazilsouth`) shown in the first table; empty resource list in the second.
- **Expected on failure:** `ResourceGroupNotFound` if `rg-lab-security` was never created or already deleted.

### Step 9.2 — Assistant, after your confirmation: Delete `rg-lab-security`

Run this **only if** Step 9.1 listed no resources and Step 6 created the group in this session. Otherwise stop.

```bash
az group delete --name rg-lab-security --yes --no-wait
```

- **What it does:** Initiates asynchronous deletion of `rg-lab-security` (and anything inside it).
- **Read-only or creates/modifies something:** **Deletes** `rg-lab-security` irreversibly.
- **Cost:** Free (`$0`); prevents any lingering resources from accruing future cost.
- **How to undo:** Irreversible once executed ([Manage Azure resource groups by using Azure CLI](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/manage-resource-groups-cli) — see `az group delete` guidance). Re-create an empty RG with Step 6 if needed again.
- **Expected on success:** Exits `0` immediately (`--no-wait` returns while ARM completes deletion in the background). You can verify completion later with `az group exists --name rg-lab-security` returning `false`.
- **Expected on failure:** `ResourceGroupNotFound` (already absent) or `AuthorizationFailed` (missing `/delete` permission).

---

## EXPLICIT STOP POINT — Do Not Deploy Here

**STOP HERE.** Do **not** run `az deployment group create` as part of this runbook.

[`infra/main.bicep`](../infra/main.bicep) remains **not yet deployed**. A future deploy runbook/session must separately review `az deployment group what-if`, confirm cost and budget/spending-limit status again, deploy with `az deployment group create`, audit exported JSON offline with `scripts/audit_azure.py`, and delete `rg-lab-security` the same day.

---

## Quick Checklist

### What you click
1. Sign in to `https://portal.azure.com` → **Cost Management + Billing** → select your **Subscription** scope → **Budgets** → **+ Add**.
2. Configure `<budget-name>`, `Monthly` reset, start/expiration dates, small amount, **Actual** (e.g., `50%`, `80%`) and **Forecasted** (e.g., `100%`) thresholds, and `<your-email@example.com>`, then **Create**.
3. **If Free Trial blocks Budgets:** Open **Cost Management + Billing → Credits** (or **Subscriptions → your Free Trial**) to verify **Spending Limit is ON** and check remaining credit.

### What the assistant runs after you confirm
1. `az account show --output table` — confirm personal Free Trial subscription.
2. `az consumption budget list --output table` — read-only confirmation of budget (or of the portal's refusal).
3. `python3 scripts/validate_params.py <your-public-ip>/32 <unique-storage-name>` — local guard (plus manual check of `<unique-keyvault-name>` rules).
4. `az bicep build --file infra/main.bicep --stdout > /tmp/main.json && python3 scripts/check_purge_protection.py /tmp/main.json && rm -f /tmp/main.json` — local Bicep build & purge-protection check.
5. `az provider show --namespace ...` (and `az provider register --namespace <ns> --wait` only if `NotRegistered`, with separate confirmation).
6. `az group exists --name rg-lab-security` (stop if `true`), then `az group create --name rg-lab-security --location brazilsouth --tags owner=lab purpose=security-lab expiry=<YYYY-MM-DD>` — create temporary empty RG (separate confirmation).
7. `az deployment group validate --resource-group rg-lab-security --template-file infra/main.bicep --parameters ...` — preflight validation only, no resources created.
8. Save sanitized summary (`provisioningState` / error code) to `evidence/validate-result.json` and remove `/tmp/validate-raw.json`.
9. `az group show --name rg-lab-security --output table` `az resource list --resource-group rg-lab-security --output table` (must be empty), then `az group delete --name rg-lab-security --yes --no-wait`.
10. **STOP before `az deployment group create`** (out of scope).

---

## Official References

- [Tutorial: Create and manage budgets](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets)
- [Understand Cost Management data](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/understand-cost-mgt-data)
- [Assign access to Cost Management data](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/assign-access-acm-data)
- [Azure spending limit](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/spending-limit)
- [Upgrade your Azure subscription](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/upgrade-azure-subscription)
- [`az consumption budget` CLI reference](https://learn.microsoft.com/en-us/cli/azure/consumption/budget)
- [`az deployment group` CLI reference](https://learn.microsoft.com/en-us/cli/azure/deployment/group)
- [Deploy Bicep files with Azure CLI](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/deploy-cli)
- [Resource providers and types](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-providers-and-types)
- [Naming rules and restrictions for Azure resources](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-name-rules)
