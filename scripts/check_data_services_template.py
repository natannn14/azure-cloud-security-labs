#!/usr/bin/env python3
"""Require explicit secure settings on storage, Key Vault and Log Analytics in compiled ARM JSON.

The scanner is template-only: it does not inspect deployed resources. A setting
passes only as an explicit secure literal, so a missing value, an expression, a
parameter or a property loop is rejected. Resources marked `existing` are read,
not deployed, and are skipped (only languageVersion 2.0 templates have them).
Resources that can deploy or change others out of sight are rejected.
Workspace query access is not checked: it is an accepted exception of this lab.
Usage: check_data_services_template.py <compiled-template.json> [required kind ...]
  required kinds: storage, vault, workspace; each must be present in the template.
Exit: 0 accepted, 1 findings, 2 unreadable input or nothing to check.
"""
import json
import sys

STORAGE_TYPE = "microsoft.storage/storageaccounts"
VAULT_TYPE = "microsoft.keyvault/vaults"
WORKSPACE_TYPE = "microsoft.operationalinsights/workspaces"
KINDS = {"storage": STORAGE_TYPE, "vault": VAULT_TYPE, "workspace": WORKSPACE_TYPE}
# These carry a template or a script whose effect this check cannot see.
OPAQUE_TYPES = {
    "microsoft.solutions/applicationdefinitions",
    "microsoft.solutions/applications",
    "microsoft.resources/deploymentscripts",
    "microsoft.resources/deploymentstacks",
    "microsoft.resources/templatespecs",
    "microsoft.resources/templatespecs/versions",
}
DEPLOYMENT_TYPE = "microsoft.resources/deployments"
MISSING = object()
AMBIGUOUS = object()

# kind -> (label, ((property path, accepted literals), ...))
RULES = {
    STORAGE_TYPE: ("storage account", (
        ("allowBlobPublicAccess", (False,)),
        ("allowSharedKeyAccess", (False,)),
        ("minimumTlsVersion", ("TLS1_2", "TLS1_3")),
        ("supportsHttpsTrafficOnly", (True,)),
        ("publicNetworkAccess", ("Disabled",)),
        ("networkAcls.defaultAction", ("Deny",)),
    )),
    VAULT_TYPE: ("Key Vault", (
        ("enableRbacAuthorization", (True,)),
        ("enableSoftDelete", (True,)),
        ("publicNetworkAccess", ("Disabled",)),
        ("networkAcls.defaultAction", ("Deny",)),
    )),
    WORKSPACE_TYPE: ("workspace", (
        ("publicNetworkAccessForIngestion", ("Disabled",)),
        ("features.disableLocalAuth", (True,)),
    )),
}


def _get(obj, name):
    """The value of a key, ignoring case as ARM does."""
    if not isinstance(obj, dict):
        return MISSING
    values = [value for key, value in obj.items() if key.lower() == name.lower()]
    if len(values) > 1:
        return AMBIGUOUS
    return values[0] if values else MISSING


def _accepted(value, literals):
    # Same type as well as same value: "false" and 0 are not false.
    return any(type(value) is type(item) and value == item for item in literals)


def _inspect_setting(properties, path, literals):
    """Return why a setting is not explicitly secure, or None."""
    value = properties
    for name in path.split("."):
        if _get(value, "copy") is not MISSING:
            return f"{path} cannot be inspected: properties are built by a loop"
        value = _get(value, name)
        if value is MISSING:
            return f"{path} is not set"
        if value is AMBIGUOUS:
            return f"{path} is set more than once with different letter case"
    if _accepted(value, literals):
        return None
    expected = " or ".join(json.dumps(item) for item in literals)
    return f"{path} must be {expected}, got {json.dumps(value)}"


def check(template):
    """Return (kinds checked, findings, input errors) for an ARM template object."""
    findings, input_errors = [], []
    checked = []

    def inspect(template_obj):
        resources = _get(template_obj, "resources")
        if resources is MISSING:
            return
        # Only languageVersion 2.0 gives `existing` a meaning.
        visit_all(resources, "", _get(template_obj, "languageVersion") == "2.0")

    def visit_all(resources, parent_kind, honours_existing):
        # A list, or an object keyed by symbolic name (languageVersion 2.0).
        if isinstance(resources, dict):
            resources = list(resources.values())
        if not isinstance(resources, list):
            input_errors.append("resources must be an array or symbolic-name object")
            return
        for resource in resources:
            visit(resource, parent_kind, honours_existing)

    def visit(resource, parent_kind, honours_existing):
        if not isinstance(resource, dict):
            input_errors.append("resource entry must be an object")
            return
        name = _get(resource, "name")
        name = name if isinstance(name, str) else "unnamed"
        kind = _get(resource, "type")
        if not isinstance(kind, str) or kind.startswith("["):
            findings.append(f"resource {name}: type cannot be read")
            kind = ""
        kind = kind.lower()
        if parent_kind and not kind.startswith("microsoft."):
            kind = f"{parent_kind}/{kind}"  # a nested child names only its own segment
        properties = _get(resource, "properties")

        existing = honours_existing and _get(resource, "existing") is True
        if kind in OPAQUE_TYPES:
            findings.append(f"resource {name}: {kind} cannot be inspected")
        if kind in RULES and not existing:
            checked.append(kind)
            label, settings = RULES[kind]
            if not isinstance(properties, dict):
                findings.append(f"{label} {name}: properties cannot be read")
            else:
                for path, literals in settings:
                    reason = _inspect_setting(properties, path, literals)
                    if reason:
                        findings.append(f"{label} {name}: {reason}")
                if kind == VAULT_TYPE and _get(properties, "createMode") not in (MISSING, "default"):
                    findings.append(f"{label} {name}: createMode may restore old settings")
        elif kind == DEPLOYMENT_TYPE and not existing:
            nested = _get(properties, "template")
            if _get(properties, "templateLink") is not MISSING or not isinstance(nested, dict):
                findings.append(f"deployment {name}: linked or unreadable template cannot be inspected")
            else:
                inspect(nested)

        children = _get(resource, "resources")
        if children is not MISSING:
            visit_all(children, kind, honours_existing)

    if not isinstance(template, dict):
        return [], [], ["template root must be an object"]
    inspect(template)
    return checked, findings, input_errors


def _unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key in a JSON object")
    return result


def main():
    required = sys.argv[2:]
    if len(sys.argv) < 2 or not set(required) <= KINDS.keys():
        print(__doc__)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8-sig") as handle:
            template = json.load(handle, object_pairs_hook=_unique_keys)
        checked, findings, input_errors = check(template)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"ERROR: cannot read template: {exc}")
        return 2
    for error in input_errors:
        print(f"ERROR: {error}")
    if input_errors:
        return 2
    for finding in findings:
        print(f"REJECTED: {finding}")
    if findings:
        return 1
    if not checked:
        print("ERROR: no storage account, Key Vault or workspace found, nothing was checked")
        return 2
    missing = [kind for kind in required if KINDS[kind] not in checked]
    if missing:
        print(f"ERROR: required but not in the template: {', '.join(missing)}")
        return 2
    print(f"OK: {len(checked)} resource(s) checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
