#!/usr/bin/env python3
"""Check that a compiled ARM template never sends enablePurgeProtection false.

Azure does not accept false for this property: omit it, or send true.
Anything not listed as accepted is rejected, including unknown expressions.
Usage: check_purge_protection.py <compiled-template.json>
Exit: 0 accepted, 1 rejected, 2 unreadable template or no Key Vault in it.
"""
import json
import sys

VAULT_TYPE = "microsoft.keyvault/vaults"
# What Bicep emits for `enablePurgeProtection ? true : null`.
CONDITIONAL = "[if(parameters('enablePurgeProtection'), true(), null())]"


def get_all(obj: dict, name: str) -> list:
    """Values of every key matching name; ARM ignores case."""
    return [value for key, value in obj.items() if key.lower() == name.lower()]


def walk(template: dict):
    """Yield every resource, including child and nested-deployment ones."""
    pending = [template]
    while pending:
        for resources in get_all(pending.pop(), "resources"):
            # A list, or an object keyed by symbolic name.
            if isinstance(resources, dict):
                resources = list(resources.values())
            for resource in resources:
                yield resource
                pending.append(resource)
                for properties in get_all(resource, "properties"):
                    if isinstance(properties, dict):
                        pending += [t for t in get_all(properties, "template") if isinstance(t, dict)]


def check(template: dict) -> tuple[int, list[str]]:
    """Return the number of Key Vaults found and the rejection messages."""
    vaults, errors = 0, []
    for resource in walk(template):
        kind = str(resource.get("type", "")).lower()
        properties_list = get_all(resource, "properties")
        if kind == "microsoft.resources/deployments":
            for properties in properties_list:
                if not isinstance(properties, dict) or get_all(properties, "templateLink") or not all(
                    isinstance(t, dict) for t in get_all(properties, "template")
                ):
                    errors.append("nested deployment cannot be inspected")
        # `existing` references are read, not deployed.
        if kind != VAULT_TYPE or resource.get("existing") is True:
            continue
        vaults += 1
        name = resource.get("name")
        for properties in properties_list:
            if not isinstance(properties, dict):
                errors.append(f"vault {name}: properties is {json.dumps(properties)}")
                continue
            for value in get_all(properties, "enablePurgeProtection"):
                if value is not True and value != CONDITIONAL:
                    errors.append(f"vault {name}: enablePurgeProtection is {json.dumps(value)}")
    return vaults, errors


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8-sig") as handle:
            vaults, errors = check(json.load(handle))
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        print(f"ERROR: cannot read template: {exc}")
        return 2
    for error in errors:
        print(f"REJECTED: {error}")
    if errors:
        return 1
    if not vaults:
        print("ERROR: no Key Vault found, nothing was checked")
        return 2
    print(f"OK: {vaults} Key Vault(s) checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
