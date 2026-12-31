#!/usr/bin/env python3
"""Turn raw `validate` and `what-if` output into evidence that is safe to commit.

Only the fields named here are copied: status values, resource types, planned
actions, the template hash and tool versions. IDs, names and error messages are
never copied. This script never talks to Azure.

Usage: sanitize_preflight.py <validate.json> <what-if.json> <az-version.json> \
           <compiled-template.json>
The result goes to stdout. Exit: 0 written, 2 unreadable or unexpected input.
"""
import ipaddress
import json
import re
import sys
from collections import Counter

# RFC 5737 documentation ranges: the only admin prefix the evidence may carry.
TEST_NETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def resource_type(resource_id: str) -> str:
    """'/subscriptions/x/.../providers/NS/type/name' -> 'NS/type'."""
    parts = resource_id.split("/providers/")[-1].split("/")
    return "/".join([parts[0], *parts[1::2]])


def _code(error) -> str | None:
    return error.get("code", "Unknown") if error else None


def sanitize(validate: dict, what_if: dict, versions: dict, template: dict) -> dict:
    properties = validate["properties"]
    prefix = properties["parameters"]["adminSourcePrefix"]["value"]
    network = ipaddress.ip_network(prefix)
    if not any(network.version == 4 and network.subnet_of(n) for n in TEST_NETS):
        raise ValueError("adminSourcePrefix is not a documentation (TEST-NET) address")

    declared = {r["type"].lower() for r in template["resources"]}
    planned, others = [], Counter()
    for change in what_if["changes"]:
        kind = resource_type(change["resourceId"])
        if kind.lower() in declared:
            planned.append({"type": kind, "changeType": change["changeType"]})
        else:  # already in the group: count the action, do not say what it is
            others[change["changeType"]] += 1

    return {
        "capturedAt": properties["timestamp"],
        "azureCli": versions["azure-cli"],
        "bicep": re.match(r"\d+\.\d+\.\d+",
                          template["metadata"]["_generator"]["version"])[0],
        "adminSourcePrefix": prefix,
        "validate": {
            "provisioningState": properties["provisioningState"],
            "errorCode": _code(validate.get("error")),
            "mode": properties["mode"],
            "templateHash": properties["templateHash"],
            "resourceTypes": sorted(
                resource_type(r["id"]) for r in properties["validatedResources"]),
        },
        "whatIf": {
            "status": what_if["status"],
            "errorCode": _code(what_if.get("error")),
            "templateResources": sorted(planned, key=lambda c: c["type"]),
            "otherResourcesInGroup": dict(others),
        },
    }


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        documents = []
        for path in sys.argv[1:]:
            with open(path, encoding="utf-8") as handle:
                documents.append(json.load(handle))
        result = sanitize(*documents)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
