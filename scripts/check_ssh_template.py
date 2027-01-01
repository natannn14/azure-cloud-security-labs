#!/usr/bin/env python3
"""Reject inbound SSH Allow rules exposed to broad sources in compiled ARM JSON.

The scanner is template-only: it does not inspect deployed NSGs or parameter
values supplied at deployment time. Unknown expressions fail closed, except
the exact un-defaulted adminSourcePrefix parameter guarded by validate_params.py.
Usage: check_ssh_template.py <compiled-template.json>
Exit: 0 accepted, 1 findings, 2 unreadable or uninspectable input.
"""
import ipaddress
import json
import re
import sys

from audit_azure import _port_spans
from validate_params import validate_admin_source_prefix

NSG_TYPE = "microsoft.network/networksecuritygroups"
RULE_TYPE = f"{NSG_TYPE}/securityrules"
DEPLOYMENT_TYPE = "microsoft.resources/deployments"
GUARDED_ADMIN_PARAMETER = "[parameters('adminSourcePrefix')]"
OPEN_TAGS = {"*", "internet", "any"}
# The only service tags that stay inside the network. Others, such as AzureCloud,
# include addresses that anyone can rent.
INTERNAL_TAGS = {"virtualnetwork", "azureloadbalancer"}
PORT = re.compile(r"\*|\d+(\s*-\s*\d+)?")


class UnresolvedExpression(ValueError):
    pass


def _get(obj, name, default=None):
    if not isinstance(obj, dict):
        return default
    for key, value in obj.items():
        if str(key).lower() == name.lower():
            return value
    return default


def _has(obj, name):
    return isinstance(obj, dict) and any(str(key).lower() == name.lower() for key in obj)


def _items(resources):
    if isinstance(resources, list):
        return resources
    if isinstance(resources, dict):
        return list(resources.values())
    raise ValueError("resources must be an array or symbolic-name object")


class Resolver:
    def __init__(self, template, allow_guarded_admin=False):
        self.parameters = _get(template, "parameters", {})
        self.variables = _get(template, "variables", {})
        self.allow_guarded_admin = allow_guarded_admin

    def resolve(self, value, stack=(), allow_guarded=False):
        if isinstance(value, list):
            return [
                self.resolve(
                    item,
                    stack,
                    allow_guarded=allow_guarded and item == GUARDED_ADMIN_PARAMETER,
                )
                for item in value
            ]
        if not isinstance(value, str):
            return value
        parameter = re.fullmatch(r"\[\s*parameters\(\s*'([^']+)'\s*\)\s*\]", value, re.I)
        variable = re.fullmatch(r"\[\s*variables\(\s*'([^']+)'\s*\)\s*\]", value, re.I)
        match = parameter or variable
        if match:
            kind = "parameter" if parameter else "variable"
            name = match[1]
            key = (kind, name.lower())
            if key in stack:
                raise UnresolvedExpression(f"cyclic {kind} {name}")
            table = self.parameters if parameter else self.variables
            definition = _get(table, name)
            if parameter and not isinstance(definition, dict):
                raise UnresolvedExpression(f"undeclared parameter {name}")
            if parameter and not _has(definition, "defaultValue"):
                if (
                    allow_guarded
                    and value == GUARDED_ADMIN_PARAMETER
                    and name == "adminSourcePrefix"
                ):
                    return GUARDED_ADMIN_PARAMETER
                raise UnresolvedExpression(f"parameter {name} has no default")
            if parameter:
                value = _get(definition, "defaultValue")
            else:
                if not isinstance(table, dict) or not any(
                    str(existing).lower() == name.lower() for existing in table
                ):
                    raise UnresolvedExpression(f"undefined variable {name}")
                value = _get(table, name)
            return self.resolve(value, stack + (key,))
        if value.startswith("[") or value.endswith("]"):
            raise UnresolvedExpression(f"unsupported ARM expression {value}")
        return value

    def condition(self, value):
        if value is None:
            return True
        try:
            result = self.resolve(value)
        except UnresolvedExpression:
            return None
        if isinstance(result, bool):
            return result
        if isinstance(result, str) and result.lower() in ("true", "false"):
            return result.lower() == "true"
        return None


def _condition(parent, current):
    if parent is False or current is False:
        return False
    if parent is None or current is None:
        return None
    return True


def _networks(sources):
    """Return parsed internet/source networks and source-specific issues."""
    networks, issues = [], []
    for source in sources:
        if not isinstance(source, str):
            issues.append("source prefix is not a string")
            continue
        token = source.strip()
        lowered = token.lower()
        if lowered in OPEN_TAGS:
            networks.extend(
                (ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0"))
            )
            issues.append(f"internet-wide source {token!r}")
            continue
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            if lowered not in INTERNAL_TAGS:
                issues.append(f"source {token!r} is not an address or an internal tag")
            continue
        networks.append(network)
        if validate_admin_source_prefix(token):
            issues.append(f"source {token!r} is broader than /{24 if network.version == 4 else 48}")
    return networks, issues


def _covers_family(networks, version):
    candidates = sorted(
        (int(net.network_address), int(net.broadcast_address))
        for net in networks
        if net.version == version
    )
    if not candidates:
        return False
    first, last = (0, (1 << 32) - 1) if version == 4 else (0, (1 << 128) - 1)
    covered = first - 1
    for start, end in candidates:
        if start > covered + 1:
            return False
        covered = max(covered, end)
        if covered >= last:
            return True
    return False


def _rule_properties(rule):
    properties = _get(rule, "properties")
    return properties if isinstance(properties, dict) else None


def _resolve_field(resolver, properties, name, default=None):
    value = _get(properties, name, default)
    return resolver.resolve(value)


def _rule_finding(nsg_name, rule_name, reason):
    return (
        f"NSG {nsg_name}/{rule_name}: inbound Allow may expose SSH on TCP/22; "
        f"{reason}"
    )


def _inspect_rule(rule, resolver, nsg_name, rule_name, condition, findings):
    if condition is False:
        return None
    if condition is None:
        findings.append(_rule_finding(nsg_name, rule_name, "resource condition is unresolved"))
        return None
    properties = _rule_properties(rule)
    if properties is None:
        findings.append(_rule_finding(nsg_name, rule_name, "rule properties are unresolved"))
        return None
    if _has(properties, "copy"):
        findings.append(_rule_finding(nsg_name, rule_name, "properties built by a loop cannot be inspected"))
        return None
    try:
        direction = _resolve_field(resolver, properties, "direction")
        access = _resolve_field(resolver, properties, "access")
        direction = str(direction).lower()
        if direction == "outbound":
            return None
        if direction != "inbound":
            raise UnresolvedExpression("direction is unresolved or unknown")
        access = str(access).lower()
        if access == "deny":
            return None
        if access != "allow":
            raise UnresolvedExpression("access is unresolved or unknown")

        protocol = _resolve_field(resolver, properties, "protocol")
        if not isinstance(protocol, str) or protocol.startswith("["):
            raise UnresolvedExpression("protocol is unresolved")
        protocol = protocol.lower()
        if protocol not in ("tcp", "*"):
            if protocol in ("udp", "icmp", "esp", "ah"):
                return None
            raise UnresolvedExpression("protocol is unknown")

        ports = {}
        for singular, plural in (
            ("destinationPortRange", "destinationPortRanges"),
        ):
            for name in (singular, plural):
                if _has(properties, name):
                    ports[name] = resolver.resolve(_get(properties, name))
        if not ports:
            raise UnresolvedExpression("destination port is missing")
        tokens = [
            part.strip()
            for value in ports.values() if value is not None
            for item in (value if isinstance(value, list) else [value])
            for part in str(item).split(",")
        ]
        if not tokens or any(not PORT.fullmatch(token) for token in tokens):
            raise UnresolvedExpression("destination port is missing or not understood")
        spans = _port_spans(ports)
        if not any(low <= 22 <= high for low, high in spans):
            if any(
                isinstance(value, str) and value.startswith("[")
                for value in ports.values()
            ):
                raise UnresolvedExpression("destination port is unresolved")
            return None

        source_fields = []
        for singular, plural in (
            ("sourceAddressPrefix", "sourceAddressPrefixes"),
        ):
            for name in (singular, plural):
                if _has(properties, name):
                    value = resolver.resolve(
                        _get(properties, name),
                        allow_guarded=(
                            resolver.allow_guarded_admin
                            and _get(properties, name) == GUARDED_ADMIN_PARAMETER
                        ),
                    )
                    source_fields.extend(value if isinstance(value, list) else [value])
        source_fields = [value for value in source_fields if value not in (None, "")]
        if not source_fields:
            source_fields = ["*"]
        if any(value == GUARDED_ADMIN_PARAMETER for value in source_fields):
            source_fields = [
                value for value in source_fields if value != GUARDED_ADMIN_PARAMETER
            ]
            if not source_fields:
                return None
        networks, issues = _networks(source_fields)
        if any(
            isinstance(value, str) and value.startswith("[")
            for value in source_fields
        ):
            raise UnresolvedExpression("source address is unresolved")
        return {
            "nsg": nsg_name,
            "rule": rule_name,
            "networks": networks,
            "issues": issues,
        }
    except UnresolvedExpression as exc:
        findings.append(_rule_finding(nsg_name, rule_name, str(exc)))
        return None


def check(template):
    """Return (NSG count, findings, input errors) for an ARM template object."""
    if not isinstance(template, dict):
        return 0, [], ["template root must be an object"]
    findings, input_errors, candidates = [], [], {}

    def inspect(template_obj, inherited=True, allow_guarded_admin=False):
        resolver = Resolver(template_obj, allow_guarded_admin)
        try:
            resources = _items(_get(template_obj, "resources", []))
        except ValueError as exc:
            input_errors.append(str(exc))
            return 0
        count = 0

        def visit(resource, parent_condition=True, parent_kind=""):
            nonlocal count
            if not isinstance(resource, dict):
                input_errors.append("resource entry must be an object")
                return
            kind = str(_get(resource, "type", "")).lower()
            if parent_kind and not kind.startswith("microsoft."):
                kind = f"{parent_kind}/{kind}"  # a nested child names only its own segment
            name = str(_get(resource, "name", "unnamed"))
            condition = _condition(parent_condition, resolver.condition(_get(resource, "condition")))
            if kind == NSG_TYPE:
                count += 1
                if condition is None:
                    findings.append(_rule_finding(name, "unknown-rule", "NSG condition is unresolved"))
                properties = _get(resource, "properties")
                if condition is not False and condition is not None:
                    if not isinstance(properties, dict):
                        findings.append(_rule_finding(name, "unknown-rule", "NSG properties are unresolved"))
                    else:
                        if _has(properties, "copy"):
                            # Bicep compiles `securityRules: [for ...]` to this, with no
                            # securityRules key: without this check the rules are invisible.
                            findings.append(_rule_finding(
                                name, "unknown-rule", "rules built by a loop cannot be inspected"))
                        rules = _get(properties, "securityRules", [])
                        if isinstance(rules, list):
                            for index, rule in enumerate(rules):
                                rule_name = str(_get(rule, "name", f"rule-{index}"))
                                candidate = _inspect_rule(
                                    rule, resolver, name, rule_name, condition, findings
                                )
                                if candidate:
                                    candidates.setdefault(name, []).append(candidate)
                        elif rules:
                            findings.append(_rule_finding(name, "unknown-rule", "securityRules are unresolved"))
            elif kind == RULE_TYPE:
                count += 1
                candidate = _inspect_rule(
                    resource, resolver, "standalone", name, condition, findings
                )
                if candidate:
                    candidates.setdefault("standalone", []).append(candidate)
            elif kind == DEPLOYMENT_TYPE:
                properties = _get(resource, "properties", {})
                nested_templates = _get(properties, "template") if isinstance(properties, dict) else None
                if _get(properties, "templateLink") is not None:
                    findings.append(
                        f"deployment {name}: linked template cannot be inspected for inbound SSH"
                    )
                elif isinstance(nested_templates, dict):
                    count += inspect(nested_templates, condition)
                elif condition is not False:
                    findings.append(
                        f"deployment {name}: nested template cannot be inspected for inbound SSH"
                    )

            child_resources = _get(resource, "resources", [])
            if child_resources:
                try:
                    for child in _items(child_resources):
                        visit(child, condition, kind)
                except ValueError as exc:
                    input_errors.append(f"{name}: {exc}")

        for resource in resources:
            visit(resource, inherited)
        return count

    nsg_count = inspect(template, allow_guarded_admin=True)
    for nsg_name, rules in candidates.items():
        all_networks = [network for rule in rules for network in rule["networks"]]
        covered = [
            version for version in (4, 6) if _covers_family(all_networks, version)
        ]
        for rule in rules:
            reasons = list(rule["issues"])
            for version in covered:
                reason = f"sources together cover the IPv{version} internet"
                if reason not in reasons:
                    reasons.append(reason)
            if reasons:
                findings.append(
                    _rule_finding(
                        rule["nsg"],
                        rule["rule"],
                        "; ".join(reasons),
                    )
                )
    return nsg_count, findings, input_errors


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    try:
        with open(path, encoding="utf-8-sig") as handle:
            template = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read template: {exc}")
        return 2
    try:
        nsg_count, findings, input_errors = check(template)
    except (TypeError, ValueError, AttributeError) as exc:
        print(f"ERROR: cannot inspect template: {exc}")
        return 2
    for error in input_errors:
        print(f"ERROR: {error}")
    if input_errors:
        return 2
    if not nsg_count:
        print("ERROR: no NSG or NSG security rule found, nothing was checked")
        return 2
    for finding in findings:
        print(f"REJECTED: {finding}")
    if findings:
        return 1
    print(f"OK: {nsg_count} NSG/security rule resource(s) checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
