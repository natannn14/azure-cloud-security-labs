import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_ssh_template import check, main


def rule(**overrides):
    properties = {
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": "203.0.113.10/32",
        "destinationPortRange": "22",
    }
    properties.update(overrides)
    return {"name": "ssh", "properties": properties}


def nsg(*rules, **overrides):
    resource = {
        "type": "Microsoft.Network/networkSecurityGroups",
        "name": "lab-nsg",
        "properties": {"securityRules": list(rules)},
    }
    resource.update(overrides)
    return resource


def template(*resources, **overrides):
    result = {"resources": list(resources)}
    result.update(overrides)
    return result


class TestCheckSshTemplate(unittest.TestCase):
    def findings(self, *resources, **overrides):
        count, findings, errors = check(template(*resources, **overrides))
        self.assertGreater(count, 0)
        self.assertEqual(errors, [])
        return findings

    def test_private_source_and_non_ssh_rules_pass(self):
        for safe_rule in (
            rule(sourceAddressPrefix="203.0.113.10/32"),
            rule(sourceAddressPrefix="203.0.113.0/24"),
            rule(destinationPortRange="443"),
            rule(protocol="Udp"),
            rule(direction="Outbound"),
            rule(access="Deny", sourceAddressPrefix="*"),
        ):
            with self.subTest(rule=safe_rule):
                self.assertEqual(self.findings(nsg(safe_rule)), [])

    def test_open_sources_and_broad_cidrs_are_rejected(self):
        for source in (
            "*",
            "Internet",
            "internet",
            "Any",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/8",
            "2001:db8::/23",
        ):
            with self.subTest(source=source):
                findings = self.findings(nsg(rule(sourceAddressPrefix=source)))
                self.assertTrue(findings)

    def test_source_address_prefixes_and_destination_port_ranges(self):
        findings = self.findings(
            nsg(
                rule(
                    sourceAddressPrefix=None,
                    sourceAddressPrefixes=["203.0.113.0/24", "Internet"],
                    destinationPortRange=None,
                    destinationPortRanges=["80", "20-30"],
                )
            )
        )
        self.assertIn("internet-wide source 'Internet'", findings[0])

    def test_rules_or_sources_built_by_a_loop_are_rejected(self):
        looped = nsg()
        looped["properties"] = {"copy": [{"name": "securityRules", "input": rule()}]}
        self.assertIn("loop", self.findings(looped)[0])
        sources = [{"name": "sourceAddressPrefixes", "input": "0.0.0.0/0"}]
        self.assertIn("loop", self.findings(nsg(rule(copy=sources)))[0])

    def test_unknown_sources_and_ports_are_rejected(self):
        for source in ("AzureCloud", "0.0.0.0-255.255.255.255", "2000::/24", "2001:db8::/47"):
            with self.subTest(source=source):
                self.assertTrue(self.findings(nsg(rule(sourceAddressPrefix=source))))
        for port in ("ssh", "20:30", None):
            with self.subTest(port=port):
                self.assertTrue(self.findings(nsg(rule(destinationPortRange=port))))
        for source in ("VirtualNetwork", "AzureLoadBalancer", "2001:db8::/48"):
            with self.subTest(source=source):
                self.assertEqual(self.findings(nsg(rule(sourceAddressPrefix=source))), [])

    def test_child_rule_with_a_relative_type_is_checked(self):
        child = {**rule(sourceAddressPrefix="*"), "type": "securityRules"}
        self.assertTrue(self.findings(nsg(resources=[child])))

    def test_wildcard_protocol_and_all_supported_ssh_port_forms(self):
        for protocol, ports in (
            ("*", "22"),
            ("Tcp", "20-30"),
            ("Tcp", "*"),
            ("Tcp", None),
        ):
            overrides = {"protocol": protocol}
            overrides["sourceAddressPrefix"] = "*"
            if ports is None:
                overrides.update(
                    destinationPortRange=None, destinationPortRanges=["22", "443"]
                )
            else:
                overrides["destinationPortRange"] = ports
            with self.subTest(protocol=protocol, ports=ports):
                self.assertTrue(self.findings(nsg(rule(**overrides))))

    def test_one_rule_prefixes_cover_the_ipv4_internet(self):
        findings = self.findings(
            nsg(
                rule(
                    sourceAddressPrefix=None,
                    sourceAddressPrefixes=["0.0.0.0/1", "128.0.0.0/1"],
                )
            )
        )
        self.assertIn("sources together cover the IPv4 internet", findings[0])

    def test_sources_across_rules_cover_the_ipv4_internet(self):
        findings = self.findings(
            nsg(
                rule(sourceAddressPrefix="0.0.0.0/1"),
                rule(name="ssh-other-half", sourceAddressPrefix="128.0.0.0/1"),
            )
        )
        self.assertTrue(
            all("sources together cover the IPv4 internet" in finding for finding in findings)
        )

    def test_standalone_child_resources_and_symbolic_resource_dictionary(self):
        standalone = {
            "type": "Microsoft.Network/networkSecurityGroups/securityRules",
            "name": "standalone-ssh",
            "properties": rule(sourceAddressPrefix="*").get("properties"),
        }
        child_nsg = {
            "type": "Microsoft.Network/networkSecurityGroups",
            "name": "parent",
            "properties": {"securityRules": []},
            "resources": [
                {
                    **standalone,
                    "name": "nested-standalone",
                }
            ],
        }
        resources = {
            "parent": child_nsg,
            "inline": nsg(rule(sourceAddressPrefix="*")),
            "standalone": standalone,
        }
        count, findings, errors = check({"resources": resources})
        self.assertEqual(count, 4)
        self.assertEqual(len(findings), 3)
        self.assertEqual(errors, [])

    def test_nested_deployments_and_nested_child_resources(self):
        nested_template = template(nsg(rule(sourceAddressPrefix="*")))
        deployment = {
            "type": "Microsoft.Resources/deployments",
            "name": "nested",
            "properties": {"template": nested_template},
        }
        count, findings, errors = check(template(deployment))
        self.assertEqual(count, 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(errors, [])

    def test_false_conditional_resource_is_not_flagged(self):
        self.assertEqual(
            self.findings(nsg(rule(sourceAddressPrefix="*"), condition=False)), []
        )

    def test_unresolved_conditional_resource_fails_closed(self):
        findings = self.findings(nsg(rule(), condition="[parameters('deployNsg')]"))
        self.assertIn("condition is unresolved", findings[0])

    def test_only_exact_un_defaulted_admin_parameter_is_exempt(self):
        guarded = rule(sourceAddressPrefix="[parameters('adminSourcePrefix')]")
        self.assertEqual(
            self.findings(
                nsg(guarded),
                parameters={"adminSourcePrefix": {"type": "string"}},
            ),
            [],
        )
        for parameters in (
            {"adminSourcePrefix": {"type": "string", "defaultValue": "*"}},
            {"adminSourcePrefix": {"type": "string", "defaultValue": "10.0.0.0/8"}},
        ):
            with self.subTest(parameters=parameters):
                findings = self.findings(nsg(guarded), parameters=parameters)
                self.assertTrue(findings)

    def test_guard_exception_does_not_apply_through_a_variable_alias(self):
        findings = self.findings(
            nsg(rule(sourceAddressPrefix="[variables('source')]")),
            parameters={"adminSourcePrefix": {"type": "string"}},
            variables={"source": "[parameters('adminSourcePrefix')]"},
        )
        self.assertIn("has no default", findings[0])
        nested = {
            "type": "Microsoft.Resources/deployments",
            "name": "nested",
            "properties": {
                "template": template(
                    nsg(rule(sourceAddressPrefix="[parameters('adminSourcePrefix')]")),
                    parameters={"adminSourcePrefix": {"type": "string"}},
                )
            },
        }
        count, findings, errors = check(template(nested))
        self.assertEqual(count, 1)
        self.assertEqual(errors, [])
        self.assertIn("has no default", findings[0])

    def test_parameter_and_variable_defaults_are_resolved(self):
        parameter_rule = rule(sourceAddressPrefix="[parameters('source')]")
        variable_rule = rule(sourceAddressPrefix="[variables('source')]")
        safe = template(
            nsg(parameter_rule, variable_rule),
            parameters={"source": {"type": "string", "defaultValue": "203.0.113.1/32"}},
            variables={"source": "203.0.113.2/32"},
        )
        self.assertEqual(check(safe), (1, [], []))
        unsafe = dict(safe)
        unsafe["parameters"] = {
            "source": {"type": "string", "defaultValue": "0.0.0.0/0"}
        }
        self.assertTrue(check(unsafe)[1])

    def test_other_unresolved_expressions_fail_closed(self):
        unresolved = rule(sourceAddressPrefix="[variables('notDefined')]")
        findings = self.findings(nsg(unresolved))
        self.assertIn("undefined variable", findings[0])
        parameter = rule(sourceAddressPrefix="[parameters('notAdminPrefix')]")
        findings = self.findings(
            nsg(parameter),
            parameters={"notAdminPrefix": {"type": "string"}},
        )
        self.assertIn("has no default", findings[0])

    def run_main(self, content, path_exists=True):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "template.json"
            if path_exists:
                path.write_text(content, encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "argv", ["check_ssh_template.py", str(path)]):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = main()
            return code, out.getvalue(), err.getvalue()

    def test_input_errors_are_distinct_from_findings(self):
        code, out, _ = self.run_main(json.dumps(template(nsg(rule(sourceAddressPrefix="*")))))
        self.assertEqual(code, 1)
        self.assertIn("REJECTED:", out)
        self.assertNotIn("ERROR:", out)
        self.assertEqual(self.run_main("not json")[0], 2)
        self.assertEqual(self.run_main("", path_exists=False)[0], 2)
        self.assertEqual(self.run_main(json.dumps(template()))[0], 2)


if __name__ == "__main__":
    unittest.main()
