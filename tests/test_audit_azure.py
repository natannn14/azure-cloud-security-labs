"""Unit tests for scripts/audit_azure.py."""

import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "audit_azure.py"
spec = importlib.util.spec_from_file_location("audit_azure", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

EVIDENCE = pathlib.Path(__file__).resolve().parents[1] / "evidence"


class TestAuditAzure(unittest.TestCase):
    def test_sample_files_flag_expected_findings(self):
        findings = audit.audit_files(
            [
                str(EVIDENCE / "sample-role-assignments.json"),
                str(EVIDENCE / "sample-nsgs.json"),
                str(EVIDENCE / "sample-storage.json"),
            ]
        )
        types = {f["type"] for f in findings}
        self.assertIn("broad_rbac_subscription_scope", types)
        self.assertIn("nsg_admin_port_open_to_internet", types)
        self.assertIn("storage_anonymous_blob_access", types)
        self.assertIn("storage_weak_tls", types)
        # HTTPS from * is not an admin port, must not flag as NSG finding.
        self.assertEqual(
            sum(1 for f in findings if f["type"] == "nsg_admin_port_open_to_internet"),
            1,
        )

    def test_hardened_storage_passes(self):
        findings = audit.audit_storage(
            [
                {
                    "name": "stok",
                    "allowBlobPublicAccess": False,
                    "minimumTlsVersion": "TLS1_2",
                    "allowSharedKeyAccess": False,
                    "publicNetworkAccess": "Disabled",
                }
            ]
        )
        self.assertEqual(findings, [])

    def test_reader_at_rg_scope_passes(self):
        findings = audit.audit_role_assignments(
            [
                {
                    "principalName": "lab-readers",
                    "roleDefinitionName": "Reader",
                    "scope": "/subscriptions/x/resourceGroups/rg-lab",
                }
            ]
        )
        self.assertEqual(findings, [])


SUB = "/subscriptions/00000000-0000-0000-0000-000000000000"


def nsg(*rules):
    return [{"name": "nsg-test", "securityRules": list(rules)}]


def rule(**overrides):
    base = {
        "name": "r",
        "access": "Allow",
        "direction": "Inbound",
        "priority": 100,
        "protocol": "Tcp",
        "sourceAddressPrefix": "*",
        "destinationPortRange": "22",
    }
    base.update(overrides)
    return base


def hardened_storage(**overrides):
    base = {
        "name": "stok",
        "allowBlobPublicAccess": False,
        "minimumTlsVersion": "TLS1_2",
        "allowSharedKeyAccess": False,
        "publicNetworkAccess": "Disabled",
    }
    base.update(overrides)
    return base


def types(findings):
    return [f["type"] for f in findings]


class TestNsgBlindSpots(unittest.TestCase):
    """Each test is a way a real misconfiguration used to slip through."""

    def test_port_range_containing_22_is_flagged(self):
        self.assertEqual(len(audit.audit_nsgs(nsg(rule(destinationPortRange="20-30")))), 1)

    def test_all_ports_open_is_flagged_for_both_admin_ports(self):
        findings = audit.audit_nsgs(
            nsg(rule(destinationPortRange="0-65535", sourceAddressPrefix="Internet"))
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("22,3389", findings[0]["detail"])

    def test_port_list_is_parsed(self):
        findings = audit.audit_nsgs(nsg(rule(destinationPortRange=None, destinationPortRanges=["80", "3389"])))
        self.assertEqual(len(findings), 1)

    def test_internet_as_second_source_prefix_is_flagged(self):
        findings = audit.audit_nsgs(
            nsg(rule(sourceAddressPrefix=None, sourceAddressPrefixes=["10.0.0.0/24", "0.0.0.0/0"]))
        )
        self.assertEqual(len(findings), 1)

    def test_ipv6_any_is_flagged(self):
        self.assertEqual(len(audit.audit_nsgs(nsg(rule(sourceAddressPrefix="::/0")))), 1)

    def test_https_and_private_sources_are_not_flagged(self):
        self.assertEqual(audit.audit_nsgs(nsg(rule(destinationPortRange="443"))), [])
        self.assertEqual(audit.audit_nsgs(nsg(rule(sourceAddressPrefix="203.0.113.10/32"))), [])
        self.assertEqual(audit.audit_nsgs(nsg(rule(destinationPortRange="23-80"))), [])

    def test_earlier_deny_for_the_same_port_cancels_the_allow(self):
        deny = rule(access="Deny", priority=90, name="deny-ssh")
        self.assertEqual(audit.audit_nsgs(nsg(deny, rule(priority=100))), [])

    def test_deny_with_a_later_priority_does_not_cancel_the_allow(self):
        deny = rule(access="Deny", priority=200, name="deny-ssh")
        self.assertEqual(len(audit.audit_nsgs(nsg(deny, rule(priority=100)))), 1)

    def test_deny_for_a_different_port_does_not_cancel_the_allow(self):
        deny = rule(access="Deny", priority=90, destinationPortRange="3389")
        self.assertEqual(len(audit.audit_nsgs(nsg(deny, rule(priority=100)))), 1)

    def test_deny_for_a_private_source_does_not_cancel_the_internet_allow(self):
        deny = rule(access="Deny", priority=90, sourceAddressPrefix="10.0.0.0/8")
        self.assertEqual(len(audit.audit_nsgs(nsg(deny, rule(priority=100)))), 1)

    def test_outbound_rules_are_ignored(self):
        self.assertEqual(audit.audit_nsgs(nsg(rule(direction="Outbound"))), [])


class TestStorageDefaults(unittest.TestCase):
    def test_null_shared_key_and_blob_access_are_not_treated_as_safe(self):
        found = types(audit.audit_storage([hardened_storage(allowSharedKeyAccess=None, allowBlobPublicAccess=None)]))
        self.assertIn("storage_shared_key_enabled", found)
        self.assertIn("storage_anonymous_blob_access", found)

    def test_missing_fields_are_reported_as_unverified_not_silently_passed(self):
        findings = audit.audit_storage([{"name": "s", "kind": "StorageV2"}])
        self.assertIn("storage_tls_unverified", types(findings))
        self.assertIn("storage_public_network_unverified", types(findings))

    def test_explicit_safe_values_still_pass(self):
        self.assertEqual(audit.audit_storage([hardened_storage()]), [])


class TestRbacScopes(unittest.TestCase):
    def role(self, name, scope):
        return audit.audit_role_assignments(
            [{"principalName": "p", "roleDefinitionName": name, "scope": scope}]
        )

    def test_owner_at_management_group_is_flagged(self):
        findings = self.role("Owner", "/providers/Microsoft.Management/managementGroups/mg-root")
        self.assertEqual(types(findings), ["broad_rbac_management_group_scope"])

    def test_owner_at_root_scope_is_flagged(self):
        self.assertEqual(len(self.role("Owner", "/")), 1)

    def test_user_access_administrator_is_flagged_and_explained(self):
        findings = self.role("User Access Administrator", SUB)
        self.assertEqual(types(findings), ["broad_rbac_subscription_scope"])
        self.assertIn("grant any role", findings[0]["reason"])

    def test_owner_on_a_resource_group_is_not_flagged(self):
        self.assertEqual(self.role("Owner", SUB + "/resourceGroups/rg-lab"), [])

    def test_contributor_at_subscription_scope_is_still_flagged(self):
        self.assertEqual(len(self.role("Contributor", SUB)), 1)


class TestInputHandling(unittest.TestCase):
    def run_cli(self, payload):
        import contextlib
        import io
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "export.json"
            path.write_text(json.dumps(payload))
            out, err = io.StringIO(), io.StringIO()
            argv = ["audit_azure.py", str(path)]
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                old, audit.sys.argv = audit.sys.argv, argv
                try:
                    code = audit.main()
                finally:
                    audit.sys.argv = old
            return code, out.getvalue(), err.getvalue()

    def test_empty_export_is_an_error_not_no_findings(self):
        code, out, err = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertNotIn("No findings", out)
        self.assertIn("nothing was audited", err)

    def test_unrecognised_items_are_an_error_not_no_findings(self):
        code, out, _ = self.run_cli([{"foo": "bar"}])
        self.assertEqual(code, 2)
        self.assertNotIn("No findings", out)

    def test_partially_recognised_input_warns_but_still_audits(self):
        code, out, err = self.run_cli([hardened_storage(), {"foo": "bar"}])
        self.assertEqual(code, 0)
        self.assertIn("1 item(s) were not recognized", err)
        self.assertIn("No findings", out)


if __name__ == "__main__":
    unittest.main()
