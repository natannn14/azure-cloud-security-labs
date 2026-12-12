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


if __name__ == "__main__":
    unittest.main()
