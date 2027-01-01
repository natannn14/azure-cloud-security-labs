import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_data_services_template import check, main

STORAGE = {
    "allowBlobPublicAccess": False,
    "allowSharedKeyAccess": False,
    "minimumTlsVersion": "TLS1_2",
    "supportsHttpsTrafficOnly": True,
    "publicNetworkAccess": "Disabled",
    "networkAcls": {"defaultAction": "Deny"},
}
VAULT = {
    "enableRbacAuthorization": True,
    "enableSoftDelete": True,
    "publicNetworkAccess": "Disabled",
    "networkAcls": {"defaultAction": "Deny"},
}
INSECURE = {
    "allowBlobPublicAccess": True,
    "allowSharedKeyAccess": True,
    "minimumTlsVersion": "TLS1_0",
    "supportsHttpsTrafficOnly": False,
    "enableRbacAuthorization": False,
    "enableSoftDelete": False,
    "publicNetworkAccess": "Enabled",
    "networkAcls": {"defaultAction": "Allow"},
}


def storage(properties=None, **extra):
    return {
        "type": "Microsoft.Storage/storageAccounts",
        "name": "stlab",
        "properties": copy.deepcopy(STORAGE) if properties is None else properties,
        **extra,
    }


def vault(properties=None, **extra):
    return {
        "type": "Microsoft.KeyVault/vaults",
        "name": "kvlab",
        "properties": copy.deepcopy(VAULT) if properties is None else properties,
        **extra,
    }


def deployment(*resources, **properties):
    return {
        "type": "Microsoft.Resources/deployments",
        "name": "nested",
        "properties": properties or {"template": {"resources": list(resources)}},
    }


def broken():
    return storage({**STORAGE, "allowBlobPublicAccess": True})


class TestCheck(unittest.TestCase):
    def findings(self, *resources):
        checked, findings, errors = check({"resources": list(resources)})
        self.assertEqual(errors, [])
        return findings

    def assertOne(self, resource, setting):
        findings = self.findings(resource)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(setting, findings[0])

    def test_secure_resources_pass(self):
        checked, findings, errors = check({"resources": [
            storage(), vault(), storage({**STORAGE, "minimumTlsVersion": "TLS1_3"})]})
        self.assertEqual((len(checked), findings, errors), (3, [], []))

    def test_each_setting_insecure_missing_or_not_a_literal(self):
        bad_values = (None, "[parameters('p')]", "[variables('v')]", "false", "true", 0, 1, [], {})
        for build, secure in ((storage, STORAGE), (vault, VAULT)):
            for name in secure:
                path = "networkAcls.defaultAction" if name == "networkAcls" else name
                with self.subTest(setting=path, case="insecure"):
                    self.assertOne(build({**secure, name: INSECURE[name]}), path)
                with self.subTest(setting=path, case="missing"):
                    less = {k: v for k, v in secure.items() if k != name}
                    self.assertOne(build(less), f"{path} is not set")
                for bad in bad_values:
                    value = {"defaultAction": bad} if name == "networkAcls" else bad
                    with self.subTest(setting=path, value=bad):
                        self.assertOne(build({**secure, name: value}), path)

    def test_network_acls_expression_and_loops_are_rejected(self):
        self.assertOne(vault({**VAULT, "networkAcls": "[parameters('acls')]"}), "networkAcls")
        looped = {"copy": [{"name": "networkAcls", "input": {}}]}
        self.assertEqual(len(self.findings(storage({**STORAGE, **looped}))), len(STORAGE))
        acls = {"defaultAction": "Deny", "copy": []}
        self.assertOne(vault({**VAULT, "networkAcls": acls}), "loop")

    def test_unreadable_properties_are_rejected(self):
        for properties in ("[parameters('props')]", [], 1):
            with self.subTest(properties=properties):
                self.assertOne(storage(properties), "properties cannot be read")
        bare = {"type": "Microsoft.KeyVault/vaults", "name": "kv"}
        self.assertOne(bare, "properties cannot be read")

    def test_types_and_keys_ignore_case(self):
        resource = broken()
        resource["type"] = "MICROSOFT.STORAGE/STORAGEACCOUNTS"
        self.assertOne(resource, "allowBlobPublicAccess")
        twice = {**STORAGE, "AllowBlobPublicAccess": True}
        self.assertOne(storage(twice), "more than once")

    def test_unreadable_type_is_rejected(self):
        for kind in ("[variables('kind')]", None, 1):
            with self.subTest(kind=kind):
                self.assertOne({**broken(), "type": kind}, "type cannot be read")

    def test_condition_does_not_excuse_a_resource(self):
        self.assertOne({**broken(), "condition": False}, "allowBlobPublicAccess")

    def test_nested_deployments(self):
        self.assertOne(deployment(broken()), "allowBlobPublicAccess")
        self.assertOne(deployment(deployment(broken())), "allowBlobPublicAccess")
        for properties in (
            {"templateLink": {"uri": "https://example.com/t.json"}},
            {"template": "[variables('t')]"},
            {"mode": "Incremental"},
        ):
            with self.subTest(properties=properties):
                self.assertOne(deployment(**properties), "cannot be inspected")

    def test_object_shaped_resources_at_every_level(self):
        nested = deployment(template={"languageVersion": "2.0", "resources": {"st": broken()}})
        for resource in (broken(), nested):
            checked, findings, errors = check(
                {"languageVersion": "2.0", "resources": {"a": resource}})
            self.assertEqual((len(checked), errors, len(findings)), (1, [], 1))

    def test_child_resources(self):
        parent = {"type": "Microsoft.Resources/other", "name": "p", "resources": [broken()]}
        self.assertOne(parent, "allowBlobPublicAccess")
        parent = {"type": "Microsoft.KeyVault", "name": "p", "resources": [
            {**vault({}), "type": "vaults"}]}
        self.assertEqual(len(self.findings(parent)), len(VAULT))
        child = storage(resources={"c": broken()})
        self.assertOne(child, "allowBlobPublicAccess")

    def test_existing_is_skipped_only_when_literally_true(self):
        self.assertEqual(check({"languageVersion": "2.0", "resources": [vault({}, existing=True)]}), ([], [], []))
        self.assertTrue(self.findings(vault({}, existing=True)))  # no languageVersion 2.0
        for flag in ("true", 1, False, "[variables('e')]"):
            with self.subTest(flag=flag):
                self.assertTrue(self.findings(vault({}, existing=flag)))

    def test_resources_that_hide_their_effect_are_rejected(self):
        for kind in ("Resources/deploymentScripts", "Resources/deploymentStacks",
                     "Resources/templateSpecs/versions", "Solutions/applicationDefinitions"):
            with self.subTest(kind=kind):
                hidden = {"type": f"Microsoft.{kind}", "name": "x", "properties": {}}
                self.assertEqual(len(self.findings(storage(), vault(), hidden)), 1)

    def test_vault_create_mode(self):
        self.assertEqual(self.findings(vault({**VAULT, "createMode": "default"})), [])
        for mode in ("recover", "[parameters('mode')]"):
            self.assertEqual(len(self.findings(vault({**VAULT, "createMode": mode}))), 1)

    def test_workspace(self):
        good = {"publicNetworkAccessForIngestion": "Disabled",
                "features": {"disableLocalAuth": True}}
        def workspace(**changes):
            return {"type": "Microsoft.OperationalInsights/workspaces", "name": "log",
                    "properties": {**good, **changes}}
        self.assertEqual(self.findings(workspace()), [])
        self.assertTrue(self.findings(workspace(publicNetworkAccessForIngestion="Enabled")))
        self.assertTrue(self.findings(workspace(features={"disableLocalAuth": False})))
        self.assertTrue(self.findings(workspace(features={})))

    def test_malformed_shapes_are_input_errors(self):
        for template in ([], "x", {"resources": 1}, {"resources": ["x"]},
                         {"resources": [storage(resources="x")]}):
            with self.subTest(template=template):
                self.assertTrue(check(template)[2])


class TestRequiredKinds(unittest.TestCase):
    def run_with(self, resources, *kinds):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "template.json"
            path.write_text(json.dumps({"resources": resources}), encoding="utf-8")
            with mock.patch.object(sys, "argv", ["check", str(path), *kinds]):
                with contextlib.redirect_stdout(io.StringIO()):
                    return main()

    def test_removed_resource_is_not_accepted(self):
        self.assertEqual(self.run_with([storage(), vault()], "storage", "vault"), 0)
        self.assertEqual(self.run_with([storage()], "storage", "vault"), 2)
        self.assertEqual(self.run_with([vault()], "storage", "vault"), 2)
        self.assertEqual(self.run_with([vault()], "typo"), 2)


class TestCli(unittest.TestCase):
    def run_cli(self, content):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "t.json"
            path.write_text(content, encoding="utf-8")
            return self.run_args(str(path))

    def run_args(self, *args):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["check", *args]), contextlib.redirect_stdout(out):
            status = main()
        return status, out.getvalue()

    def test_exit_0(self):
        status, out = self.run_cli(json.dumps({"resources": [storage(), vault()]}))
        self.assertEqual(status, 0, out)

    def test_exit_1_prints_one_line_per_finding(self):
        insecure = {**STORAGE, "allowBlobPublicAccess": True, "minimumTlsVersion": "TLS1_0"}
        status, out = self.run_cli(json.dumps({"resources": [storage(insecure), vault()]}))
        self.assertEqual(status, 1)
        self.assertEqual(len(out.splitlines()), 2)
        self.assertTrue(all(line.startswith("REJECTED: ") for line in out.splitlines()))

    def test_exit_2(self):
        duplicate = json.dumps({"resources": [storage()]}).replace(
            '"allowBlobPublicAccess": false',
            '"allowBlobPublicAccess": true, "allowBlobPublicAccess": false')
        for content in ("not json", "[]", "{}", '{"resources": []}', duplicate,
                        "[" * 100000,
                        json.dumps({"languageVersion": "2.0", "resources": [vault({}, existing=True)]}),
                        json.dumps({"resources": [storage(), "x"]})):
            with self.subTest(content=content[:80]):
                self.assertEqual(self.run_cli(content)[0], 2)
        self.assertEqual(self.run_args("/nonexistent/t.json")[0], 2)
        self.assertEqual(self.run_args()[0], 2)


if __name__ == "__main__":
    unittest.main()
