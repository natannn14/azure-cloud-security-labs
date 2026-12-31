import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_purge_protection import CONDITIONAL, check, main

MISSING = object()


def vault(value=MISSING):
    properties = {} if value is MISSING else {"enablePurgeProtection": value}
    return {"type": "Microsoft.KeyVault/vaults", "name": "kv", "properties": properties}


def nested(*resources):
    return {
        "type": "Microsoft.Resources/deployments",
        "properties": {"template": {"resources": list(resources)}},
    }


def run_main(text):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "template.json"
        path.write_text(text, encoding="utf-8")
        with mock.patch.object(sys, "argv", ["check", str(path)]):
            with contextlib.redirect_stdout(io.StringIO()):
                return main()


class TestCheckPurgeProtection(unittest.TestCase):
    def assertRejected(self, *resources):
        self.assertTrue(check({"resources": list(resources)})[1])

    def test_accepted_values(self):
        for value in (MISSING, True, CONDITIONAL):
            with self.subTest(value=value):
                self.assertEqual(check({"resources": [vault(value)]}), (1, []))

    def test_rejected_values(self):
        for value in (
            False,
            None,
            1,
            "true",
            "[parameters('enablePurgeProtection')]",
            "[if(parameters('enablePurgeProtection'), true(), false())]",
            "[variables('purge')]",
        ):
            with self.subTest(value=value):
                self.assertRejected(vault(value))

    def test_every_vault_is_checked(self):
        self.assertRejected(vault(True), vault(False))

    def test_resources_as_symbolic_name_object(self):
        self.assertEqual(check({"resources": {"kv": vault(True)}}), (1, []))
        self.assertTrue(check({"resources": {"kv": vault(False)}})[1])

    def test_child_and_nested_deployment_resources(self):
        self.assertRejected({"type": "Example/parent", "resources": [vault(False)]})
        self.assertRejected(nested(nested(vault(False))))

    def test_case_does_not_hide_a_vault(self):
        self.assertRejected(
            {"type": "microsoft.keyvault/VAULTS", "Properties": {"EnablePurgeProtection": False}}
        )

    def test_uninspectable_content_rejected(self):
        self.assertRejected({**vault(), "properties": "[variables('props')]"})
        self.assertRejected(
            {"type": "Microsoft.Resources/deployments", "properties": {"templateLink": {}}}
        )

    def test_exit_codes(self):
        self.assertEqual(run_main(json.dumps({"resources": [vault()]})), 0)
        self.assertEqual(run_main(json.dumps({"resources": [vault(False)]})), 1)
        self.assertEqual(run_main(json.dumps({"resources": []})), 2)
        existing = {**vault(), "existing": True}
        self.assertEqual(run_main(json.dumps({"resources": [existing]})), 2)
        self.assertEqual(run_main("not json"), 2)
        self.assertEqual(run_main("[]"), 2)


if __name__ == "__main__":
    unittest.main()
