"""The committed preflight evidence must carry no identifiers and match the template."""
import ipaddress
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sanitize_preflight  # noqa: E402

EVIDENCE = sorted((ROOT / "evidence").glob("preflight-*.json"))
DEPLOYMENTS = sorted((ROOT / "evidence").glob("deployment-*.json"))
MONITORING = sorted((ROOT / "evidence").glob("monitoring-*.json"))
GUID = re.compile(r"[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}", re.I)


def leaks(text: str) -> list[str]:
    """Everything in text that looks like an identifier or a real address."""
    found = GUID.findall(text)
    found += re.findall(r"[^\s\"]+@[^\s\"]+", text)
    found += re.findall(r"/subscriptions/|resourceGroups/|billingAccounts", text, re.I)
    for token in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", text):
        if not any(ipaddress.ip_address(token) in n for n in sanitize_preflight.TEST_NETS):
            found.append(token)
    for token in re.findall(r"[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*", text):
        try:
            ipaddress.IPv6Address(token)
        except ValueError:
            continue  # a time such as 23:41:12
        found.append(token)
    return found


def template_types() -> list[str]:
    bicep = (ROOT / "infra" / "main.bicep").read_text(encoding="utf-8")
    return sorted(re.findall(r"^resource \w+ '([^@']+)@", bicep, re.M))


class CommittedEvidenceTest(unittest.TestCase):
    def test_no_identifiers_or_real_addresses(self):
        self.assertTrue(EVIDENCE, "no preflight evidence found")
        self.assertTrue(DEPLOYMENTS, "no deployment evidence found")
        self.assertTrue(MONITORING, "no monitoring evidence found")
        for path in EVIDENCE + DEPLOYMENTS + MONITORING:
            self.assertEqual(leaks(path.read_text(encoding="utf-8")), [], path.name)

    def test_resource_types_match_the_template(self):
        for path in EVIDENCE:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["validate"]["resourceTypes"], template_types())
            self.assertEqual(
                [c["type"] for c in data["whatIf"]["templateResources"]], template_types())
        for path in DEPLOYMENTS:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["deployment"]["resourceTypes"], template_types())

    def test_preflight_succeeded_and_planned_only_creates(self):
        for path in EVIDENCE:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["validate"]["provisioningState"], "Succeeded")
            self.assertEqual(data["validate"]["mode"], "Incremental")
            self.assertEqual(data["whatIf"]["status"], "Succeeded")
            self.assertEqual(
                {c["changeType"] for c in data["whatIf"]["templateResources"]}, {"Create"})
            self.assertLessEqual(set(data["whatIf"]["otherResourcesInGroup"]), {"Ignore"})

    def test_leak_check_catches_identifiers(self):
        for bad in ("11111111-2222-3333-4444-555555555555", "someone@example.com",
                    "198.18.0.1", "2001:db8::1", "/subscriptions/abc"):
            self.assertTrue(leaks(f'{{"x": "{bad}"}}'), bad)


class SanitizeTest(unittest.TestCase):
    ID = ("/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/"
          "secret-rg/providers/")

    def raw(self, prefix="203.0.113.10/32"):
        validate = {"error": None, "id": self.ID, "properties": {
            "parameters": {"adminSourcePrefix": {"value": prefix},
                           "keyVaultName": {"value": "secret-vault"}},
            "timestamp": "2000-01-01T00:00:00+00:00", "provisioningState": "Succeeded",
            "mode": "Incremental", "templateHash": "1",
            "validatedResources": [
                {"id": self.ID + "Microsoft.Network/virtualNetworks/secret-vnet"}]}}
        what_if = {"status": "Succeeded", "error": None, "changes": [
            {"changeType": "Create",
             "resourceId": self.ID + "Microsoft.Network/virtualNetworks/secret-vnet"},
            {"changeType": "Ignore",
             "resourceId": self.ID + "Microsoft.Secret/things/secret-thing"}]}
        template = {"metadata": {"_generator": {"version": "1.2.3.4"}},
                    "resources": [{"type": "Microsoft.Network/virtualNetworks"}]}
        return validate, what_if, {"azure-cli": "2.0.0"}, template

    def test_copies_no_identifier_or_name(self):
        text = json.dumps(sanitize_preflight.sanitize(*self.raw()))
        self.assertEqual(leaks(text), [])
        self.assertNotRegex(text, "(?i)secret")

    def test_counts_other_resources_without_naming_them(self):
        result = sanitize_preflight.sanitize(*self.raw())
        self.assertEqual(result["whatIf"]["otherResourcesInGroup"], {"Ignore": 1})

    def test_refuses_an_address_outside_test_net(self):
        with self.assertRaises(ValueError):
            sanitize_preflight.sanitize(*self.raw(prefix="198.18.0.1/32"))


if __name__ == "__main__":
    unittest.main()
