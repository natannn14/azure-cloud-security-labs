import json
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = ROOT / "docs" / "deploy-audit-teardown-runbook.md"


def assert_safe_runbook(text):
    blocks = re.findall(r"```bash\n(.*?)\n```", text, re.DOTALL)
    commands = re.sub(r"\\\s*\n", " ", "\n".join(blocks))
    if re.search(r"\baz\s+group\s+create\b", commands, re.IGNORECASE):
        raise AssertionError("runbook must not create a resource group")
    if re.search(r"(?i)--mode\s+complete\b", text):
        raise AssertionError("runbook must not use complete deployment mode")

    deletes = re.findall(r"\baz\s+group\s+delete\b[^;\n]*", commands, re.IGNORECASE)
    if not deletes:
        raise AssertionError("runbook must include the gated teardown command")
    for line in deletes:
        words = shlex.split(line)
        if words[:3] != ["az", "group", "delete"]:
            raise AssertionError("unrecognized group-delete command")
        if "--name" not in words or words[words.index("--name") + 1] != "rg-lab-security":
            raise AssertionError("group-delete target must be exactly rg-lab-security")
        if "--no-wait" in words:
            raise AssertionError("group deletion must wait for completion")

    create = re.search(r"(?im)^\s*(?:if\s+)?az\s+deployment\s+group\s+create\b", text)
    ok2 = text.find("<!-- OK 2: CREATE -->")
    ok3 = text.find("<!-- OK 3: DELETE -->")
    if create is None or ok2 < 0 or not ok2 < create.start():
        raise AssertionError("deployment create must follow the OK 2 marker")
    delete = re.search(r"(?im)^\s*az\s+group\s+delete\b", text)
    if ok3 < 0 or delete is None or not ok3 < delete.start():
        raise AssertionError("group delete must follow the OK 3 marker")
    exists_after = text.find('GROUP_EXISTS="$(az group exists --name rg-lab-security)"', delete.start())
    other_list_after = text.find(
        'az resource list --resource-group "$OTHER_GROUP" -o json > "$RAW/other-after.json"',
        delete.start(),
    )
    if exists_after < delete.start() or other_list_after < exists_after:
        raise AssertionError("post-delete checks must confirm absence and compare the other group")
    if re.search(r"(?im)^\s*\d+\.\s+[^.\n]*\bupgrade\b", text):
        raise AssertionError("runbook must not prescribe an upgrade step")


class DeployAuditTeardownRunbookTest(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding="utf-8")

    def test_runbook_has_safe_targets_and_gate_order(self):
        assert_safe_runbook(self.text)

    def test_rejects_complete_deployment_mode(self):
        adultered = self.text + "\n```bash\naz deployment group create --mode Complete\n```\n"
        with self.assertRaisesRegex(AssertionError, "complete deployment mode"):
            assert_safe_runbook(adultered)

    def test_rejects_other_group_delete_target(self):
        adultered = self.text.replace(
            "az group delete --name rg-lab-security --yes",
            "az group delete --name unrelated-group --yes",
        )
        with self.assertRaisesRegex(AssertionError, "exactly rg-lab-security"):
            assert_safe_runbook(adultered)

    def test_rejects_asynchronous_group_delete(self):
        adultered = self.text.replace(
            "az group delete --name rg-lab-security --yes",
            "az group delete --name rg-lab-security --yes --no-wait",
        )
        with self.assertRaisesRegex(AssertionError, "wait for completion"):
            assert_safe_runbook(adultered)

    def test_rejects_resource_group_creation(self):
        adultered = self.text + "\n```bash\naz group create --name rg-lab-security\n```\n"
        with self.assertRaisesRegex(AssertionError, "must not create"):
            assert_safe_runbook(adultered)

    def test_rejects_create_before_ok2(self):
        adultered = self.text.replace(
            "<!-- OK 2: CREATE -->",
            "```bash\naz deployment group create --name wrong\n```\n<!-- OK 2: CREATE -->",
        )
        with self.assertRaisesRegex(AssertionError, "follow the OK 2"):
            assert_safe_runbook(adultered)

    def test_rejects_delete_before_ok3(self):
        adultered = self.text.replace(
            "<!-- OK 3: DELETE -->",
            "```bash\naz group delete --name rg-lab-security --yes\n```\n<!-- OK 3: DELETE -->",
        )
        with self.assertRaisesRegex(AssertionError, "follow the OK 3"):
            assert_safe_runbook(adultered)

    def test_rejects_upgrade_as_a_step(self):
        adultered = self.text.replace(
            "## Plan B — credit expires before OK 3",
            "1. Upgrade the subscription.\n\n## Plan B — credit expires before OK 3",
        )
        with self.assertRaisesRegex(AssertionError, "upgrade step"):
            assert_safe_runbook(adultered)


class TeardownPrecheckTest(unittest.TestCase):
    """Runs the precheck code extracted from the runbook, with synthetic data."""

    def setUp(self):
        self.text = RUNBOOK.read_text(encoding="utf-8")
        scripts = re.findall(r"<<'PY'\n(.*?)\nPY\n", self.text, re.DOTALL)
        found = [code for code in scripts if "teardown precheck passed" in code]
        self.assertEqual(len(found), 1)
        self.code = found[0]
        self.group = {
            "name": "rg-lab-security",
            "location": "brazilsouth",
            "tags": {"owner": "lab", "purpose": "security-lab"},
        }
        self.lab = [
            {"type": kind}
            for kind in (
                "Microsoft.Network/networkSecurityGroups",
                "Microsoft.Network/virtualNetworks",
                "Microsoft.Storage/storageAccounts",
                "Microsoft.KeyVault/vaults",
            )
        ]
        self.other = [{"id": "/x/1", "type": "t/a", "name": "a"}]

    def run_precheck(self, group=None, lab=None, now=None):
        values = (
            self.group if group is None else group,
            self.lab if lab is None else lab,
            self.other,
            self.other if now is None else now,
        )
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for index, value in enumerate(values):
                path = Path(folder) / f"{index}.json"
                path.write_text(json.dumps(value), encoding="utf-8")
                paths.append(str(path))
            return subprocess.run(
                [sys.executable, "-", *paths], input=self.code, text=True, capture_output=True
            )

    def test_accepts_full_and_partial_deployments(self):
        for lab in (self.lab, self.lab[:2], []):
            self.assertEqual(self.run_precheck(lab=lab).returncode, 0)

    def test_rejects_unexpected_or_duplicate_resource(self):
        vm = {"type": "Microsoft.Compute/virtualMachines"}
        for lab in (self.lab + [vm], self.lab + [self.lab[0]]):
            result = self.run_precheck(lab=lab)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unexpected resource", result.stderr)

    def test_rejects_changed_other_group(self):
        result = self.run_precheck(now=[])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("separate group's resource list changed", result.stderr)

    def test_rejects_wrong_group_or_tags(self):
        for change in ({"name": "other"}, {"location": "eastus"}, {"tags": None}):
            self.assertNotEqual(self.run_precheck(group={**self.group, **change}).returncode, 0)

    def test_delete_requires_the_precheck_marker(self):
        created = self.text.index('touch "$RAW/teardown-precheck.ok"')
        required = self.text.index('if [[ ! -f "$RAW/teardown-precheck.ok" ]]')
        self.assertLess(created, required)
        self.assertLess(required, self.text.index("\naz group delete --name"))

    def test_bash_blocks_have_valid_syntax(self):
        for block in re.findall(r"```bash\n(.*?)\n```", self.text, re.DOTALL):
            result = subprocess.run(["bash", "-n"], input=block, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
