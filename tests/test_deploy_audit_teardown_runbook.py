import re
import shlex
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


if __name__ == "__main__":
    unittest.main()
