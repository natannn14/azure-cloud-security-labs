"""Keep the documentation honest: numbers and links in the docs must match the repo."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = [
    ROOT / "README.md",
    ROOT / "infra" / "README.md",
    *sorted((ROOT / "docs").glob("*.md")),
    *sorted(ROOT.glob("[0-9][0-9]-*/README.md")),
]
REPO_DIRS = ("scripts/", "tests/", "evidence/", "queries/", "infra/", "docs/")


def test_count():
    return unittest.TestLoader().discover(str(ROOT / "tests")).countTestCases()


class DocsMatchRepoTest(unittest.TestCase):
    def test_readme_test_count_is_current(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("No live deployment yet", readme)
        claimed = {int(n) for n in re.findall(r"(\d+) unit tests", readme)}
        self.assertTrue(claimed, "README no longer states a test count")
        self.assertEqual(claimed, {test_count()}, "update the test count in README.md")

    def test_markdown_links_point_to_files_that_exist(self):
        broken = []
        for doc in DOCS:
            for target in re.findall(r"\]\(([^)\s]+)\)", doc.read_text(encoding="utf-8")):
                if re.match(r"(https?:|mailto:|#)", target):
                    continue
                if not (doc.parent / target.split("#")[0]).resolve().exists():
                    broken.append(f"{doc.relative_to(ROOT)} -> {target}")
        self.assertEqual(broken, [])

    def test_repo_paths_named_in_backticks_exist(self):
        missing = []
        for doc in DOCS:
            for ref in re.findall(r"`([^`\s]+)`", doc.read_text(encoding="utf-8")):
                ref = ref.split("::")[0]
                if ref.startswith(REPO_DIRS) and not any(c in ref for c in "*<>$") and "..." not in ref:
                    path = ROOT / ref.rstrip("/")
                    # evidence/role-assignments.json etc. are real exports the user creates
                    if not path.exists() and not re.fullmatch(r"evidence/(?!sample-)[\w.-]+\.json", ref):
                        missing.append(f"{doc.relative_to(ROOT)} -> {ref}")
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
