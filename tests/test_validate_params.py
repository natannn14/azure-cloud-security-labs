import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from validate_params import validate


class TestValidateParams(unittest.TestCase):
    def test_good_params_pass(self):
        self.assertEqual(validate("203.0.113.10/32", "labstorage123"), [])

    def test_internet_prefix_rejected(self):
        for prefix in ("0.0.0.0/0", "*", "Internet", "INTERNET", "Any", "::/0", "10.0.0.0/23",
                       "2000::/24"):
            with self.subTest(prefix=prefix):
                self.assertTrue(validate(prefix, "labstorage123"))

    def test_storage_name_lowercase_only(self):
        self.assertTrue(validate("203.0.113.10/32", "LabStorage"))
        self.assertTrue(validate("203.0.113.10/32", "lab-storage"))


if __name__ == "__main__":
    unittest.main()
