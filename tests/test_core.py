import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from linux_hardening_audit.cli import audit_snapshot, parse_key_values


class LinuxHardeningTests(unittest.TestCase):
    def test_parse_key_values_supports_space_and_equals(self):
        values = parse_key_values("PermitRootLogin yes\nnet.ipv4.ip_forward = 1\n")
        self.assertEqual(values["permitrootlogin"], "yes")
        self.assertEqual(values["net.ipv4.ip_forward"], "1")

    def test_flags_multiple_uid_zero(self):
        findings = audit_snapshot({"passwd": "root:x:0:0::/root:/bin/bash\nadmin:x:0:0::/root:/bin/bash\n"})
        self.assertEqual(findings[0]["title"], "Multiple UID 0 accounts")


if __name__ == "__main__":
    unittest.main()
