import tempfile
import unittest
from pathlib import Path

from auth_log_monitor import analyze_log, build_report


class AuthLogMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.temp_dir.name) / "test_auth.log"
        self.log_path.write_text(
            "Dec  5 09:10:01 lab sshd[1]: Failed password for alice from 192.0.2.1 port 5001 ssh2\n"
            "Dec  5 09:10:20 lab sshd[2]: Failed password for alice from 192.0.2.1 port 5002 ssh2\n"
            "Dec  5 09:10:40 lab sshd[3]: Failed password for alice from 192.0.2.1 port 5003 ssh2\n"
            "Dec  5 09:11:00 lab sshd[4]: Failed password for alice from 192.0.2.1 port 5004 ssh2\n"
            "Dec  5 09:11:20 lab sshd[5]: Failed password for alice from 192.0.2.1 port 5005 ssh2\n"
            "Dec  5 02:15:10 lab sshd[6]: Failed password for invalid user admin from 198.51.100.2 port 5006 ssh2\n"
            "Dec  5 10:30:00 lab sshd[7]: Accepted password for alice from 192.0.2.9 port 5007 ssh2\n",
            encoding="utf-8"
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_counts_failed_attempts(self):
        results = analyze_log(self.log_path)
        self.assertEqual(len(results["failures"]), 6)

    def test_groups_by_ip(self):
        results = analyze_log(self.log_path)
        self.assertEqual(results["by_ip"]["192.0.2.1"], 5)

    def test_detects_repeated_attempts(self):
        results = analyze_log(self.log_path)
        types = [item["type"] for item in results["findings"]]
        self.assertIn("Repeated failed logins", types)

    def test_detects_invalid_user(self):
        results = analyze_log(self.log_path)
        types = [item["type"] for item in results["findings"]]
        self.assertIn("Invalid username signature", types)

    def test_detects_off_hours(self):
        results = analyze_log(self.log_path)
        types = [item["type"] for item in results["findings"]]
        self.assertIn("Off-hours login failure", types)

    def test_report_contains_sections(self):
        results = analyze_log(self.log_path)
        report = build_report(results, self.log_path.name)
        self.assertIn("Failed attempts by source IP", report)
        self.assertIn("Findings", report)


if __name__ == "__main__":
    unittest.main()
