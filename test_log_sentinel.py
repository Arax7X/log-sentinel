import tempfile
import unittest
from pathlib import Path

import log_sentinel


class LogSentinelTests(unittest.TestCase):
    def test_failed_ssh_burst(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text(
                "\n".join(
                    "sshd[100]: Failed password for root from 203.0.113.10 port 22 ssh2"
                    for _ in range(6)
                ),
                encoding="utf-8",
            )
            report = log_sentinel.summarize(path, burst_threshold=5)
            self.assertEqual(report["ssh_failed"], 6)
            self.assertGreaterEqual(report["root_attempts"], 6)
            self.assertTrue(report["findings"])

    def test_clean_log(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text(
                "sshd[1]: Accepted publickey for alice from 192.0.2.10 port 22 ssh2\n",
                encoding="utf-8",
            )
            report = log_sentinel.summarize(path)
            self.assertEqual(report["ssh_accepted"], 1)
            self.assertEqual(report["ssh_failed"], 0)
            self.assertEqual(report["score"], 100)

    def test_sudo_command(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text(
                "sudo[1]: alice : TTY=pts/0 ; PWD=/root ; COMMAND=/usr/bin/id\n",
                encoding="utf-8",
            )
            report = log_sentinel.summarize(path)
            self.assertEqual(report["sudo_commands"], 1)


if __name__ == "__main__":
    unittest.main()
