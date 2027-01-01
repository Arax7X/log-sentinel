import tempfile
import unittest
from pathlib import Path

import log_sentinel


def logins(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "auth.log"
        path.write_text(line + "\n")
        return [f for f in log_sentinel.summarize(path)["findings"] if f["type"] == "root-password-login"]


class RootLoginTests(unittest.TestCase):
    def test_root_getting_in_with_a_password_is_reported(self):
        for way in ("password", "keyboard-interactive/pam"):
            found = logins("sshd[1]: Accepted " + way + " for root from 203.0.113.9 port 5 ssh2")
            self.assertEqual([(f["severity"], f["source"]) for f in found], [("high", "203.0.113.9")], way)

    def test_keys_other_users_and_quoted_messages_are_not(self):
        for line in ("sshd[1]: Accepted publickey for root from 203.0.113.9 port 5 ssh2",
                     "sshd[1]: Accepted password for rootless from 203.0.113.9 port 5 ssh2",
                     "sshd[1]: Invalid user x sshd[1]: Accepted password for root from 203.0.113.9 port 5"):
            self.assertEqual(logins(line), [], line)


if __name__ == "__main__":
    unittest.main()
