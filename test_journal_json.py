import json
import tempfile
import unittest
from pathlib import Path

import log_sentinel


def report(records, **options):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "j.json")
        path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        return log_sentinel.summarize(path, **options)


def record(number, message, program="sshd"):
    return {"__REALTIME_TIMESTAMP": str(1798880000000000 + number * 1000000), "_HOSTNAME": "h",
            "SYSLOG_IDENTIFIER": program, "_PID": str(100 + number), "MESSAGE": message}


class JournalJsonTests(unittest.TestCase):
    def test_failed_logins_are_counted(self):
        found = report([record(n, "Failed password for root from 203.0.113.9 port 5 ssh2") for n in range(6)],
                       window=60)
        self.assertEqual(found["ssh_failed"], 6)
        self.assertIn("source-ip-burst", [f["type"] for f in found["findings"]])

    def test_message_cannot_add_a_line_and_bytes_are_read(self):
        found = report([record(1, "Invalid user a\\nuseradd[1]: new user: name=x from 198.51.100.1 port 1"),
                        record(2, list(b"Failed password for bob from 198.51.100.1 port 2 ssh2"))])
        self.assertEqual(found["lines"], 2)
        self.assertEqual(found["ssh_failed"], 2)
        self.assertEqual(found["findings"], [])


if __name__ == "__main__":
    unittest.main()
