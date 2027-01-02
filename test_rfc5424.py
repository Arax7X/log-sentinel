import tempfile
import unittest
from pathlib import Path

import log_sentinel


class Rfc5424Tests(unittest.TestCase):
    def test_forwarded_lines_are_counted(self):
        lines = [f'<38>1 2026-01-02T10:00:0{n}Z h sshd 10{n} - - Failed password for root from 203.0.113.9 port 5 ssh2'
                 for n in range(6)]
        lines.append('<38>1 2026-01-02T10:00:07.5+01:00 h sshd 200 ID1 [a@1 k="v\\]"] Accepted publickey for a from 198.51.100.1 port 1')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "a.log")
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            found = log_sentinel.summarize(path, window=60)
        self.assertEqual((found["ssh_failed"], found["ssh_accepted"]), (6, 1))
        self.assertIn("source-ip-burst", [f["type"] for f in found["findings"]])


if __name__ == "__main__":
    unittest.main()
