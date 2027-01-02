import tempfile
import unittest
from pathlib import Path

import log_sentinel


def kinds(line):
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "auth.log"
        log.write_text("Jan  1 10:00:00 host " + line + "\n", encoding="utf-8")
        return [item["type"] for item in log_sentinel.summarize(log)["findings"]]


class AdminWordsTest(unittest.TestCase):
    def test_removing_an_account_whose_name_holds_add_is_not_a_grant(self):
        self.assertEqual(kinds("gpasswd[1]: user paddy removed by root from group sudo"), [])

    def test_a_grant_is_still_found(self):
        self.assertEqual(kinds("gpasswd[1]: user paddy added by root to group sudo"), ["admin-rights-granted"])


if __name__ == "__main__":
    unittest.main()
