import tempfile
import unittest
from pathlib import Path

import log_sentinel


def sources(address):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "auth.log"
        path.write_text("sshd[1]: Failed password for root from " + address + " port 22 ssh2\n")
        return list(log_sentinel.summarize(path)["top_sources"])


class Ipv6SourceTests(unittest.TestCase):
    def test_an_address_ending_in_two_colons_is_counted(self):
        for address in ("2001:db8::", "::", "2001:db8::1", "192.0.2.4"):
            self.assertEqual(sources(address), [address])


if __name__ == "__main__":
    unittest.main()
