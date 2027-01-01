import unittest

from test_root_login import log_sentinel, tempfile, Path


def kinds(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "auth.log"
        path.write_text(line + "\n")
        return [f["type"] for f in log_sentinel.summarize(path)["findings"]]


class Tests(unittest.TestCase):
    def test_reported(self):
        self.assertIn("promiscuous-interface", kinds("kernel: [1.0] device eth0 entered promiscuous mode"))

    def test_left_alone(self):
        self.assertNotIn("promiscuous-interface", kinds("kernel: [1.0] device veth12ab entered promiscuous mode"))


if __name__ == "__main__":
    unittest.main()
