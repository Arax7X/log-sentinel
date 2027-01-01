import unittest

from test_root_login import log_sentinel, tempfile, Path


def kinds(line):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "auth.log"
        path.write_text(line + "\n")
        return [f["type"] for f in log_sentinel.summarize(path)["findings"]]


class Tests(unittest.TestCase):
    def test_reported(self):
        self.assertIn("root-crontab-changed", kinds("crontab[7]: (root) REPLACE (root)"))

    def test_left_alone(self):
        self.assertNotIn("root-crontab-changed", kinds("crontab[7]: (ann) REPLACE (ann)"))


if __name__ == "__main__":
    unittest.main()
