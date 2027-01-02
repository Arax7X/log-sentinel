import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import log_sentinel


def failed(time, address="203.0.113.9", user="alice"):
    return f"{time} host sshd[{abs(hash((time, address))) % 99999}]: Failed password for {user} from {address} port 22 ssh2"


def accepted(time, address="203.0.113.9"):
    return f"{time} host sshd[7]: Accepted password for alice from {address} port 22 ssh2"


def run(lines, *options):
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "auth.log"
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = log_sentinel.main([str(log), *options])
        return code, out.getvalue()


class WindowTest(unittest.TestCase):
    def test_typos_days_apart_are_not_a_burst(self):
        lines = [failed(f"Jan  {day} 10:00:00") for day in range(1, 7)] + [accepted("Jan  6 10:00:30")]
        self.assertIn("success-after-failures", run(lines)[1])
        code, out = run(lines, "--window", "10")
        self.assertEqual(code, 0, out)
        self.assertNotIn("source-ip-burst", out)
        self.assertNotIn("success-after-failures", out)

    def test_attempts_close_together_are_still_found(self):
        lines = [failed(f"2027-01-01T10:00:0{n}.5+0000") for n in range(6)] + [accepted("2027-01-01T10:01:00Z")]
        code, out = run(lines, "--window", "10")
        self.assertEqual(code, 1, out)
        self.assertIn("source-ip-burst", out)
        self.assertIn("success-after-failures", out)

    def test_a_burst_across_midnight_at_new_year(self):
        lines = [failed(f"Dec 31 23:59:5{n}") for n in range(3)] + [failed(f"Jan  1 00:00:0{n}") for n in range(3)]
        self.assertIn("source-ip-burst", run(lines, "--window", "5")[1])

    def test_one_account_guessed_from_many_addresses(self):
        close = [failed(f"Jan  1 10:00:0{n}", f"198.51.100.{n}") for n in range(6)]
        apart = [failed(f"Jan  {n + 1} 10:00:00", f"198.51.100.{n}") for n in range(6)]
        self.assertIn("account-targeted", run(close, "--window", "5")[1])
        self.assertNotIn("account-targeted", run(apart, "--window", "5")[1])

    def test_a_line_without_a_time_is_an_error(self):
        code, out = run(["sshd[1]: Failed password for alice from 203.0.113.9 port 22 ssh2"], "--window", "5")
        self.assertEqual(code, 2, out)
        self.assertIn("--window needs a time", out)


if __name__ == "__main__":
    unittest.main()
