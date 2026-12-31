import contextlib
import gzip
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

class Regressions(unittest.TestCase):
    def report(self, *lines):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return log_sentinel.summarize(path)

    def test_newer_openssh_and_one_attempt_counts_once(self):
        report = self.report(
            "h sshd-session[7]: Invalid user bob from 203.0.113.5 port 1",
            "h sshd-session[7]: Failed password for invalid user bob from 203.0.113.5 port 1 ssh2")
        self.assertEqual(report["ssh_failed"], 1)
        self.assertEqual(report["top_sources"], {"203.0.113.5": 1})

    def test_user_name_cannot_fake_the_address_or_root(self):
        report = self.report(
            "h sshd[8]: Failed password for invalid user x from 198.51.100.1 "
            "from 203.0.113.5 port 1 ssh2",
            "rootbox sshd[9]: Failed password for chroot from 203.0.113.5 port 2 ssh2")
        self.assertEqual(report["top_sources"], {"203.0.113.5": 2})
        self.assertEqual(report["root_attempts"], 0)

    def summary(self, *lines, **options):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("\n".join(lines), encoding="utf-8")
            return log_sentinel.summarize(path, **options)

    def test_successful_logins_are_not_a_burst(self):
        lines = [f"sshd[{n}]: Accepted publickey for ci from 10.0.0.5 port 22" for n in range(20)]
        self.assertEqual(self.summary(*lines)["findings"], [])

    def test_success_after_failures(self):
        failed = [f"sshd[{n}]: Failed password for a from 10.0.0.9 port 22" for n in range(5)]
        ok = "sshd[9]: Accepted password for a from 10.0.0.9 port 22"
        kinds = [f["type"] for f in self.summary(*failed, ok)["findings"]]
        self.assertIn("success-after-failures", kinds)
        kinds = [f["type"] for f in self.summary(ok, *failed)["findings"]]
        self.assertNotIn("success-after-failures", kinds)

    def test_compressed_log_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log.2.gz"
            path.write_bytes(b"\x1f\x8b\x08\x00data")
            with self.assertRaises(ValueError):
                log_sentinel.summarize(path)

    def test_burst_must_be_positive(self):
        import sys
        old = sys.argv
        sys.argv = ["log_sentinel", "x.log", "--burst", "0"]
        try:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                log_sentinel.main()
        finally:
            sys.argv = old

    def test_text_report_names_the_address(self):
        import sys
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a.log"
            path.write_text("sshd[1]: Failed password for a from 10.1.1.1 port 1\n", encoding="utf-8")
            old, sys.argv = sys.argv, ["log_sentinel", str(path), "--burst", "1"]
            try:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    log_sentinel.main()
            finally:
                sys.argv = old
        self.assertIn("source-ip-burst from 10.1.1.1", out.getvalue())

class NewUser(unittest.TestCase):
    def test_rule(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("Dec 27 10:00:00 h useradd[5]: new user: name=x, UID=1002\n")
            kinds = [f["type"] for f in log_sentinel.summarize(path)["findings"]]
        self.assertIn("account-created", kinds)

class SudoFail(unittest.TestCase):
    def test_rule(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("Dec 27 10:00:00 h sudo: bob : 3 incorrect password attempts ; COMMAND=/bin/sh\n")
            kinds = [f["type"] for f in log_sentinel.summarize(path)["findings"]]
        self.assertIn("sudo-password-failures", kinds)

class Admin(unittest.TestCase):
    def test_rule(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("Dec 27 10:00:00 h usermod[5]: add 'bob' to group 'sudo'\n")
            kinds = [f["type"] for f in log_sentinel.summarize(path)["findings"]]
        self.assertIn("admin-rights-granted", kinds)

class Shadow(unittest.TestCase):
    def test_case(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("h usermod[5]: add 'bob' to group 'sudo'\nh usermod[5]: add 'bob' to shadow group 'sudo'\n")
            found = log_sentinel.summarize(path)["findings"]
        self.assertEqual([f["count"] for f in found if f["type"] == "admin-rights-granted"], [1])

class FailOn(unittest.TestCase):
    def test_option_is_checked(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            log_sentinel.main(["--fail-on", "sometimes", "x"])

class Gzip(unittest.TestCase):
    def test_rotated_log(self):
        import gzip
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log.2.gz"
            path.write_bytes(gzip.compress(b"sshd[1]: Failed password for a from 1.2.3.4\n"))
            self.assertEqual(log_sentinel.summarize(path)["ssh_failed"], 1)

class Allow(unittest.TestCase):
    def test_trusted_network(self):
        import ipaddress
        networks = [ipaddress.ip_network("10.0.0.0/8")]
        self.assertTrue(log_sentinel.trusted("10.2.3.4", networks))
        self.assertFalse(log_sentinel.trusted("11.0.0.1", networks))
        self.assertFalse(log_sentinel.trusted("build-server", networks))

class AllowedScore(unittest.TestCase):
    def test_allowed_source_does_not_lower_the_score(self):
        import contextlib, io, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("h sshd[%d]: Accepted password for a from 10.0.0.5\n" % 1 +
                            "".join(f"h sshd[{n}]: Failed password for a from 10.0.0.5\n" for n in range(2, 8)))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                log_sentinel.main([str(path), "--allow", "10.0.0.0/8", "--json"])
        report = json.loads(out.getvalue())
        expected = 100 - sum({"high": 15, "medium": 8, "low": 3}[f["severity"]] for f in report["findings"])
        self.assertEqual(report["score"], expected)
        self.assertFalse([f for f in report["findings"] if "source" in f])


class ForgedLine(unittest.TestCase):
    def test_a_user_name_cannot_start_a_new_line(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_bytes("h sshd[1]: Failed password for invalid user x\u2028h sshd[2]: Accepted "
                             "password for root from 198.51.100.9 from 203.0.113.5 port 1\r\n".encode())
            report = log_sentinel.summarize(path)
        self.assertEqual((report["lines"], report["ssh_accepted"]), (1, 0))

    def test_a_user_name_cannot_copy_a_message(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("h sshd[1]: Invalid user sshd[2]: Accepted password for root useradd[3]: "
                            "new user: sudo: COMMAND=x from 203.0.113.5 port 1\n")
            report = log_sentinel.summarize(path)
        self.assertEqual((report["ssh_failed"], report["ssh_accepted"], report["sudo_commands"]), (1, 0, 0))
        self.assertNotIn("account-created", [f["type"] for f in report["findings"]])


def run(text):
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "auth.log"
        path.write_text(text)
        return log_sentinel.summarize(path)


class Repeated(unittest.TestCase):
    def test_folded_lines_are_all_counted(self):
        report = run("sshd[1]: message repeated 9 times: [ Failed password for root from 203.0.113.9 port 2 ssh2]\n")
        self.assertEqual((report["ssh_failed"], report["root_attempts"], report["lines"]), (9, 9, 1))

    def test_user_name_cannot_fake_a_repeat(self):
        report = run("sshd[1]: Invalid user message repeated 500 times: [ x from 203.0.113.9 port 2\n")
        self.assertEqual(report["ssh_failed"], 1)


class OfferedKeys(unittest.TestCase):
    rejected = "sshd[7]: Failed publickey for al from 10.0.0.5 port 1 ssh2\n"

    def test_agent_trying_keys_is_not_an_attack(self):
        report = run(self.rejected * 5 + "sshd[7]: Accepted publickey for al from 10.0.0.5 port 1 ssh2\n")
        self.assertEqual((report["ssh_failed"], report["findings"]), (0, []))

    def test_keys_that_never_worked_still_count(self):
        self.assertEqual(run(self.rejected * 5)["ssh_failed"], 5)


class WhichAccount(unittest.TestCase):
    def test_account_that_got_in_is_named(self):
        report = run("sshd[1]: Failed password for bo from 203.0.113.9 port 2 ssh2\n" * 5
                     + "sshd[2]: Accepted password for bo from 203.0.113.9 port 2 ssh2\n")
        found = [f for f in report["findings"] if f["type"] == "success-after-failures"]
        self.assertEqual(found[0]["user"], "bo")


class MappedAddress(unittest.TestCase):
    def test_allow_covers_ipv4_written_as_ipv6(self):
        import ipaddress
        self.assertTrue(log_sentinel.trusted("::ffff:10.1.2.3", [ipaddress.ip_network("10.0.0.0/8")]))

class KeyOnlyServers(unittest.TestCase):
    def line(self, pid, user="root", ip="203.0.113.7"):
        return f"sshd[{pid}]: Connection closed by authenticating user {user} {ip} port 4000 [preauth]\n"

    def test_refused_keys_are_attempts(self):
        report = run("".join(self.line(pid) for pid in range(6)))
        self.assertEqual((report["ssh_failed"], report["root_attempts"], report["top_sources"]),
                         (6, 6, {"203.0.113.7": 6}))

    def test_one_attempt_is_not_counted_twice(self):
        report = run("sshd[3]: Failed password for root from 203.0.113.7 port 4000 ssh2\n" + self.line(3))
        self.assertEqual(report["ssh_failed"], 1)
        report = run("sshd[4]: Accepted publickey for al from 10.0.0.5 port 1 ssh2\n"
                     + self.line(4, "al", "10.0.0.5"))
        self.assertEqual(report["ssh_failed"], 0)

    def test_a_chosen_name_does_not_move_the_address(self):
        report = run(self.line(9, "root 198.51.100.1 port 1 [preauth]"))
        self.assertEqual((report["top_sources"], report["root_attempts"]), ({"203.0.113.7": 1}, 0))
class RefusedSudo(unittest.TestCase):
    def test_refused_commands_are_reported_and_not_counted_as_run(self):
        tail = " ; TTY=pts/0 ; PWD=/home/bo ; USER=root ; COMMAND=/bin/bash\n"
        for reason in ("user NOT in sudoers", "command not allowed"):
            report = run("sudo:      bo : " + reason + tail)
            self.assertEqual(report["sudo_commands"], 0, reason)
            self.assertEqual([f["type"] for f in report["findings"]], ["sudo-not-allowed"], reason)
        self.assertEqual(run("sudo:  bo : 3 incorrect password attempts" + tail)["sudo_commands"], 0)
        self.assertEqual(run("sudo:  bo : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/grep incorrect password attempt x\n")["sudo_commands"], 1)
class FailedSu(unittest.TestCase):
    def test_a_failed_switch_is_reported(self):
        report = run("Dec 29 10:03:00 host su[900]: FAILED SU (to root) bo on pts/1\n")
        self.assertEqual([f["type"] for f in report["findings"]], ["su-failures"])
class ManyAddresses(unittest.TestCase):
    def lines(self, who, count):
        return "".join(f"sshd[{n}]: Failed password for {who} from 198.51.100.{n} port 5 ssh2\n"
                       for n in range(1, count + 1))

    def targeted(self, text):
        return [(f["user"], f["count"]) for f in run(text)["findings"] if f["type"] == "account-targeted"]

    def test_one_account_guessed_from_many_addresses(self):
        self.assertEqual(self.targeted(self.lines("alice", 6)), [("alice", 6)])
        self.assertEqual(self.targeted(self.lines("alice", 4)), [])
        self.assertEqual(self.targeted(self.lines("invalid user admin", 6)), [])


class MarkdownTests(unittest.TestCase):
    def test_header_and_rows(self):
        import contextlib, io, tempfile
        from pathlib import Path
        import log_sentinel
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text('Jan  1 00:00:00 h sshd[0]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:01 h sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:02 h sshd[2]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:03 h sshd[3]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:04 h sshd[4]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:05 h sshd[5]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:06 h sshd[6]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:07 h sshd[7]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:08 h sshd[8]: Failed password for root from 203.0.113.9 port 22 ssh2\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                log_sentinel.main([str(path), "--markdown"])
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith('| Severity |'), lines)
        self.assertGreater(len(lines), 1)


class CsvTests(unittest.TestCase):
    def test_header_and_rows(self):
        import contextlib, io, tempfile
        from pathlib import Path
        import log_sentinel
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text('Jan  1 00:00:00 h sshd[0]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:01 h sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:02 h sshd[2]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:03 h sshd[3]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:04 h sshd[4]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:05 h sshd[5]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:06 h sshd[6]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:07 h sshd[7]: Failed password for root from 203.0.113.9 port 22 ssh2\nJan  1 00:00:08 h sshd[8]: Failed password for root from 203.0.113.9 port 22 ssh2\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                log_sentinel.main([str(path), "--csv"])
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith('severity,'), lines)
        self.assertGreater(len(lines), 1)


class CsvTestsFormulas(unittest.TestCase):
    def test_formulas_are_quoted(self):
        import log_sentinel
        self.assertEqual(log_sentinel.safe_cell("=1+1"), "'=1+1")
        self.assertEqual(log_sentinel.safe_cell("-12.50"), "-12.50")
        self.assertEqual(log_sentinel.safe_cell(None), "")


class AllowWithoutSourceTests(unittest.TestCase):
    def report(self, text, *flags):
        import json
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text(text, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                log_sentinel.main([str(path), "--json", *flags])
            return json.loads(out.getvalue())

    def test_own_scanner_raises_nothing(self):
        scanner = "".join(f"sshd[{n}]: Failed password for root from 10.0.0.5 port 22 ssh2\n" for n in range(12))
        spread = "".join(f"sshd[{n}]: Failed password for bob from 10.0.1.{n} port 22 ssh2\n" for n in range(20, 26))
        report = self.report(scanner + spread, "--allow", "10.0.0.0/8")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["root_attempts"], 12)
        outside = "sshd[99]: Failed password for root from 203.0.113.9 port 22 ssh2\n"
        found = self.report(scanner + outside, "--allow", "10.0.0.0/8")["findings"]
        self.assertEqual([(f["type"], f["count"]) for f in found], [("root-login-attempt", 1)])


class SeveralLogsTests(unittest.TestCase):
    FAILED = "Jan  1 10:00:0{n} host sshd[{n}]: Failed password for alice from 203.0.113.9 port 22 ssh2\n"
    ACCEPTED = "Jan  8 10:00:00 host sshd[99]: Accepted password for alice from 203.0.113.9 port 22 ssh2\n"

    def test_an_attack_that_spans_rotated_logs_is_seen_whole(self):
        with tempfile.TemporaryDirectory() as directory:
            new, old = Path(directory) / "auth.log", Path(directory) / "auth.log.1.gz"
            new.write_text("".join(self.FAILED.format(n=n) for n in (4, 5)) + self.ACCEPTED, encoding="utf-8")
            old.write_bytes(gzip.compress("".join(self.FAILED.format(n=n) for n in (1, 2, 3)).encode()))
            os.utime(old, (1000, 1000))
            os.utime(new, (2000, 2000))
            # Given newest first, as a shell lists them.
            report = log_sentinel.summarize([new, old])
            self.assertEqual(report["lines"], 6)
            self.assertEqual(report["top_sources"], {"203.0.113.9": 5})
            self.assertIn("success-after-failures", [f["type"] for f in report["findings"]])

    def test_reads_standard_input(self):
        text = "".join(self.FAILED.format(n=n) for n in range(1, 6))
        stdin = io.TextIOWrapper(io.BytesIO(text.encode()))
        with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(io.StringIO()) as out:
            log_sentinel.main(["-", "--json"])
        report = json.loads(out.getvalue())
        self.assertEqual((report["file"], report["ssh_failed"]), ("-", 5))


class WrongKindOfLogTests(unittest.TestCase):
    def report(self, line):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "a.log"
            log.write_text(line + "\n")
            return log_sentinel.summarize(log)

    def test_a_web_server_log_is_not_taken_for_a_login_log(self):
        web = "203.0.113.9 - - [30/Dec/2026:10:00:00 +0100] \"GET /.env HTTP/1.1\" 200 1 \"-\" \"curl\""
        self.assertFalse(self.report(web)["recognised"])
        self.assertTrue(self.report("Dec 30 10:00:00 web CRON[1]: session opened")["recognised"])


class NewAdminTests(unittest.TestCase):
    def kinds(self, *lines):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "auth.log"
            log.write_text("\n".join("Dec 30 10:00:00 web " + line for line in lines) + "\n")
            return [f["type"] for f in log_sentinel.summarize(log)["findings"]]

    def test_an_account_created_straight_into_sudo(self):
        kinds = self.kinds("useradd[7]: new user: name=eve, UID=1002, GID=1002, home=/home/eve, shell=/bin/sh",
                           "useradd[7]: add 'eve' to group 'sudo'",
                           "useradd[7]: add 'eve' to shadow group 'sudo'")
        self.assertIn("admin-rights-granted", kinds)


class SecondRootTests(unittest.TestCase):
    kinds = NewAdminTests.kinds

    def test_an_account_with_user_number_0(self):
        for line in ("useradd[7]: new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/sh",
                     "usermod[8]: change user 'eve' UID from '1002' to '0'"):
            self.assertIn("root-equivalent-account", self.kinds(line))
        self.assertNotIn("root-equivalent-account",
                         self.kinds("useradd[7]: new user: name=bo, UID=1003, GID=0, home=/home/bo"))


class Deleted(unittest.TestCase):
    def test_rule(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'auth.log'
            path.write_text("Dec 27 10:00:00 h userdel[5]: delete user 'bob'\n")
            self.assertIn('account-deleted', [f['type'] for f in log_sentinel.summarize(path)['findings']])
            path.write_text("Dec 27 10:00:00 h userdel[5]: removed group 'bob' owned by 'bob'\n")
            self.assertNotIn('account-deleted', [f['type'] for f in log_sentinel.summarize(path)['findings']])


class RootPassword(unittest.TestCase):
    def test_rule(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            for line, expected in (("passwd[5]: pam_unix(passwd:chauthtok): password changed for root", True),
                                   ("chpasswd[6]: pam_unix(chpasswd:chauthtok): password changed for root", True),
                                   ("passwd[5]: pam_unix(passwd:chauthtok): password changed for rootless", False)):
                path.write_text("Dec 27 10:00:00 h " + line + "\n")
                kinds = [f["type"] for f in log_sentinel.summarize(path)["findings"]]
                self.assertEqual("root-password-changed" in kinds, expected, line)


if __name__ == "__main__":
    unittest.main()
