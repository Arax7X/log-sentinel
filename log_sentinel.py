#!/usr/bin/env python3
import argparse
import gzip
import zlib
import ipaddress
import json
import csv
import os
import re
import sys
from bisect import bisect_left, bisect_right, insort
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# OpenSSH 9.8 and newer logs as sshd-session.
SSHD = r"sshd(?:-session)?(?:\[(?P<pid>\d+)\])?: "
SSH_TAG = re.compile(SSHD, re.I)
# Only the first sshd tag on a line is the real one. A user name may copy a whole
# message, such as "sshd[1]: Accepted password for root".
FIRST = r"^(?:(?!sshd(?:-session)?(?:\[\d+\])?: ).)*?" + SSHD
SSH_FAILED = re.compile(FIRST + r"Failed \S+", re.I)
SSH_INVALID = re.compile(FIRST + r"Invalid user", re.I)
SSH_ACCEPTED = re.compile(FIRST + r"Accepted ", re.I)
# A root login that a password was enough for. Keys are how automation normally gets in.
SSH_ROOT_PASSWORD = re.compile(FIRST + r"Accepted (?:password|keyboard-interactive\S*) for root from "
                               r"(?P<ip>[0-9a-fA-F:.]+) port ", re.I)
SSH_KEY_REJECTED = re.compile(FIRST + r"Failed publickey ", re.I)
SSH_KEY_LOGIN = re.compile(FIRST + r"Accepted publickey ", re.I)
# With password logins switched off, a refused attempt logs only this closing line.
SSH_GAVE_UP = re.compile(FIRST + r"(?:Connection (?:closed|reset) by|Disconnected from) authenticating user "
                         r"(?P<user>.*) (?P<ip>[0-9a-fA-F:.]+) port \d+ \[preauth\]\s*$", re.I)
SUDO_COMMAND = re.compile(r"sudo(?:\[\d+\])?:.*COMMAND=", re.I)
# Refusals carry a COMMAND= too, but nothing ran.
SUDO_REFUSED = re.compile(r"sudo(?:\[\d+\])?:\s+\S+ : "
                          r"(?:user NOT in sudoers|user NOT authorized on host|command not allowed) ;")
SUDO_NOT_RUN = re.compile(r"incorrect password attempt|a password is required")
# An IPv6 address may end in "::", where there is no word boundary to stop at.
SOURCE_IP = re.compile(r"\b(?:from\s+|rhost=)([0-9a-fA-F:.]*::(?![\w:.])|[0-9a-fA-F:.]+\b)")
ROOT_LOGIN = re.compile(r"(?:Failed \S+ for|Invalid user) (?:invalid user )?root from ", re.I)


# Something a login log holds: a line from one of its programs, or a login message.
LOGIN_LOG = re.compile(r"\b(?:sshd(?:-session)?|sudo|su|login|useradd|usermod|gpasswd|passwd|CRON|systemd(?:-logind)?|kernel)"
                       r"(?:\[\d+\])?:|\b(?:Failed|Accepted) \w+ for |\bInvalid user ")


LINE_TIME = re.compile(r"(?:<\d+>)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) ")


def line_time(line: str) -> float:
    """When a line was written, in seconds, for a time window."""
    found = LINE_TIME.match(line)
    if found:
        text = found.group(1)
        try:
            if text[0].isdigit():
                # Python before 3.11 reads a fraction of a second only when it has six digits.
                text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), text)
                moment = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text.replace("Z", "+00:00")))
                return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
            # The old format has no year: the latest one that does not put the line in the future.
            now = datetime.now()
            for year in range(now.year, now.year - 9, -1):
                try:
                    moment = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
                except ValueError:
                    continue
                if (moment - now).days < 2:
                    return moment.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    raise ValueError(f"--window needs a time at the start of every login line, not: {line[:80]!r}")


def peak(events, window) -> int:
    """The most different values among (time, value) pairs that fall within the window."""
    events = sorted(events)
    inside = Counter()
    best = start = 0
    for moment, value in events:
        inside[value] += 1
        while moment - events[start][0] > window:
            old = events[start][1]
            inside[old] -= 1
            if not inside[old]:
                del inside[old]
            start += 1
        best = max(best, len(inside))
    return best


def parse_ip(value: str) -> Optional[str]:
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        return None


# rsyslog folds identical lines into "message repeated N times: [ ...]".
REPEATED = re.compile("(?P<prefix>" + FIRST + r")message repeated (?P<count>\d{1,9}) times: \[ ?(?P<message>.*?)\]?\s*$", re.I)


def unfold(lines):
    """Each log line with its number, repeated messages written out again."""
    for number, line in enumerate(lines, 1):
        match = REPEATED.match(line)
        if match:
            # Capped so a forged count cannot use up the memory.
            for _ in range(min(int(match.group("count")), 10000)):
                yield number, match.group("prefix") + match.group("message")
        else:
            yield number, line


def read_lines(path: Path) -> list:
    """The lines of one log, plain or gzip; "-" reads standard input."""
    data = sys.stdin.buffer.read() if str(path) == "-" else path.read_bytes()
    if data.startswith(b"\x1f\x8b"):
        try:
            data = gzip.decompress(data)
        except (EOFError, zlib.error) as error:
            raise ValueError(f"{path}: damaged gzip file: {error}") from None
    if b"\0" in data[:4096]:
        raise ValueError(f"{path}: binary file")
    # Only a newline ends a log line. splitlines() would also break on characters such
    # as U+2028, so a chosen user name could add a made-up line.
    lines = data.decode("utf-8", errors="replace").split("\n")
    if lines[-1] == "":
        lines.pop()
    return [from_rfc5424(from_journal(line)) for line in lines]


# "<38>1 2026-01-02T10:00:00Z host sshd 812 - - message", as log servers forward it.
RFC5424 = re.compile(r"<\d{1,3}>1 (\S+) (\S+) (\S+) (\d+|-) \S+ (?:-|(?:\[(?:\\.|[^\]\\])*\])+) ?\ufeff?(.*)")


def from_rfc5424(line: str) -> str:
    """An RFC 5424 line written as the usual syslog line; others unchanged."""
    found = RFC5424.match(line)
    if not found:
        return line
    moment, host, program, pid, message = found.groups()
    tag = program + ("" if pid == "-" else f"[{pid}]")
    return f"{moment} {host} {tag}: {message}"


def from_journal(line: str) -> str:
    """A "journalctl -o json" record written as the syslog line it stands for; others unchanged."""
    if not line.startswith("{"):
        return line
    try:
        record = json.loads(line)
        message = record["MESSAGE"]
        # journald gives bytes that are not text as a list of numbers.
        if isinstance(message, list):
            message = bytes(message).decode("utf-8", errors="replace")
        program = record.get("SYSLOG_IDENTIFIER") or record.get("_COMM") or "unknown"
        moment = datetime.fromtimestamp(int(record["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc)
        # One record is one line, whatever a user name inside it holds.
        flat = lambda text: re.sub(r"[\r\n]+", " ", str(text))
        pid = record.get("SYSLOG_PID") or record.get("_PID")
        tag = flat(program) + (f"[{int(pid)}]" if pid else "")
        return f"{moment:%Y-%m-%dT%H:%M:%S}+00:00 {flat(record.get('_HOSTNAME', 'host'))} {tag}: {flat(message)}"
    except (ValueError, TypeError, KeyError, OverflowError, OSError, RecursionError):
        return line


def oldest_first(paths) -> list:
    """Logs in the order they were written. Rotating a log keeps its time of last change."""
    return sorted(paths, key=lambda p: float("inf") if str(p) == "-" else p.stat().st_mtime)


def summarize(path, burst_threshold: int = 5, allow=(), window: Optional[float] = None) -> dict:
    """One report for a log, or for a list of logs such as a log and its rotated copies.

    With a window, in seconds, only attempts that close together count towards a burst.
    """
    paths = [path] if isinstance(path, Path) else oldest_first(path)
    lines = [line for one in paths for line in read_lines(one)]
    ssh_failed = 0
    ssh_accepted = 0
    sudo_commands = 0
    root_attempts = 0
    # The part of the two totals above that came from trusted networks.
    trusted_failed = trusted_root = 0
    source_counts = Counter()
    broke_in = {}
    targets = {}
    # Only filled for a time window.
    failed_at = {}
    targeted_at = {}
    suspicious = []
    root_logins = Counter()

    # One bad login writes "Invalid user" and then "Failed password"; count it once.
    failed_pids = {m.group("pid") for m in map(SSH_FAILED.search, (line for _, line in unfold(lines))) if m} - {None}

    # With verbose logging an SSH agent writes "Failed publickey" for each key it offers
    # before the right one. A connection that then logs in with a key was not guessing.
    key_logins = {m.group("pid") for m in map(SSH_KEY_LOGIN.search, lines) if m} - {None}

    # A connection already counted, or one that got in, adds nothing when it closes.
    logged_pids = {m.group("pid") for m in map(SSH_ACCEPTED.search, lines) if m} - {None}
    logged_pids |= failed_pids | {m.group("pid") for m in map(SSH_INVALID.search, lines) if m}

    for line_number, line in unfold(lines):
        offered = SSH_KEY_REJECTED.search(line)
        if offered and offered.group("pid") in key_logins:
            continue
        invalid = SSH_INVALID.search(line)
        counted = SSH_FAILED.search(line) or (invalid and invalid.group("pid") not in failed_pids)
        gave_up = SSH_GAVE_UP.search(line)
        if gave_up and (gave_up.group("pid") in logged_pids or not parse_ip(gave_up.group("ip"))):
            gave_up = None
        if counted or gave_up:
            ssh_failed += 1
            found = list(SOURCE_IP.finditer(line))
            sender = gave_up.group("ip") if gave_up else found[-1].group(1) if found else None
            own = trusted(sender, allow)
            trusted_failed += own
            if ROOT_LOGIN.search(line) or (gave_up and gave_up.group("user") == "root"):
                root_attempts += 1
                trusted_root += own
        if SSH_ACCEPTED.search(line):
            ssh_accepted += 1
            as_root = SSH_ROOT_PASSWORD.search(line)
            if as_root and parse_ip(as_root.group("ip")):
                root_logins[as_root.group("ip")] += 1
            found = list(SOURCE_IP.finditer(line))
            ip = parse_ip(found[-1].group(1)) if found else None
            before = source_counts[ip] if ip else 0
            if window is not None and before:
                now = line_time(line)
                times = failed_at[ip]
                before = bisect_right(times, now) - bisect_left(times, now - window)
            if ip and before >= burst_threshold:
                user = re.search(r"Accepted \S+ for (\S+) from ", line)
                broke_in[ip] = (before, user.group(1) if user else None)
        if (SUDO_COMMAND.search(line) and not SSH_TAG.search(line)
                and not SUDO_REFUSED.search(line) and not SUDO_NOT_RUN.search(line.split("COMMAND=")[0])):
            sudo_commands += 1

        # The user name is chosen by whoever connects and can contain "from 1.2.3.4",
        # so only the last address on the line is the real one. Count attempts only.
        matches = list(SOURCE_IP.finditer(line))
        addresses = [gave_up.group("ip")] if gave_up else [m.group(1) for m in matches[-1:]] if counted else []
        for address in addresses:
            ip = parse_ip(address)
            if ip:
                source_counts[ip] += 1
                when = None if window is None else line_time(line)
                if window is not None:
                    insort(failed_at.setdefault(ip, []), when)
                # Accounts that exist only; guesses at made-up names lead nowhere.
                named = re.search(r"Failed \S+ for (?!invalid user )(\S+) from ", line)
                if named and named.group(1) != "root" and not trusted(ip, allow):
                    targets.setdefault(named.group(1), set()).add(ip)
                    if window is not None:
                        targeted_at.setdefault(named.group(1), []).append((when, ip))

    for ip, count in source_counts.items():
        if window is not None:
            # Each attempt is its own value, so this counts attempts.
            count = peak([(moment, number) for number, moment in enumerate(failed_at[ip])], window)
        if count >= burst_threshold:
            suspicious.append({
                "type": "source-ip-burst",
                "severity": "high" if count >= burst_threshold * 2 else "medium",
                "source": ip,
                "count": count,
                "recommendation": "Review repeated authentication activity and apply rate limiting or access controls.",
            })

    for ip, count in root_logins.items():
        suspicious.append({
            "type": "root-password-login",
            "severity": "high",
            "source": ip,
            "count": count,
            "user": "root",
            "recommendation": "Confirm this login, then set PermitRootLogin to prohibit-password or no.",
        })

    for ip, (failures, user) in broke_in.items():
        suspicious.append({
            "type": "success-after-failures",
            "severity": "high",
            "source": ip,
            "count": failures,
            "user": user,
            "recommendation": "Check this login now: it may be a guessed password.",
        })

    # Guessing spread over many addresses stays under the limit for each one.
    for user, sources in targets.items():
        number = len(sources) if window is None else peak(targeted_at[user], window)
        if number >= burst_threshold:
            suspicious.append({
                "type": "account-targeted",
                "severity": "medium",
                "user": user,
                "count": number,
                "recommendation": "Many addresses are guessing this account; require a key or limit who may log in.",
            })

    if root_attempts > trusted_root:
        suspicious.append({
            "type": "root-login-attempt",
            "severity": "high",
            "count": root_attempts - trusted_root,
            "recommendation": "Disable direct root login and require named administrator accounts.",
        })

    outside_failed = ssh_failed - trusted_failed
    if outside_failed > ssh_accepted * 10 and outside_failed >= burst_threshold:
        suspicious.append({
            "type": "failed-auth-dominance",
            "severity": "medium",
            "count": outside_failed,
            "recommendation": "Review exposure and enable authentication throttling.",
        })

    # sshd lines quote user names, which must not count as messages of other programs.
    other = [line for line in lines if not SSH_TAG.search(line)]

    account_created = sum(1 for line in other if re.search(r"useradd(?:\[\d+\])?: new user:", line))
    if account_created:
        suspicious.append({
            "type": "account-created",
            "severity": "medium",
            "count": account_created,
            "recommendation": "Confirm that each new account was expected.",
        })

    account_deleted = sum(1 for line in other if re.search(r"userdel(?:\[\d+\])?: delete user '", line))
    if account_deleted:
        suspicious.append({
            "type": "account-deleted",
            "severity": "medium",
            "count": account_deleted,
            "recommendation": "Confirm that removing each account was expected.",
        })

    root_password_changed = sum(1 for line in other if re.search(r"(?:passwd|chpasswd)(?:\[\d+\])?\)?: .*password changed for root\b", line))
    if root_password_changed:
        suspicious.append({
            "type": "root-password-changed",
            "severity": "medium",
            "count": root_password_changed,
            "recommendation": "Confirm who changed the root password.",
        })

    sudo_password_failures = sum(1 for line in other if re.search(r"sudo(?:\[\d+\])?:.*incorrect password attempt", line))
    if sudo_password_failures:
        suspicious.append({
            "type": "sudo-password-failures",
            "severity": "medium",
            "count": sudo_password_failures,
            "recommendation": "Check who was trying to use sudo.",
        })

    sudo_refused = sum(1 for line in other if SUDO_REFUSED.search(line))
    if sudo_refused:
        suspicious.append({
            "type": "sudo-not-allowed",
            "severity": "medium",
            "count": sudo_refused,
            "recommendation": "Check why this account tried a command it may not run.",
        })

    su_failures = sum(1 for line in other if re.search(r"\bsu(?:\[\d+\])?: FAILED SU \(to ", line))
    if su_failures:
        suspicious.append({
            "type": "su-failures",
            "severity": "medium",
            "count": su_failures,
            "recommendation": "Check who was trying to switch user with su.",
        })

    # User number 0 is root under another name.
    second_roots = sum(1 for line in other if re.search(
        r"useradd(?:\[\d+\])?: new user: name=[^,]*, UID=0,|usermod(?:\[\d+\])?: change user '[^']*' UID from '\d+' to '0'", line))
    if second_roots:
        suspicious.append({
            "type": "root-equivalent-account",
            "severity": "high",
            "count": second_roots,
            "recommendation": "An account with user number 0 has full control; remove it unless you made it.",
        })

    admin_rights_granted = sum(1 for line in other if re.search(r"(?:useradd|usermod|gpasswd)(?:\[\d+\])?: .*\b(?:add|added)\b(?!.*shadow group).*(?:group '(?:sudo|wheel)'|group (?:sudo|wheel)\b)", line))
    if admin_rights_granted:
        suspicious.append({
            "type": "admin-rights-granted",
            "severity": "high",
            "count": admin_rights_granted,
            "recommendation": "Confirm that this person should be an administrator.",
        })

    root_crontab = sum(1 for line in other if re.search(r"crontab(?:\[\d+\])?: \([\w.-]+\) REPLACE \(root\)", line))
    if root_crontab:
        suspicious.append({
            "type": "root-crontab-changed",
            "severity": "medium",
            "count": root_crontab,
            "recommendation": "Check what root is now scheduled to run.",
        })

    # Older kernels write "device eth0 entered ...", newer ones "... eth0: entered ...".
    # Also the ports that libvirt and Proxmox make each time a virtual machine starts.
    virtual = r"(?!veth|docker|br-|virbr|(?:vnet|tap|fwpr|fwln)\d)"
    sniffing = re.compile(rf"kernel: (?:.* )?(?:device {virtual}\S+|{virtual}[^\s:]+:) entered promiscuous mode")
    promiscuous = sum(1 for line in other if sniffing.search(line))
    if promiscuous:
        suspicious.append({
            "type": "promiscuous-interface",
            "severity": "medium",
            "count": promiscuous,
            "recommendation": "Something is reading all network traffic; confirm you started it.",
        })

    unsigned_module = sum(1 for line in other if re.search(r"kernel: .*module verification failed", line))
    if unsigned_module:
        suspicious.append({
            "type": "unsigned-kernel-module",
            "severity": "high",
            "count": unsigned_module,
            "recommendation": "Find out which module was loaded; rootkits arrive this way.",
        })

    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in suspicious)
    score = max(score, 0)

    return {
        "file": ", ".join(map(str, paths)),
        "lines": len(lines),
        "recognised": any(LOGIN_LOG.search(line) for line in lines),
        "ssh_failed": ssh_failed,
        "ssh_accepted": ssh_accepted,
        "sudo_commands": sudo_commands,
        "root_attempts": root_attempts,
        "top_sources": dict(source_counts.most_common(10)),
        "score": score,
        "findings": suspicious,
    }


def trusted(source, networks) -> bool:
    try:
        address = ipaddress.ip_address(str(source))
    except ValueError:
        return False
    # A server listening on IPv6 writes IPv4 clients as ::ffff:10.0.0.1.
    address = getattr(address, "ipv4_mapped", None) or address
    return any(address in network for network in networks)


def markdown_table(header, rows):
    cell = lambda value: str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(map(cell, row)) + " |" for row in rows]
    return "\n".join(lines)


def table_rows(report):
    return [[f["severity"], f["type"], f.get("source") or "", f.get("user") or "", f["recommendation"]]
            for f in report["findings"]]


def safe_cell(value):
    """Excel runs a cell that starts with = + - or @ as a formula, so text is quoted."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"-?\d+(\.\d+)?", text):
        return "'" + text
    return text


def write_csv(header, rows):
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(header)
    writer.writerows([safe_cell(value) for value in row] for row in rows)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline Linux authentication log baseline analyzer.")
    parser.add_argument("log", nargs="+", help="log files, or - for standard input")
    parser.add_argument("--burst", type=int, default=5)
    parser.add_argument("--window", type=float, metavar="MINUTES",
                        help="count a burst only when the attempts fall within this much time")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="as_json")
    output.add_argument("--markdown", action="store_true", help="a table for tickets and reports")
    output.add_argument("--csv", action="store_true", help="for spreadsheets")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                        help="lowest severity that gives exit status 1")
    parser.add_argument("--allow", action="append", default=[], metavar="CIDR", type=ipaddress.ip_network,
                        help="trusted network whose findings are left out (repeatable)")
    args = parser.parse_args(argv)
    if args.burst < 1:
        parser.error("--burst must be at least 1")
    if args.window is not None and not args.window > 0:
        parser.error("--window must be above 0")

    try:
        report = summarize([Path(name) for name in args.log], args.burst, args.allow,
                           None if args.window is None else args.window * 60)
        report["findings"] = [f for f in report["findings"] if not trusted(f.get("source"), args.allow)]
        report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[f["severity"]]
                                           for f in report["findings"]))
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if report["lines"] and not report["recognised"]:
        print("warning: no login, SSH or sudo lines found, so the score says nothing. "
              "This tool reads Linux authentication logs such as /var/log/auth.log.", file=sys.stderr)

    if args.as_json:
        print(json.dumps(report, indent=2))
    elif args.csv:
        write_csv(["severity", "finding", "source", "user", "action"], table_rows(report))
    elif args.markdown:
        print(markdown_table(["Severity", "Finding", "Source", "User", "What to do"], table_rows(report)))
    else:
        print(f"Log: {report['file']}")
        print(f"Lines: {report['lines']}")
        print(f"SSH failed: {report['ssh_failed']}")
        print(f"SSH accepted: {report['ssh_accepted']}")
        print(f"Sudo commands: {report['sudo_commands']}")
        print(f"Score: {report['score']}/100")
        for finding in report["findings"]:
            where = f" from {finding['source']}" if "source" in finding else ""
            if finding.get("user"):
                account = "".join(c for c in finding["user"] if c.isprintable())
                where += f" as {account}" if "source" in finding else f" on {account}"
            print(f"[{finding['severity']}] {finding['type']}{where} — {finding['recommendation']}")
    levels = {"high": {"high"}, "medium": {"high", "medium"},
              "low": {"high", "medium", "low"}, "never": set()}[args.fail_on]
    return 1 if any(item["severity"] in levels for item in report["findings"]) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
