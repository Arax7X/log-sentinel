#!/usr/bin/env python3
import argparse
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Optional


SSH_FAILED = re.compile(r"sshd(?:\[\d+\])?: (?:Failed \S+|Invalid user)", re.I)
SSH_ACCEPTED = re.compile(r"sshd(?:\[\d+\])?: Accepted ", re.I)
SUDO_COMMAND = re.compile(r"sudo(?:\[\d+\])?:.*COMMAND=", re.I)
SOURCE_IP = re.compile(r"\b(?:from\s+|rhost=)([0-9a-fA-F:.]+)\b")
ROOT_LOGIN = re.compile(r"(?:Failed|Invalid).*(?:root|user root)", re.I)


def parse_ip(value: str) -> Optional[str]:
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        return None


def summarize(path: Path, burst_threshold: int = 5) -> dict:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    ssh_failed = 0
    ssh_accepted = 0
    sudo_commands = 0
    root_attempts = 0
    source_counts = Counter()
    suspicious = []

    for line_number, line in enumerate(lines, 1):
        if SSH_FAILED.search(line):
            ssh_failed += 1
            if ROOT_LOGIN.search(line):
                root_attempts += 1
        if SSH_ACCEPTED.search(line):
            ssh_accepted += 1
        if SUDO_COMMAND.search(line):
            sudo_commands += 1

        for match in SOURCE_IP.finditer(line):
            ip = parse_ip(match.group(1))
            if ip:
                source_counts[ip] += 1

    for ip, count in source_counts.items():
        if count >= burst_threshold:
            suspicious.append({
                "type": "source-ip-burst",
                "severity": "high" if count >= burst_threshold * 2 else "medium",
                "source": ip,
                "count": count,
                "recommendation": "Review repeated authentication activity and apply rate limiting or access controls.",
            })

    if root_attempts:
        suspicious.append({
            "type": "root-login-attempt",
            "severity": "high",
            "count": root_attempts,
            "recommendation": "Disable direct root login and require named administrator accounts.",
        })

    if ssh_failed > ssh_accepted * 10 and ssh_failed >= burst_threshold:
        suspicious.append({
            "type": "failed-auth-dominance",
            "severity": "medium",
            "count": ssh_failed,
            "recommendation": "Review exposure and enable authentication throttling.",
        })

    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in suspicious)
    score = max(score, 0)

    return {
        "file": str(path),
        "lines": len(lines),
        "ssh_failed": ssh_failed,
        "ssh_accepted": ssh_accepted,
        "sudo_commands": sudo_commands,
        "root_attempts": root_attempts,
        "top_sources": dict(source_counts.most_common(10)),
        "score": score,
        "findings": suspicious,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline Linux authentication log baseline analyzer.")
    parser.add_argument("log")
    parser.add_argument("--burst", type=int, default=5)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()

    try:
        report = summarize(Path(args.log), args.burst)
    except (OSError, UnicodeDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Log: {report['file']}")
        print(f"Lines: {report['lines']}")
        print(f"SSH failed: {report['ssh_failed']}")
        print(f"SSH accepted: {report['ssh_accepted']}")
        print(f"Sudo commands: {report['sudo_commands']}")
        print(f"Score: {report['score']}/100")
        for finding in report["findings"]:
            print(f"[{finding['severity']}] {finding['type']} — {finding['recommendation']}")
    return 1 if any(item["severity"] == "high" for item in report["findings"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
