#!/usr/bin/env python3
"""Analyze synthetic/Linux-style authentication logs for suspicious login activity."""

import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

FAILED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]: "
    r"Failed password for (?:(?:invalid user)\s+)?(?P<username>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SUCCESS_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]: "
    r"Accepted password for (?P<username>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SUSPICIOUS_USERS = {"root", "admin", "test", "oracle", "postgres", "guest"}
MONTHS = {name: number for number, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def parse_timestamp(match):
    """Convert a syslog timestamp into a datetime using the current year."""
    month = MONTHS[match.group("month")]
    day = int(match.group("day"))
    clock = match.group("time")
    return datetime.strptime(
        f"{datetime.now().year}-{month:02d}-{day:02d} {clock}",
        "%Y-%m-%d %H:%M:%S"
    )


def analyze_log(log_path, threshold=5, window_minutes=5, off_hours_start=22, off_hours_end=6):
    """Read a log and return parsed events plus a list of security findings."""
    events = []
    unparsed = 0

    with open(log_path, "r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            line = line.strip()
            failed = FAILED_RE.search(line)
            successful = SUCCESS_RE.search(line)

            if failed:
                events.append({
                    "time": parse_timestamp(failed),
                    "ip": failed.group("ip"),
                    "username": failed.group("username"),
                    "status": "FAILED",
                    "signature": "Invalid user" if "invalid user" in line.lower() else "Failed password"
                })
            elif successful:
                events.append({
                    "time": parse_timestamp(successful),
                    "ip": successful.group("ip"),
                    "username": successful.group("username"),
                    "status": "SUCCESS",
                    "signature": "Successful login"
                })
            elif "sshd[" in line:
                unparsed += 1

    failures = [event for event in events if event["status"] == "FAILED"]
    by_ip = Counter(event["ip"] for event in failures)
    by_user = Counter(event["username"] for event in failures)
    by_pair = defaultdict(list)

    for event in failures:
        by_pair[(event["ip"], event["username"])].append(event["time"])

    findings = []
    for (ip, username), times in sorted(by_pair.items()):
        times.sort()
        if len(times) >= threshold:
            findings.append({
                "severity": "HIGH",
                "type": "Repeated failed logins",
                "ip": ip,
                "username": username,
                "count": len(times),
                "details": f"{len(times)} failed attempts for this account and IP"
            })

        if username.lower() in SUSPICIOUS_USERS:
            findings.append({
                "severity": "MEDIUM",
                "type": "Sensitive/common account targeted",
                "ip": ip,
                "username": username,
                "count": len(times),
                "details": f"Attempts targeted the commonly abused account '{username}'"
            })

        for index, first_time in enumerate(times):
            end_time = first_time + timedelta(minutes=window_minutes)
            count_in_window = sum(first_time <= item <= end_time for item in times)
            if count_in_window >= threshold:
                findings.append({
                    "severity": "HIGH",
                    "type": "Rapid sequential attempts",
                    "ip": ip,
                    "username": username,
                    "count": count_in_window,
                    "details": f"{count_in_window} failures within {window_minutes} minutes"
                })
                break

    for event in failures:
        hour = event["time"].hour
        is_off_hours = (
            hour >= off_hours_start or hour < off_hours_end
            if off_hours_start > off_hours_end
            else off_hours_start <= hour < off_hours_end
        )
        if is_off_hours:
            findings.append({
                "severity": "LOW",
                "type": "Off-hours login failure",
                "ip": event["ip"],
                "username": event["username"],
                "count": 1,
                "details": f"Failed login at {event['time'].strftime('%H:%M:%S')}"
            })

        if event["signature"] == "Invalid user":
            findings.append({
                "severity": "MEDIUM",
                "type": "Invalid username signature",
                "ip": event["ip"],
                "username": event["username"],
                "count": 1,
                "details": "The log records an attempt using an invalid username"
            })

    return {
        "events": events,
        "failures": failures,
        "by_ip": by_ip,
        "by_user": by_user,
        "findings": findings,
        "unparsed": unparsed,
        "threshold": threshold,
        "window_minutes": window_minutes,
    }


def build_report(results, source_name):
    """Create a readable Markdown incident report."""
    findings = results["findings"]
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings = sorted(findings, key=lambda item: severity_order[item["severity"]])

    lines = [
        "# Authentication Log Security Report",
        "",
        f"**Source file:** `{source_name}`",
        f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Summary",
        "",
        f"- Total parsed events: **{len(results['events'])}**",
        f"- Failed login attempts: **{len(results['failures'])}**",
        f"- Unique source IPs with failures: **{len(results['by_ip'])}**",
        f"- Security findings: **{len(findings)}**",
        f"- Unrecognized SSH log lines: **{results['unparsed']}**",
        "",
        "## Failed attempts by source IP",
        "",
        "| Source IP | Failed attempts |",
        "|---|---:|",
    ]
    if results["by_ip"]:
        lines.extend(f"| {ip} | {count} |" for ip, count in sorted(results["by_ip"].items()))
    else:
        lines.append("| None | 0 |")

    lines += [
        "",
        "## Failed attempts by username",
        "",
        "| Username | Failed attempts |",
        "|---|---:|",
    ]
    if results["by_user"]:
        lines.extend(f"| {user} | {count} |" for user, count in sorted(results["by_user"].items()))
    else:
        lines.append("| None | 0 |")

    lines += ["", "## Findings", ""]
    if findings:
        lines += [
            "| Severity | Finding | Source IP | Username | Count | Details |",
            "|---|---|---|---|---:|---|",
        ]
        for item in findings:
            details = item["details"].replace("|", "/")
            lines.append(
                f"| {item['severity']} | {item['type']} | {item['ip']} | "
                f"{item['username']} | {item['count']} | {details} |"
            )
    else:
        lines.append("No suspicious patterns were detected using the configured rules.")

    lines += [
        "",
        "## Recommended actions",
        "",
        "- Review repeated failures and verify whether the source IP is expected.",
        "- Check whether targeted usernames are valid accounts.",
        "- Consider multi-factor authentication and strong password policies.",
        "- Review off-hours activity against the organization's normal schedule.",
        "",
        "## Detection notes",
        "",
        f"- Repeated-attempt threshold: {results['threshold']} failures.",
        f"- Rapid-attempt window: {results['window_minutes']} minutes.",
        "- Off-hours window: 22:00–06:00 by default.",
        "- This report analyzes the supplied log only; findings are indicators for review, not proof of compromise.",
        "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Linux-style authentication logs for suspicious failed logins."
    )
    parser.add_argument("--log", required=True, help="Path to a synthetic or authorized authentication log")
    parser.add_argument("--output", default="security_report.md", help="Output Markdown report path")
    parser.add_argument("--threshold", type=int, default=5, help="Failed-attempt threshold (default: 5)")
    parser.add_argument("--window", type=int, default=5, help="Rapid-attempt window in minutes (default: 5)")
    args = parser.parse_args()

    if args.threshold < 2 or args.window < 1:
        parser.error("--threshold must be at least 2 and --window must be at least 1")

    log_path = Path(args.log)
    if not log_path.is_file():
        parser.error(f"Log file not found: {log_path}")

    results = analyze_log(log_path, args.threshold, args.window)
    report = build_report(results, log_path.name)
    Path(args.output).write_text(report, encoding="utf-8")

    print("\nAUTHENTICATION LOG MONITOR")
    print("=" * 60)
    print(f"Log file              : {log_path}")
    print(f"Parsed events         : {len(results['events'])}")
    print(f"Failed login attempts : {len(results['failures'])}")
    print(f"Unique source IPs     : {len(results['by_ip'])}")
    print(f"Security findings     : {len(results['findings'])}")
    print(f"Unrecognized SSH lines: {results['unparsed']}")
    print("-" * 60)
    print(f"Report saved to       : {args.output}")
    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()
