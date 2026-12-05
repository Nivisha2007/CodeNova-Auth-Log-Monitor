# CodeNova Task 4: Authentication Log Failure & Brute-Force Monitor

A beginner-friendly Python command-line tool that analyzes **synthetic or authorized Linux-style authentication logs** and reports suspicious login patterns.

## Features

- Parses SSH authentication log entries for failed and successful logins.
- Counts failed attempts grouped by source IP address and username.
- Flags repeated failed attempts using a configurable threshold.
- Detects rapid sequential attempts within a configurable time window.
- Highlights off-hours failures (22:00–06:00 by default).
- Flags invalid usernames and commonly targeted account names.
- Generates a readable Markdown security incident report.
- Uses only Python's standard library.

## Technology

- Python 3
- `re` for log pattern matching
- `datetime` for time-window analysis
- `collections` for counting and grouping
- `argparse` for command-line options
- `pathlib` for file handling

## Project structure

```text
CodeNova_Task4_Auth_Log_Monitor/
├── auth_log_monitor.py
├── sample_auth.log
├── README.md
└── tests/
    └── test_auth_log_monitor.py
```

## Requirements

Python 3. No third-party packages are required.

## Run the analyzer

Open a terminal in this project folder and run:

```bash
python auth_log_monitor.py --log sample_auth.log
```

The tool prints a short summary and creates `security_report.md`.

## Optional settings

Change the failed-attempt threshold and time window:

```bash
python auth_log_monitor.py --log sample_auth.log --threshold 4 --window 3 --output report.md
```

- `--threshold`: number of failures that triggers repeated-attempt detection (default: 5).
- `--window`: rapid-attempt window in minutes (default: 5).
- `--output`: report filename (default: `security_report.md`).

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Log format

The parser supports common Linux SSH authentication messages such as:

```text
Dec  5 02:15:10 lab-server sshd[1301]: Failed password for invalid user admin from 198.51.100.23 port 51001 ssh2
Dec  5 10:30:00 lab-server sshd[1401]: Accepted password for nivisha from 192.0.2.15 port 52001 ssh2
```

The included `sample_auth.log` is synthetic. The IP ranges used in it are reserved for documentation and examples; they are not real public client addresses.

## Detection rules

| Rule | Default behavior |
|---|---|
| Repeated failures | 5 or more failures for the same IP and username |
| Rapid attempts | 5 or more failures within 5 minutes |
| Off-hours | Failures between 22:00 and 06:00 |
| Invalid username | Log message contains `invalid user` |
| Common account target | Names such as `root`, `admin`, `test`, `guest` |

These are simple defensive indicators. An alert is not proof that an account was compromised. Adjust off-hours rules to match the environment being analyzed.

## Ethical use

Use this tool only with synthetic logs or logs you are authorized to inspect. Do not upload real authentication logs containing usernames, IP addresses, hostnames, or other private information to a public repository. The sample data in this project is synthetic.

## Learning outcomes

This project demonstrates log parsing, regular expressions, timestamp handling, aggregation, threshold-based anomaly detection, and automated report generation.
