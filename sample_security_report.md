# Authentication Log Security Report

**Source file:** `sample_auth.log`
**Generated:** 2026-12-05 08:38:29

## Summary

- Total parsed events: **10**
- Failed login attempts: **9**
- Unique source IPs with failures: **3**
- Security findings: **10**
- Unrecognized SSH log lines: **0**

## Failed attempts by source IP

| Source IP | Failed attempts |
|---|---:|
| 192.0.2.10 | 5 |
| 198.51.100.23 | 3 |
| 203.0.113.8 | 1 |

## Failed attempts by username

| Username | Failed attempts |
|---|---:|
| admin | 2 |
| guest | 1 |
| nivisha | 5 |
| root | 1 |

## Findings

| Severity | Finding | Source IP | Username | Count | Details |
|---|---|---|---|---:|---|
| HIGH | Repeated failed logins | 192.0.2.10 | nivisha | 5 | 5 failed attempts for this account and IP |
| HIGH | Rapid sequential attempts | 192.0.2.10 | nivisha | 5 | 5 failures within 5 minutes |
| MEDIUM | Sensitive/common account targeted | 198.51.100.23 | admin | 2 | Attempts targeted the commonly abused account 'admin' |
| MEDIUM | Sensitive/common account targeted | 198.51.100.23 | root | 1 | Attempts targeted the commonly abused account 'root' |
| MEDIUM | Sensitive/common account targeted | 203.0.113.8 | guest | 1 | Attempts targeted the commonly abused account 'guest' |
| MEDIUM | Invalid username signature | 198.51.100.23 | admin | 1 | The log records an attempt using an invalid username |
| MEDIUM | Invalid username signature | 198.51.100.23 | admin | 1 | The log records an attempt using an invalid username |
| LOW | Off-hours login failure | 198.51.100.23 | admin | 1 | Failed login at 02:15:10 |
| LOW | Off-hours login failure | 198.51.100.23 | admin | 1 | Failed login at 02:15:30 |
| LOW | Off-hours login failure | 198.51.100.23 | root | 1 | Failed login at 02:16:00 |

## Recommended actions

- Review repeated failures and verify whether the source IP is expected.
- Check whether targeted usernames are valid accounts.
- Consider multi-factor authentication and strong password policies.
- Review off-hours activity against the organization's normal schedule.

## Detection notes

- Repeated-attempt threshold: 5 failures.
- Rapid-attempt window: 5 minutes.
- Off-hours window: 22:00–06:00 by default.
- This report analyzes the supplied log only; findings are indicators for review, not proof of compromise.
