# SSH authentication triage report

- Input: `sample-auth.log`
- Assumed year: 2026
- Detection rule: 5 failures from one IP within 10 minutes
- Parsed SSH events: 7; unparsed/other lines: 1

## Observations

- **192.0.2.10**: 5 failed, 0 accepted; targeted accounts: root (3), admin (1), test (1).
- **203.0.113.8**: 1 failed, 0 accepted; targeted accounts: alice (1).

## Successful sign-ins

- 2026-11-12 09:05:00: **alice** from **198.51.100.5** (input line 6). Verify whether this sign-in was expected.

## Alerts

- **192.0.2.10**: 5 failures from 2026-11-12 09:00:00 to 2026-11-12 09:04:00; threshold reached at input line 5.

## Analyst next steps

- Check original records and related login activity; an alert is a lead, not proof of an attack.
- Confirm whether source addresses and accounts are expected. Investigate successful logins in context.
- If suspicious, follow the incident response process and preserve relevant evidence.

## Limitations

Supports traditional English syslog SSH login lines only. It does not parse journal JSON, compressed logs, time zones or year rollover. Logs may be incomplete or altered. Use only logs you are authorized to review.
