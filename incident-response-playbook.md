# SOC playbook: Investigating suspicious SSH sign-ins

A defensive practice guide for the fictional dataset in the [SOC investigation lab](https://github.com/UlviHasimov/soc-investigation-lab). This is not a real incident or a substitute for an organization’s response procedures.

## Scenario
A monitoring system flags repeated failed SSH logins from the same source. The question is whether the activity is expected, whether any account was accessed and what the team should do next. All addresses below are documentation examples.

## 1. Triage

- Record the alert time, host, source address, targeted account names and detection rule.
- Confirm the log source, time zone and coverage. Look for missing records or clock differences.
- Check whether the source is a known administrator, approved scanner, VPN or automation host.
- Treat a burst of failures as a lead rather than proof of compromise.

## 2. Investigate

1. Review the original authentication events around the alert, including successful and failed logins from the same source and to the same accounts.
2. Compare targeted users and source addresses with the organization’s asset inventory, identity provider and change records.
3. If a login succeeded, verify whether it was expected. Examine relevant session and host activity using approved tools and procedures.
4. Check for related alerts or similar activity on other systems. Preserve timestamps and log references for each finding.
5. Record what is confirmed, what remains unknown and the evidence supporting each conclusion.

### Example timeline — fictional

| Time | Event | Interpretation |
|---|---|---|
| 09:00–09:04 | Five failed logins from 192.0.2.10 against several usernames | Meets the example threshold; requires context |
| 09:05 | Successful key login from 198.51.100.5 for alice | Separate source; legitimacy and relationship are unknown |
| 09:15 | One failure from 203.0.113.8 | Below threshold; assess context if relevant |

## 3. Response and escalation

If findings suggest unauthorized activity, notify the designated incident handler. Contain according to the organization’s playbook: possible steps include restricting access, disabling a confirmed compromised credential or isolating a host. Coordinate before action because containment can interrupt legitimate work or destroy evidence. Preserve relevant records and document who performed each action and when.

## 4. Closeout checklist

- [ ] Evidence and time range documented
- [ ] Legitimate administrative activity checked
- [ ] Successful logins assessed in context
- [ ] Escalation and containment decisions recorded
- [ ] Monitoring, hardening and follow-up actions assigned
- [ ] Uncertainty and limitations stated

## Sample handoff

> **Status:** Investigating. Five failed SSH sign-ins from one documentation address in four minutes. A separate successful sign-in exists in the sample; no relationship is established. **Next:** validate approved activity and inspect associated records. **Confidence:** Low until additional evidence is reviewed.

The companion Python analyzer is a triage aid for a narrow traditional syslog format; it can miss events and should not be the only source used in an investigation.
