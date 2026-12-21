# SOC Investigation Lab: SSH Authentication Triage

A defensive learning project that turns traditional Linux SSH authentication logs into a short analyst report. It counts failed and accepted logins, summarizes targeted accounts, and flags repeated failures from one IP within a configurable time window.

**Scenario:** The included data is fictional. A test host records multiple failed SSH logins from `192.0.2.10`; the analyst distinguishes that pattern from isolated failures and a separate successful login. Addresses are reserved for documentation and do not identify real attackers.

## Run

Python 3 is the only requirement; no packages or network access are needed.

```bash
python3 analyze.py sample-auth.log --year 2026 --output sample-report.md
```

For structured output suitable for other tools, choose JSON:

```bash
python3 analyze.py sample-auth.log --year 2026 --format json --output sample-report.json
```

[View the sample JSON report](sample-report.json). Timestamps have no time zone because this log format does not include one. Keep real logs and generated reports private.

Optional `--threshold` and `--window-minutes` change the default rule of five failures in ten minutes. Traditional syslog entries omit the year, so `--year` is required. Run `python3 analyze.py --help` for options.

## Investigation

1. Review the report and find the source that crossed the threshold.
2. Examine its accounts, original lines and any successful logins in the surrounding period.
3. Compare with known administrative activity and follow the relevant incident response process.

The report is a triage aid, not a verdict. Read [the example investigation](investigation.md) and [the generated sample report](sample-report.md). The parser currently supports a limited traditional SSH syslog format; see the report's limitations. Only analyze data you are authorized to access, and avoid publishing real logs or sensitive information.

## Tests

```bash
python3 -m unittest -v
```

## Analyst playbook

[Read the incident response playbook](incident-response-playbook.md) for a step-by-step triage, a fictional timeline, response considerations and an analyst handoff. The project uses fictional events and documentation IP addresses.

## Automated checks

Python tests run locally and through GitHub Actions on changes. For an interactive companion visualization, [open the security monitoring demo](https://ulvihasimov.github.io/cybersecurity-portfolio-labs/dashboard.html).


## Evidence and handoff exercise

Use the [evidence and analyst handoff guide](EVIDENCE-HANDOFF.md) to practice documenting observations, uncertainty, evidence handling, and next steps for the fictional scenario.
