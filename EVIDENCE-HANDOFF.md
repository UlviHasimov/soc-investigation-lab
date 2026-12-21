# Evidence and handoff: SSH triage exercise

This worksheet uses the fictional log sample in this repository. It is a practice example, not a real incident or professional engagement. Do not copy real credentials, personal information, or production logs into a public repository.

## 1. Establish scope

- Identify the host, log source, collection period, and the person responsible for the system.
- Record the time zone and how the year was determined. Traditional syslog entries omit both; the analyzer requires an explicit year but cannot infer a time zone.
- Note whether the available logs are complete and whether other relevant sources are missing.

## 2. Record the observed facts

In the sample, five failed SSH attempts from `192.0.2.10` occur between 09:00 and 09:04 on 12 November 2026. They involve the `admin`, `root`, and `test` account names. The sample also includes a successful login from `198.51.100.5`; that is a different address and a relationship is not established by these events alone. Addresses are reserved for documentation.

The threshold is a reason to investigate, not proof of malicious activity or compromise. Distinguish the facts above from hypotheses until additional evidence supports them.

## 3. Preserve and correlate

Follow the organization's policies and collect only evidence you are authorized to handle. Preserve the relevant original records and document where they came from, who collected them, when they were collected, and any handling or transfer. Review authentication context and additional records over the relevant period; do not assume one log contains the full story.

## 4. Prepare an analyst handoff

- **Observation:** Five failures from one source within four minutes, involving three account names.
- **Uncertainty:** The source's owner, intent, authorization, and any connection to other events are unknown.
- **Next step:** Verify whether the activity was expected, review surrounding authorized records, and escalate through the designated process if warranted.
- **Limitations:** Fictional sample, narrow parser, incomplete context and no time zone in traditional syslog.

To explore a related visual workflow, use [Sentinel Desk](https://ulvihasimov.github.io/sentinel-desk/). It can import a JSON report from the analyzer, but requires an explicit UTC choice for timestamps without an offset. Only make that choice when the source's time zone is known to be UTC. [Incident Tabletop](https://ulvihasimov.github.io/incident-tabletop/) provides separate fictional response exercises.
