# Sample investigation

**Scenario:** Fictional SSH logs for a test host, 12 November 2026. All addresses are reserved for documentation.

**Finding:** `192.0.2.10` generated five failed login attempts across three account names in four minutes, reaching the configured alert threshold. `203.0.113.8` had one failure and did not trigger the rule. A separate public-key login from `198.51.100.5` succeeded; the sample does not establish a connection between that login and the failures.

**Assessment:** Repeated failures warrant investigation, but they do not prove compromise or malicious intent. The sample does not show a successful login from the alerted address.

**Next steps:** Verify whether the activity is expected, check the full logs and identity records for the same period, assess any successful access, and preserve evidence under the incident response process.

**Scope:** This is a learning simulation, not an actual incident or employment experience.
