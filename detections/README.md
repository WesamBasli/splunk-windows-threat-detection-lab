# Detection Engineering Catalog

Five custom Splunk SPL detection rules were developed, tested,
and automated in an isolated Windows security monitoring lab.

All detections use search-time field extraction from XML-rendered
Windows event logs.

## Detection Coverage

| ID | Detection | MITRE ATT&CK | Data Source |
|---|---|---|---|
| DET-001 | Repeated Failed Windows Logons | T1110 | Windows Security 4625 |
| DET-002 | Encoded PowerShell Execution | T1059.001 | Sysmon 1 |
| DET-003 | Windows Discovery Command Burst | T1033, T1082, T1016 | Sysmon 1 |
| DET-004 | Script Host Spawning Command Shell | T1059.005, T1059.003, T1059.001 as applicable | Sysmon 1 |
| DET-005 | Registry Run Key Modification | T1547.001 | Sysmon 13 |

## Detection Logic and Limitations

### DET-001
Identifies three or more failed authentication events for the same
host and target username in a fixed five-minute time bucket.

Limitations: Legitimate authentication failures can trigger the rule.
The threshold is intentionally low for lab validation. Activity
crossing time bucket boundaries may not meet the threshold.

### DET-002
Identifies PowerShell processes launched with EncodedCommand or enc
arguments. PowerShell Event ID 4104 provides script-content context
during investigation.

Limitations: Encoded commands are not inherently malicious.
Alternative argument forms and other execution methods are not
covered by this search.

### DET-003
Identifies three distinct discovery technique categories executed
under the same parent process, host, and user within five minutes.

Limitations: Legitimate administrative activity may match.
Discovery commands outside the monitored executable list,
across different parent processes, or across time buckets
may not be detected.

### DET-004
Identifies Windows Script Host processes spawning command shells
or PowerShell.

Limitations: Legitimate scripting and administrative automation
may exhibit the same process relationships.

### DET-005
Identifies Sysmon registry value modifications under CurrentVersion
Run and RunOnce registry paths.

Limitations: Legitimate software installation and configuration
may modify these locations. Registry modification does not prove
successful persistence. Coverage depends on Sysmon configuration.

## Scheduled Alert Configuration

| Detection | Cron Schedule | Earliest | Latest |
|---|---|---|---|
| DET-001 | 1-59/5 * * * * | -6m@m | -1m@m |
| DET-002 | 2-59/5 * * * * | -7m@m | -2m@m |
| DET-003 | 3-59/5 * * * * | -8m@m | -3m@m |
| DET-004 | 4-59/5 * * * * | -9m@m | -4m@m |
| DET-005 | */5 * * * * | -10m@m | -5m@m |

All five searches run every five minutes with staggered execution
times and delayed search windows to accommodate ingestion latency.

Common configuration:

- Severity: Medium
- Trigger condition: Number of results greater than zero
- Trigger mode: Once
- Alert expiration: 24 hours
- Alert action: Add to Triggered Alerts
- Throttling: Disabled
- Permissions: Shared in App

## Validation Summary

All five detection rules were successfully tested using benign,
authorized activity generated within the isolated lab.

Six automated matching runs were observed, including two
intentional tests of DET-001.

DET-003 was additionally tested using a negative control:
repeated execution of a single discovery category did not satisfy
the three-category detection threshold.

DET-005 cleanup was verified through registry deletion telemetry
and ProcessGuid correlation.

The observed scheduler success rate was 100% across 143 recorded
executions in the final dashboard evidence. This represents the
observed lab test period, not a production reliability guarantee.

## Evidence

- [Automated detection alerts](../screenshots/94-DET005-Automated-Alert-Triggered.png)
- [Scheduler health](../screenshots/96-All-Detections-Scheduler-Health.png)
- [Discovery negative control](../screenshots/81-DET003-Negative-Control-Validation.png)
- [PowerShell investigation](../screenshots/99-DET002-Automated-Alert-Investigation.png)
- [Final SOC dashboard](../screenshots/106-SOC-Dashboard-Final-Overview.png)

## Scope

These detections are educational lab implementations, not
production-ready detection rules. Real-world deployment would
require environment-specific baselining, broader coverage,
false-positive tuning, and continuous validation.

The Windows account SID in screenshot 95 has been redacted for privacy. The original technical findings remain unchanged.
