# SOC Incident Investigation Report

## SOC-INC-001 - Encoded PowerShell Execution

## 1. Incident Summary

| Field | Value |
|---|---|
| Incident ID | SOC-INC-001 |
| Detection | DET-002 - Encoded PowerShell Execution |
| Incident date | December 21, 2026 |
| Alert time | 23:37 UTC |
| Severity | Medium |
| Affected endpoint | WIN-ENDPOINT01 |
| User | labadmin |
| Process ID | 6968 |
| MITRE ATT&CK technique | T1059.001 - PowerShell |
| Classification | Benign true positive |
| Status | Closed |

## 2. Executive Summary

A scheduled Splunk detection identified a Windows
PowerShell process launched with an encoded command.

The activity was investigated using Sysmon process
telemetry, PowerShell script block logging, process
correlation, file creation analysis, and baseline comparison.

The encoded command was confirmed to contain a harmless
output statement associated with an authorized laboratory
detection validation exercise.

The alert correctly identified the intended behavior.
No evidence of malicious activity was identified within
the available telemetry and investigation scope.

No containment or remediation was required.

## 3. Alert Description

DET-002 monitors Sysmon Event ID 1 for PowerShell
processes launched with encoded command arguments.

Encoded commands warrant investigation because encoding
can obscure command content during initial review.

However, encoded PowerShell execution alone does not
establish malicious intent.

The detection was intentionally designed to identify
the behavior rather than automatically classify it
as a confirmed compromise.

Detection source:

[DET-002 SPL Query](../detections/DET-002-Encoded-PowerShell-Execution.spl)

## 4. Investigation Objectives

- Confirm that the alerted process executed.
- Identify the decoded command content.
- Correlate process and script block telemetry.
- Examine associated process and file activity.
- Determine whether observed artifacts were suspicious.
- Compare findings against a wider activity baseline.
- Establish an evidence-supported incident classification.

## 5. Telemetry Sources

| Source | Event ID | Purpose |
|---|---|---|
| Sysmon | 1 | Process creation |
| Sysmon | 5 | Process termination |
| Sysmon | 11 | File creation |
| PowerShell Operational | 4104 | Script block logging |

## 6. Event Timeline

All timestamps below are UTC.

| Timestamp | Activity |
|---|---|
| 23:31:44.730 | Encoded PowerShell process created |
| 23:31:44.793 | PowerShell policy test script file created |
| 23:31:44.795 | PowerShell policy test module file created |
| 23:31:45.121 | Decoded script content recorded |
| 23:31:45.312 | Additional script block activity recorded |
| 23:37:00 | Scheduled Splunk alert triggered |

The decoded script was recorded approximately 391
milliseconds after the original process creation.

The alert occurred approximately 5 minutes and 15 seconds
after the process creation, consistent with the configured
scheduled search and delayed search window.

## 7. Process and Script Block Correlation

The investigation identified the following process:

| Field | Value |
|---|---|
| Process name | powershell.exe |
| Process ID | 6968 |
| Host | WIN-ENDPOINT01 |
| Process GUID | {23fa7b99-b6e0-6b29-4d04-000000000e00} |

Sysmon Event ID 1 recorded PowerShell execution using
the NoProfile and EncodedCommand arguments.

PowerShell Event ID 4104 subsequently recorded the
decoded script content:

```powershell
Write-Output 'SOC-LAB-DET002'
```

The command prints a laboratory identification marker.

Correlation was performed using the endpoint hostname,
process ID, and a restricted investigation time window.

This established the relationship between the encoded
process creation and its decoded script content.

### Supporting Evidence

![Cross-Source Investigation](../screenshots/99-DET002-Automated-Alert-Investigation.png)

## 8. Investigation Scope

The initial investigation examined activity between
23:30 and 23:35 UTC on December 21, 2026.

Sysmon activity associated with the alerted process
and potential direct child processes was reviewed.

| Observed activity | Event count |
|---|---:|
| Process creation | 1 |
| Process termination | 1 |
| File creation | 2 |
| Direct child process creation | 0 observed |

No associated network connection, DNS query, or registry
modification events were observed within this search scope.

These findings are limited to the configured Sysmon
telemetry, search criteria, and investigation time window.

They do not establish that unrelated endpoint activity
or unmonitored activity was absent.

Process GUID correlation was used to provide stronger
process identification within Sysmon telemetry.

## 9. File Creation Analysis

Two files were observed in the user's temporary directory:

```text
C:\Users\labadmin\AppData\Local\Temp\__PSScriptPolicyTest_*.ps1
C:\Users\labadmin\AppData\Local\Temp\__PSScriptPolicyTest_*.psm1
```

The files were created 63 and 65 milliseconds after
the PowerShell process started.

Both file creation events were associated with the
same Process GUID as the alerted process.

The filenames were consistent with PowerShell policy
test artifacts. Their presence alone was not treated
as proof of malicious activity or proof of safety.

A wider baseline comparison was performed to determine
whether equivalent artifacts appeared during ordinary
PowerShell execution.

### Supporting Evidence

![File Creation Investigation](../screenshots/101-DET002-File-Creation-Investigation.png)

## 10. Baseline Comparison

The investigation window was expanded to one hour:

- Start: December 21, 2026, 23:00 UTC
- End: December 22, 2026, 00:00 UTC

Three distinct PowerShell processes were identified
with matching policy test file creation activity.

| PowerShell execution type | Processes | Policy test files |
|---|---:|---:|
| Encoded PowerShell | 2 | 4 |
| Ordinary PowerShell | 1 | 2 |
| Total | 3 | 6 |

The ordinary PowerShell process generated the same
number of policy test files as each encoded process.

This supported the conclusion that the observed
file creation behavior was not unique to the
alerted encoded PowerShell execution.

The baseline was limited to a small laboratory
sample and was not treated as a comprehensive
enterprise behavioral baseline.

### Supporting Evidence

![PowerShell Baseline Comparison](../screenshots/102-DET002-PowerShell-Baseline-Comparison.png)

## 11. Reproducible Investigation Searches

### Correlate Sysmon and PowerShell Events

Use the date and time range December 21, 2026,
23:30 through 23:35 UTC.

```spl
(index=windows_sysmon OR index=windows_powershell)
host=WIN-ENDPOINT01
| rex "<EventID>(?<EventID>\d+)</EventID>"
| where (index="windows_sysmon" AND EventID=1) OR (index="windows_powershell" AND EventID=4104)
| rex "<Data Name='ProcessId'>(?<SysmonPID>\d+)</Data>"
| rex "<Execution[^>]*ProcessID='(?<PowerShellPID>\d+)'"
| eval ProcessId=coalesce(SysmonPID,PowerShellPID)
| search ProcessId=6968
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]*)</Data>"
| rex "<Data Name='ScriptBlockText'>(?<ScriptBlockText>[^<]*)</Data>"
| eval Activity=if(index="windows_sysmon","Process Creation","Script Block Logging")
| table _time host ProcessId index EventID Activity CommandLine ScriptBlockText
| sort _time
```

### Examine Associated File Creation

Use the same five-minute investigation time range.

```spl
index=windows_sysmon host=WIN-ENDPOINT01
| rex "<EventID>(?<EventID>\d+)</EventID>"
| search EventID=11
| rex "<Data Name='ProcessId'>(?<ProcessId>\d+)</Data>"
| search ProcessId=6968
| rex "<Data Name='Image'>(?<Image>[^<]*)</Data>"
| rex "<Data Name='TargetFilename'>(?<TargetFilename>[^<]*)</Data>"
| rex "<Data Name='ProcessGuid'>(?<ProcessGuid>[^<]*)</Data>"
| table _time host ProcessId Image TargetFilename ProcessGuid
| sort _time
```

### Compare Policy Test File Activity

Use the expanded one-hour investigation time range.

```spl
index=windows_sysmon host=WIN-ENDPOINT01
| rex "<EventID>(?<EventID>\d+)</EventID>"
| search EventID IN (1,11)
| rex "<Data Name='ProcessGuid'>(?<ProcessGuid>[^<]*)</Data>"
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]*)</Data>"
| rex "<Data Name='TargetFilename'>(?<TargetFilename>[^<]*)</Data>"
| where EventID=1 OR match(TargetFilename,"(?i)__PSScriptPolicyTest_")
| stats values(CommandLine) AS CommandLine count(eval(EventID=11)) AS PolicyTestFiles BY ProcessGuid
| where PolicyTestFiles>0
| sort - PolicyTestFiles
```

## 12. Final Classification

**Disposition: Benign True Positive**

The detection correctly identified encoded PowerShell
execution, satisfying its intended detection logic.

The decoded command was confirmed as an authorized,
harmless laboratory test.

Supporting telemetry did not identify evidence of
compromise within the investigated scope.

This was not classified as a detection false positive
because the monitored behavior actually occurred.

## 13. Response and Recommendations

### Response Actions

- Reviewed the automated detection result.
- Identified the associated endpoint and process.
- Correlated process creation with decoded script content.
- Investigated related file creation.
- Compared artifacts against ordinary PowerShell execution.
- Documented the investigation and final classification.
- Closed the simulated incident.

### Recommendations

- Retain the encoded PowerShell detection.
- Continue collecting PowerShell script block telemetry.
- Use Process GUID correlation for Sysmon investigations.
- Investigate encoded commands in their execution context.
- Expand behavioral baselines before implementing exclusions.
- Avoid blanket exclusions based only on policy test filenames.
- Review child processes, network activity, and additional
  endpoint telemetry when investigating future alerts.

## 14. Investigation Limitations

- A single Windows endpoint was monitored.
- The incident was a controlled detection validation exercise.
- The investigation relied on available collected telemetry.
- Process scope included the alerted process and direct
  child-process relationships, not a recursive enterprise hunt.
- The behavioral baseline covered one hour of laboratory activity.
- Memory forensics and disk imaging were outside the scope.
- Absence of observed suspicious events does not prove
  the absence of all potentially malicious activity.

## 15. Skills Demonstrated

- Security alert triage
- Splunk SPL investigation
- Windows endpoint log analysis
- Sysmon telemetry interpretation
- PowerShell script block analysis
- Cross-source event correlation
- Process GUID correlation
- File creation analysis
- Event timeline reconstruction
- Behavioral baseline comparison
- MITRE ATT&CK classification
- Incident reporting and documentation

## 16. Conclusion

The investigation demonstrated an end-to-end SOC
workflow, beginning with an automated detection and
ending with an evidence-supported incident disposition.

By correlating independent telemetry sources and
comparing suspicious-looking artifacts with ordinary
PowerShell activity, the investigation established
that the detected behavior was an authorized,
benign laboratory exercise.

The detection remained enabled because it correctly
identified its intended security-relevant behavior.