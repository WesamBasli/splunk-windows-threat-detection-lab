# Windows Threat Detection and SOC Investigation with Splunk

An end-to-end cybersecurity home lab focused on
Security Operations Center (SOC) monitoring, detection
engineering, Windows telemetry analysis, and incident
investigation using Splunk Enterprise.

## Project Overview

This project implements a dedicated Windows security
monitoring environment in VMware Workstation Pro.

A Windows endpoint generates security telemetry that
is collected through Splunk Universal Forwarder and
analyzed centrally using Splunk Enterprise on Ubuntu Server.

Five custom SPL detection rules were developed,
mapped to MITRE ATT&CK techniques, validated through
controlled security tests, and deployed as automated
scheduled alerts.

The project also includes a six-panel SOC monitoring
dashboard, cross-source event correlation, behavioral
baseline analysis, and a documented incident investigation.

All security testing was performed within an isolated,
authorized educational laboratory using controlled,
non-malicious test activity.

## Project Highlights

| Metric | Result |
|---|---|
| Virtual machines | 2 |
| Windows telemetry sources | 3 |
| Dedicated security indexes | 3 |
| Custom SPL detection rules | 5 |
| Automated scheduled alerts | 5 |
| Recorded matching scheduled executions | 6 |
| Successful scheduler executions at final validation | 143 of 143 |
| SOC dashboard panels | 6 |
| Formal SOC incident investigations | 1 |
| Original documentation screenshots | 106 |
| Selected portfolio screenshots | 20 |

The scheduler results represent the observed laboratory
validation period and are not a production reliability
or detection accuracy measurement.

## SOC Monitoring Dashboard

![SOC Operations Dashboard](screenshots/106-SOC-Dashboard-Final-Overview.png)

The dashboard provides centralized visibility into:

- Windows telemetry volume.
- Detection activity.
- Successful and failed authentication activity.
- Frequently executed Windows processes.
- Detection scheduler health.
- Historical detection results.

The dashboard supports a shared time-range selection
across all six panels.

[Dashboard Studio JSON Source](dashboards/soc_windows_security_monitoring.json)

## Lab Architecture

```mermaid
flowchart LR
    HOST["Physical Windows Host"]

    subgraph LAB["Isolated VMware Host-Only Network"]
        WIN["Windows 11 Endpoint"]
        LOGS["Security / Sysmon / PowerShell"]
        UF["Universal Forwarder"]
        SPLUNK["Ubuntu / Splunk Enterprise"]
        DET["Scheduled SPL Detections"]
        DASH["SOC Dashboard"]

        WIN --> LOGS
        LOGS --> UF
        UF -->|"TCP 9997"| SPLUNK
        SPLUNK --> DET
        SPLUNK --> DASH
    end

    HOST -->|"SSH and Splunk Web"| SPLUNK
```

The environment uses a dedicated host-only network,
static IP addressing, restricted inbound firewall
access, SSH key authentication, and disabled VMware
shared-folder and clipboard functionality.

[Full Network Architecture Documentation](architecture/README.md)

## Technologies Used

| Technology | Application |
|---|---|
| Splunk Enterprise | SIEM, log indexing, searches, and alerting |
| Splunk Universal Forwarder | Windows event log collection |
| Splunk SPL | Detection engineering and investigation |
| Sysmon | Endpoint process and system telemetry |
| Windows Security Event Log | Authentication monitoring |
| PowerShell Operational Logging | Script execution analysis |
| MITRE ATT&CK | Detection technique mapping |
| Ubuntu Server | SIEM infrastructure |
| VMware Workstation Pro | Virtualization and lab isolation |
| Windows PowerShell | Configuration and controlled validation |

## Security Telemetry

Three Windows telemetry sources were successfully
onboarded and validated.

| Index | Telemetry |
|---|---|
| windows_security | Windows authentication and security events |
| windows_sysmon | Process, file, registry, network and DNS telemetry |
| windows_powershell | PowerShell operational and script block events |

![Validated Telemetry Sources](screenshots/36-All-Telemetry-Sources-Validated.png)

Telemetry ingestion, indexing latency, and collection
following system restarts were examined during validation.

[Telemetry and Configuration Documentation](configurations/README.md)

## Detection Engineering

Five custom SPL detections were implemented and
validated against controlled laboratory activities.

| ID | Detection | MITRE ATT&CK |
|---|---|---|
| DET-001 | Repeated Failed Windows Logons | T1110 |
| DET-002 | Encoded PowerShell Execution | T1059.001 |
| DET-003 | Windows Discovery Command Burst | T1033, T1082, T1016 |
| DET-004 | Script Host Spawning Command Shell | T1059.005, T1059.003, T1059.001 |
| DET-005 | Registry Run Key Modification | T1547.001 |

### Detection Source Files

- [DET-001 - Repeated Failed Windows Logons](detections/DET-001-Repeated-Failed-Windows-Logons.spl)
- [DET-002 - Encoded PowerShell Execution](detections/DET-002-Encoded-PowerShell-Execution.spl)
- [DET-003 - Windows Discovery Command Burst](detections/DET-003-Windows-Discovery-Command-Burst.spl)
- [DET-004 - Script Host Spawning Command Shell](detections/DET-004-Script-Host-Spawning-Command-Shell.spl)
- [DET-005 - Registry Run Key Modification](detections/DET-005-Registry-Run-Key-Modification.spl)

Each detection was tested manually and through
automated scheduled alert execution.

The detection catalog documents individual search
logic, schedule configuration, testing evidence,
and known limitations.

[Complete Detection Catalog](detections/README.md)

## Detection Validation

Detection validation included:

- Initial baseline searches.
- Controlled positive tests.
- Automated scheduled alert verification.
- Authentication event investigation.
- Cross-source PowerShell event correlation.
- Parent-child process reconstruction.
- Registry modification and cleanup verification.
- Negative-control testing of the discovery detection.
- Scheduler health analysis.

### Example: Process Tree Reconstruction

![Process Tree Reconstruction](screenshots/85-DET004-Process-Tree-Reconstruction.png)

### Example: Registry Activity Correlation

![Registry Process GUID Correlation](screenshots/98-DET005-ProcessGuid-Correlation.png)

### Example: Detection Scheduler Health

![Scheduler Validation](screenshots/96-All-Detections-Scheduler-Health.png)

At final dashboard validation, all 143 recorded
scheduler executions were successful, and six
scheduled executions returned matching results.

All five detection rules produced matching results
during controlled automated validation.

## SOC Incident Investigation

### SOC-INC-001 - Encoded PowerShell Execution

A scheduled alert identified encoded PowerShell
execution on the monitored Windows endpoint.

The investigation correlated Sysmon process creation
with PowerShell script block logging to establish
the decoded command content.

Additional analysis examined process-associated file
creation and compared the observed artifacts against
a wider PowerShell activity baseline.

| Investigation field | Finding |
|---|---|
| Alert | DET-002 |
| Severity | Medium |
| Endpoint | WIN-ENDPOINT01 |
| Process ID | 6968 |
| Classification | Benign true positive |
| Disposition | Closed |
| Containment | Not required |

The detection correctly identified the targeted
behavior. The decoded script was confirmed as
an authorized, harmless laboratory test.

No evidence of compromise was identified within
the available telemetry and investigation scope.

![Cross-Source PowerShell Investigation](screenshots/99-DET002-Automated-Alert-Investigation.png)

[Read the Complete SOC Investigation Report](investigations/SOC-INC-001-Encoded-PowerShell.md)

The report includes:

- Executive summary.
- Detection context.
- Event timeline.
- Process and script block correlation.
- File creation analysis.
- Behavioral baseline comparison.
- Reproducible investigation searches.
- Incident classification.
- Response recommendations.
- Investigation limitations.

## Repository Structure

```text
.
|-- README.md
|-- architecture/
|   `-- README.md
|-- configurations/
|   |-- README.md
|   |-- inputs.conf.example
|   `-- outputs.conf.example
|-- dashboards/
|   `-- soc_windows_security_monitoring.json
|-- detections/
|   |-- README.md
|   `-- Five SPL detection files
|-- investigations/
|   `-- SOC-INC-001-Encoded-PowerShell.md
`-- screenshots/
    `-- 20 selected evidence screenshots
```

## Skills Demonstrated

- SIEM installation and administration.
- Windows security telemetry onboarding.
- Security log analysis and SPL development.
- Detection engineering and validation.
- MITRE ATT&CK technique mapping.
- Automated alert configuration.
- SOC alert triage and incident investigation.
- Cross-source security event correlation.
- Parent-child process analysis.
- Process GUID correlation.
- Behavioral baseline comparison.
- SOC dashboard development.
- Virtual network isolation and system configuration.
- Technical security documentation.

## Limitations and Future Improvements

This project is a single-endpoint educational
laboratory and does not represent a production
enterprise SOC deployment.

The detection tests used controlled activity rather
than actual malicious payloads.

Potential future improvements include:

- Expanding monitoring to additional endpoints.
- Implementing encrypted log forwarding.
- Developing additional ATT&CK-mapped detections.
- Expanding behavioral baselines.
- Introducing alert suppression and tuning.
- Integrating additional security telemetry sources.
- Evaluating detection coverage against more varied
  authorized security test scenarios.

## References

- [Splunk Documentation](https://help.splunk.com/)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft PowerShell Documentation](https://learn.microsoft.com/en-us/powershell/)
- [MITRE ATT&CK](https://attack.mitre.org/)

## Author

Wesam Basli

B.S. Cybersecurity Student - University of South Florida

Independent cybersecurity home lab and portfolio project.