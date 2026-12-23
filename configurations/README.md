# Security Telemetry Configuration

## Overview

This directory documents the configuration used to
collect Windows security telemetry and forward it
to a centralized Splunk Enterprise server.

The example configuration files were reconstructed
from the validated laboratory settings.

They are not complete exports of the running systems
and should be reviewed before deployment.

## 1. Software and Infrastructure

| Component | Configuration |
|---|---|
| Hypervisor | VMware Workstation Pro 17.6.2 |
| SIEM operating system | Ubuntu Server 24.04 LTS |
| Endpoint operating system | Windows 11 Enterprise Evaluation |
| SIEM | Splunk Enterprise 10.9.0.3 |
| Forwarder | Splunk Universal Forwarder 10.9.0.3 |
| Endpoint telemetry | Microsoft Sysmon |
| Detection language | Splunk SPL |
| Dashboard | Splunk Dashboard Studio |

## 2. Splunk Enterprise Configuration

Splunk Enterprise was installed on the Ubuntu server
and operated under a dedicated non-root service account.

| Setting | Value |
|---|---|
| Hostname | SOC-SPLUNK01 |
| IP address | 192.168.77.10 |
| Installation directory | /opt/splunk |
| Service account | splunk |
| Service management | systemd |
| Systemd service | Splunkd.service |
| Splunk Web port | TCP 8000 |
| Forwarder receiving port | TCP 9997 |

Inbound access was restricted using the Ubuntu UFW firewall.

## 3. Dedicated Security Indexes

| Index | Maximum configured size | Purpose |
|---|---:|---|
| windows_security | 3000 MB | Windows authentication and security events |
| windows_sysmon | 6000 MB | Endpoint process and system telemetry |
| windows_powershell | 2000 MB | PowerShell operational telemetry |

Separate indexes were used to simplify searches,
telemetry validation, and data organization.

## 4. Universal Forwarder

The Splunk Universal Forwarder was installed on
WIN-ENDPOINT01 and configured to send telemetry
to SOC-SPLUNK01.

| Setting | Value |
|---|---|
| Endpoint address | 192.168.77.20 |
| Forwarding destination | 192.168.77.10:9997 |
| Service | SplunkForwarder |
| Service account | NT SERVICE\SplunkForwarder |
| Startup type | Automatic |

The forwarder service account was granted membership
in the Windows Event Log Readers group.

The event collection configuration was maintained
under a dedicated local Splunk application.

```text
C:\Program Files\SplunkUniversalForwarder\
etc\apps\TA-soc-lab-windows\local\inputs.conf
```

### Configuration Examples

- [Windows event log inputs](inputs.conf.example)
- [Forwarding destination](outputs.conf.example)

These examples contain no authentication credentials
or private keys.

Standard TCP forwarding was used within the isolated
laboratory. Production deployments require an
appropriate encrypted transport configuration.

## 5. Windows Security Auditing

Successful and failed logon auditing was enabled
and validated using Windows Security Event Log data.

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |

This telemetry supports authentication monitoring
and the DET-001 repeated failed logon detection.

Controlled failed authentication tests used a
nonexistent laboratory account.

## 6. Sysmon Configuration

Sysmon was installed using a custom laboratory
configuration.

The configuration used SHA256 hashing and selected
process, network, file, registry, and DNS telemetry.

Relevant telemetry included:

| Event ID | Description |
|---|---|
| 1 | Process creation |
| 3 | Network connection |
| 5 | Process termination |
| 11 | File creation |
| 12 | Registry object creation or deletion |
| 13 | Registry value modification |
| 22 | DNS query |

Process-related telemetry supported command-line
analysis, parent-child relationships, and Process
GUID correlation.

File creation collection focused on selected
directories relevant to endpoint investigation.

Registry monitoring included CurrentVersion Run
and RunOnce-related activity.

The original Sysmon XML is not reproduced in this
directory. This section documents the relevant
configuration coverage rather than claiming to
provide an exact export.

## 7. PowerShell Logging

Windows PowerShell operational logging was
configured to provide additional visibility
into script execution.

Enabled logging included:

- PowerShell module logging.
- PowerShell script block logging.

| Event ID | Description |
|---|---|
| 4103 | Module logging |
| 4104 | Script block logging |

Script block telemetry was correlated with Sysmon
process creation data during the encoded PowerShell
investigation.

Script logging can capture sensitive command content.
Only controlled laboratory activity was used for
the published investigation.

## 8. Field Extraction

Windows event logs were collected using XML rendering.

Custom SPL searches used regular expression field
extraction to obtain relevant event details.

Extracted fields included:

- EventID
- Image
- ParentImage
- CommandLine
- ParentCommandLine
- ProcessId
- ParentProcessId
- ProcessGuid
- ParentProcessGuid
- User
- TargetObject
- Details

The detection queries include their required
search-time field extractions.

## 9. Scheduled Detection Configuration

Five SPL detection rules were implemented using
scheduled Splunk alerts.

The detections used staggered schedules, delayed
search windows, and result-based alert triggering.

See the detection catalog for individual detection
logic, scheduling, validation results, and limitations.

[Detection Catalog](../detections/README.md)

## 10. Configuration Validation

The following checks were completed:

- Windows Security telemetry ingestion.
- Sysmon telemetry ingestion.
- PowerShell operational telemetry ingestion.
- Splunk indexing latency analysis.
- Post-reboot telemetry validation.
- Scheduled detection execution.
- Automated alert generation.
- Controlled detection tests.
- Negative-control testing for the discovery detection.
- Dashboard visualization and time-range validation.

### Telemetry Validation Evidence

![Telemetry Validation](../screenshots/36-All-Telemetry-Sources-Validated.png)

### Indexing Latency Evidence

![Indexing Latency](../screenshots/37-Splunk-Indexing-Latency.png)

### Detection Scheduler Evidence

![Scheduler Health](../screenshots/96-All-Detections-Scheduler-Health.png)

## 11. Reproduction Considerations

This configuration was designed for a small,
single-endpoint educational security laboratory.

Production implementations should independently
evaluate encryption, retention, access control,
credential management, resource requirements,
telemetry coverage, and detection tuning.

Passwords, SSH private keys, Splunk authentication
tokens, license files, and complete system
configuration exports are intentionally excluded.