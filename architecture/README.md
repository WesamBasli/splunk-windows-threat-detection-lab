# Lab Architecture

## Overview

The lab implements an isolated Windows security monitoring
environment using VMware Workstation Pro, Ubuntu Server,
Windows 11 Enterprise, and Splunk Enterprise.

The architecture separates endpoint telemetry generation
from centralized ingestion, detection, and investigation.

## Network Architecture

```mermaid
flowchart TB
    HOST["Physical Windows Host<br/>192.168.77.1"]

    subgraph LAB["VMnet2 - Host-Only Network<br/>192.168.77.0/24"]
        SPLUNK["SOC-SPLUNK01<br/>Ubuntu Server<br/>192.168.77.10<br/>Splunk Enterprise"]
        WIN["WIN-ENDPOINT01<br/>Windows 11 Enterprise<br/>192.168.77.20"]

        SEC["Windows Security Logs"]
        SYS["Sysmon Logs"]
        PS["PowerShell Logs"]
        UF["Splunk Universal Forwarder"]

        WIN --- SEC
        WIN --- SYS
        WIN --- PS

        SEC --> UF
        SYS --> UF
        PS --> UF

        UF -->|"TCP 9997"| SPLUNK
    end

    HOST -->|"SSH - TCP 22"| SPLUNK
    HOST -->|"Splunk Web - TCP 8000"| SPLUNK
    HOST -.->|"VMware Console"| WIN
```

## System Inventory

| Component | SOC-SPLUNK01 | WIN-ENDPOINT01 |
|---|---|---|
| Operating system | Ubuntu Server 24.04 LTS | Windows 11 Enterprise Evaluation |
| IP address | 192.168.77.10 | 192.168.77.20 |
| Virtual CPUs | 4 | 4 |
| RAM | 12 GB | 6 GB |
| Virtual disk | 60 GB | 80 GB |
| Primary role | SIEM server | Monitored Windows endpoint |
| Network | VMnet2 | VMnet2 |

## Network Configuration

| Setting | Configuration |
|---|---|
| Hypervisor | VMware Workstation Pro 17.6.2 |
| Virtual network | VMnet2 |
| Network type | Host-only |
| Subnet | 192.168.77.0/24 |
| Physical host address | 192.168.77.1 |
| DHCP | Disabled |
| Guest default gateway | None |

## Authorized Network Communication

| Source | Destination | Port | Purpose |
|---|---|---|---|
| Physical host | SOC-SPLUNK01 | TCP 22 | SSH administration |
| Physical host | SOC-SPLUNK01 | TCP 8000 | Splunk Web |
| WIN-ENDPOINT01 | SOC-SPLUNK01 | TCP 9997 | Telemetry forwarding |

## Telemetry Pipeline

1. Windows generates authentication and security events.
2. Sysmon records endpoint process and system activity.
3. PowerShell logging records module and script block activity.
4. Splunk Universal Forwarder collects the configured event logs.
5. Events are transmitted to Splunk Enterprise.
6. Splunk indexes the events into dedicated security indexes.
7. SPL searches analyze endpoint activity.
8. Scheduled detection rules identify selected suspicious behaviors.
9. Alerts and dashboards support analyst investigation.

## Security Indexes

| Index | Data source |
|---|---|
| windows_security | Windows Security Event Log |
| windows_sysmon | Microsoft Sysmon Operational Log |
| windows_powershell | Windows PowerShell Operational Log |

## Security and Isolation Controls

- Dedicated host-only virtual network.
- Static IP addresses for both virtual machines.
- No configured guest default gateway.
- VMware DHCP disabled for VMnet2.
- Ubuntu UFW firewall with restricted inbound access.
- Windows Defender and Windows Firewall enabled.
- SSH key-based authentication.
- SSH password authentication disabled.
- Splunk Enterprise running under a dedicated non-root account.
- Splunk service managed through systemd.
- Windows Secure Boot and virtual TPM enabled.
- Shared folders, clipboard sharing, and drag-and-drop disabled.
- Host network forwarding and relevant Internet sharing settings checked.
- Virtual machine snapshots created before detection testing.

## Architecture Limitations

This is a controlled, single-endpoint educational SOC lab,
not a production enterprise deployment.

The host-only network includes the physical host and therefore
should not be described as a physically air-gapped environment.

Splunk forwarding uses standard TCP within the isolated lab.
Encrypted forwarding and production certificate management
were outside the scope of this implementation.

The environment uses synthetic security testing rather than
real malicious payloads or production user information.

## Supporting Evidence

### Host-Only Network Configuration

![Host-Only Network](../screenshots/01-Host-Only-Network.png)

### Network Isolation and Firewall Validation

![Network Isolation](../screenshots/14-Network-Isolation-and-Firewall.png)

**Validation context:** This screenshot was captured during
initial network connectivity and Windows firewall validation,
before the final Ubuntu firewall restrictions were applied.

Successful SSH connectivity from the Windows endpoint in
this screenshot represents the earlier configuration rather
than the final authorized communication policy documented above.

### Dedicated Splunk Security Indexes

![Security Indexes](../screenshots/18-Splunk-Custom-Security-Indexes.png)

### Validated Windows Telemetry Sources

![Telemetry Sources](../screenshots/36-All-Telemetry-Sources-Validated.png)

### Indexing Latency Validation

![Indexing Latency](../screenshots/37-Splunk-Indexing-Latency.png)

### Final Windows Endpoint Firewall Validation

The final connectivity tests confirmed that the Windows
endpoint could reach the Splunk receiving service on
TCP 9997, while access to SSH and Splunk Web on TCP
22 and TCP 8000 was unsuccessful as intended.

![Final Firewall Validation](../screenshots/22-Firewall-Windows-Endpoint-Validation.png)