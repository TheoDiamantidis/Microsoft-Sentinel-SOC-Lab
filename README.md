# Cloud SIEM & Threat Detection Home Lab (Microsoft Sentinel & Defender XDR)

## Overview
This project demonstrates an end-to-end Security Operations Center (SOC) detection and incident response workflow built in Microsoft Azure. The objective was to deploy a cloud-native SIEM environment, ingest Windows Security Event telemetry, simulate an RDP brute-force attack, and engineer automated detection rules mapped to the MITRE ATT&CK framework.

## Architecture & Tools Used
* **Cloud Platform:** Microsoft Azure
* **SIEM / XDR:** Microsoft Sentinel & Microsoft Defender XDR
* **Telemetry Ingestion:** Azure Monitor Agent (AMA) & Data Collection Rules (DCR)
* **Target Host:** Windows 11 Pro Virtual Machine (`Victim-Win11`)
* **Query Language:** Kusto Query Language (KQL)
* **Framework:** MITRE ATT&CK (`T1110` – Brute Force / Credential Access)

---

## Lab Implementation Steps

### 1. Telemetry Ingestion & Data Collection Rule (DCR)
Provisioned a Log Analytics Workspace connected to Microsoft Sentinel and deployed a Windows 11 VM. Configured a Data Collection Rule (`Win-Events-DCR`) via the Azure Monitor Agent (AMA) to forward Windows Security Event Logs (Audit Success & Audit Failure) to the SIEM workspace.

![DCR Configuration](01-dcr-configuration.png)

### 2. Attack Simulation & KQL Threat Hunting
Simulated an external RDP brute-force attack against the target VM's public endpoint, generating Windows Security **Event ID 4625** (*An account failed to log on*). Authored a custom KQL hunting query to filter and inspect the failed authentication attempts across the workspace:

```kql
Event
| where EventID == 4625
| project TimeGenerated, Computer, EventLog, UserName, RenderedDescription
```

![KQL Hunting Results](02-kql-hunting-results.png)

### 3. Custom Detection Rule Engineering
Converted the KQL hunting query into an automated scheduled detection rule (`RDP Brute Force Attack Detected`) within Microsoft Defender XDR:
* **Severity:** Medium
* **MITRE ATT&CK Mapping:** Credential Access (`T1110` – Brute Force)
* **Entity Mapping:** Mapped `Computer` to `HostName` (`Victim-Win11`)
* **Alert Grouping:** Grouped multiple failed attempts into a single actionable alert to reduce alert fatigue.

### 4. Incident Triage & Response
Re-triggered the RDP brute-force simulation to validate the detection pipeline. Investigated the generated live incident (`Multiple Failed RDP Logons on Victim-Win11`), verified the impacted host entity, classified the alert as a **True Positive**, and resolved the incident.

![Incident Investigation](04-incident-investigation.png)

---

## Key Takeaways
* Hands-on experience configuring cloud telemetry pipelines using AMA and DCRs.
* Practical application of KQL for log analysis and threat hunting.
* Understanding of alert tuning, entity mapping, and SOC Tier 1 incident triage workflows.

