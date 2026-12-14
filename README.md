# SOC Telemetry & Detection Homelab

## Overview
This project documents an isolated virtual lab for practising log collection, endpoint monitoring, and basic threat hunting. The setup simulates common network and host-based activity against a Windows workstation, forwards the telemetry to a self-hosted Elastic SIEM, and uses Kibana Query Language (KQL) to isolate the resulting events.

* **Host Hardware:** AMD Ryzen 9, 16GB RAM, 4TB Storage
* **Virtualisation:** Oracle VirtualBox
* **Network Segment:** Isolated VirtualBox NAT Network (`10.0.2.0/24`) to keep lab traffic separate from my home network

---

## Lab Environment

| Role | Operating System | IP Address | Tools & Services |
| :--- | :--- | :--- | :--- |
| SIEM Server | Ubuntu Server 26.04 LTS | `10.0.2.3` | Elasticsearch 8.17, Kibana 8.17, OpenSSH |
| Target Endpoint | Windows 11 (`CyberSam`) | `10.0.2.15` | Microsoft Sysmon (`SwiftOnSecurity` config), Winlogbeat 8.17 |
| Attacker Machine | Kali Linux 2026.3 | `10.0.2.20` | Nmap |

![Network Topology Diagram](topology.png)
---

## Simulations & Detections

### 1. TCP SYN Port Scan (Network Reconnaissance)
* **MITRE ATT&CK:** T1046 (Network Service Discovery)
* **Activity:** Ran a stealth port scan (`nmap -sS -Pn`) from Kali Linux (`10.0.2.20`) targeting ports `21, 22, 80, 135, 139, 443, 445, 3389` on the Windows target (`10.0.2.15`).
* **Detection:** Enabled `Filtering Platform Packet Drop` auditing via `auditpol` on Windows, then queried Kibana Discover for `10.0.2.20` to confirm all 16 dropped probe packets (`Event ID 5157`) were logged.

![Nmap Port Scan Output](1-nmap-scan.png)
![Kibana Blocked Packet Detections](2-kibana-nmap-detection.png)

### 2. Failed Local Logon Attempts (Credential Access)
* **MITRE ATT&CK:** T1110 (Brute Force)
* **Activity:** Generated repeated failed authentication attempts targeting a non-existent local administrator account (`CYBERSAM\FakeAdmin`).
* **Detection:** Filtered Windows Security logs in Kibana for `FakeAdmin` and `Event ID 4625` (*An account failed to log on*), verifying the timestamps and target account details.

![Failed Logon Events in Kibana](3-kibana-failed-logon.png)

### 3. Hidden PowerShell Execution (Execution & Discovery)
* **MITRE ATT&CK:** T1059.001 (PowerShell)
* **Activity:** Executed a hidden PowerShell command (`powershell.exe -NoProfile -WindowStyle Hidden -Command "whoami; net user"`) on the Windows endpoint.
* **Detection:** Queried `WindowStyle` in Kibana Discover to inspect **Sysmon Event ID 1** (Process Creation), capturing the parent `powershell.exe` process along with the child `whoami.exe` and `net.exe` executions.

![Sysmon Process Creation in Kibana](4-kibana-sysmon-powershell.png)

---

## Troubleshooting & Notes
* **Resource Limits:** Capped Elasticsearch JVM heap usage at 1.5GB (`-Xms1536m -Xmx1536m`) so all three VMs run reliably within 16GB of host RAM.
* **Windows Audit Tuning:** Windows does not log blocked inbound packets by default; enabling the Filtering Platform Packet Drop subcategory was required before Nmap scans appeared in the SIEM.
* **Field Mapping:** Noticed that Winlogbeat stored the source IP inside `winlog.event_data.SourceAddress` rather than `source.ip` for Windows Filtering Platform events, requiring broader KQL searches during triage.
