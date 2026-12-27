# Enterprise SOC & SIEM Detection Home Lab
Enterprise SOC & SIEM Home Lab using Wazuh (Docker on Ubuntu), Sysmon, Windows 11, and Kali Linux for Threat Detection & Incident Response.

## 1. Lab Architecture & Setup
This project simulates a monitored Windows workstation to practice Tier 1 SOC alert triage, log analysis, MITRE ATT&CK mapping, and incident reporting.

* **SIEM Server:** Ubuntu 26 (`10.0.2.10`) running Wazuh v4.14.11 via Docker Compose
* **Monitored Endpoint:** Windows 11 ARM64 (`10.0.2.20` / `Win11-Endpoint`) with Sysmon and Wazuh Agent installed
* **Attack Machine:** Kali Linux ARM (`10.0.2.30`) running Nmap and Hydra
* **Network Isolation:** Air-gapped VirtualBox Internal Network (`soc-lab`, `10.0.2.0/24`) so all attack traffic stayed completely offline

---

## 2. Incident Report #1: External Brute-Force Login Attack
* **What Happened:** Ran a Hydra password brute-force attack from Kali Linux (`10.0.2.30`) against Remote Desktop (`TCP/3389`) on Windows 11 (`10.0.2.20`).
* **SIEM Alert Triggered:** Wazuh Rule `60122` (*Logon Failure - Unknown user or bad password* / Windows Event ID `4625`).
* **Analyst Investigation:** Wazuh tagged the base rule under `T1531` by default; reviewing the raw Windows `4625` logs confirmed an external **Brute Force attack (MITRE ATT&CK T1110)**.
* **Indicators of Compromise (IoCs):**
  * **Attacker IP:** `10.0.2.30` (`workstationName: kali`)
  * **Target Machine:** `10.0.2.20` (`Win11-Endpoint`)
  * **Targeted Account:** `Administrator`
  * **Failure Details:** `NTLM` authentication | SubStatus `0xc000006a` (Invalid password)

### SIEM Screenshots
![Wazuh Rule 60122 Alert Metadata](01-bruteforce-rule-60122.png)
![Windows Event 4625 Forensic Telemetry](02-bruteforce-ioc-telemetry.png)

### Recommended Remediation
1. Block attacker IP `10.0.2.30` at the firewall and restrict RDP access (`port 3389`) to trusted internal admin IPs only.
2. Enforce Network Level Authentication (NLA) and set an account lockout policy after repeated failed login attempts.

---

## 3. Incident Report #2: Hidden PowerShell & Local Account Discovery
* **What Happened:** Executed a hidden, Base64-encoded PowerShell command (`powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand ...`) on Windows 11 to run host discovery (`whoami`, `net user`, `ipconfig`).
* **SIEM Alert Triggered:** Wazuh Rule `92031` (*Discovery activity executed* / Sysmon Event ID `1` - Process Creation).
* **Analyst Investigation:** Sysmon captured PowerShell spawning `net.exe` -> `net1.exe` (`net1 user`) to enumerate local user accounts (**MITRE ATT&CK T1059.001** & **T1087**).
* **Indicators of Compromise (IoCs):**
  * **Target Machine:** `10.0.2.20` (`Win11-Endpoint`)
  * **Process Executed:** `C:\WINDOWS\System32\net1.exe` (`C:\WINDOWS\system32\net1 user`)
  * **Parent Process:** `C:\WINDOWS\system32\net.exe` (launched by `powershell.exe`)
  * **SHA256 File Hash:** `E5651096208A35651ED6033253085B31C48CE8E4C0102D2D7947C982B14CCA15`

### SIEM Screenshots
![Wazuh Rule 92031 Alert Metadata](03-discovery-rule-92031.png)
![Sysmon Event ID 1 Process Telemetry](04-discovery-process-tree.png)

### Recommended Remediation
1. Isolate `Win11-Endpoint` (`10.0.2.20`) from the network and terminate the suspicious PowerShell process tree.
2. Enable PowerShell Script Block Logging (Event ID `4104`) and audit local user accounts to verify no unauthorized accounts were created.
