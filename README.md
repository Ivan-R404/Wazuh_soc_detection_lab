Enterprise SOC & SIEM Detection Home Lab

Enterprise SOC & SIEM Home Lab using Wazuh (Docker on Ubuntu), Sysmon, Windows 11, and Kali Linux for Threat Detection & Incident Response.

1. Lab Setup & Tools Used

This project simulates a monitored Windows computer inside an isolated virtual network (soc-lab, 10.0.2.0/24) to practice Tier 1 SOC alert triage, log analysis, MITRE ATT&CK mapping, and incident reporting.
• Wazuh SIEM (Ubuntu 26 at 10.0.2.10): Installed using Docker to act as the central Security Information and Event Management (SIEM) dashboard. It collects logs from connected computers and creates alerts when suspicious activity happens.
• Sysmon & Wazuh Agent (Windows 11 at 10.0.2.20 / Win11-Endpoint): Sysmon (System Monitor) runs in the background on Windows to record detailed activity like running programs, command lines, and file hashes that normal Windows logs miss. The Wazuh Agent sends both Windows Security logs and Sysmon logs to the Wazuh server in real time.
• Kali Linux (10.0.2.30): Used as the attacker machine with tools like Nmap (network port scanning) and Hydra (automated password guessing) to test how well our security monitoring detects real attacks.
• VirtualBox Internal Network: Kept all three virtual machines completely offline and separated from outside networks while allowing internal monitoring and attack testing.

2. How Threat Detection Works in This Lab

1. Attack Happens: A suspicious action or attack occurs on the Windows 11 computer, such as repeated failed logins or a hidden PowerShell command.
2. Logs Are Recorded: Windows Security logs and Sysmon record the exact details of the event, including Event IDs, IP addresses, user accounts, and commands run.
3. Logs Are Sent to SIEM: The Wazuh Agent sends those logs over the internal network to the Wazuh server on Ubuntu, which checks them against security rules.
4. Alert Investigation: When a rule matches, an alert pops up on the Wazuh dashboard with a severity level and MITRE ATT&CK tag so the analyst can review the logs, find Indicators of Compromise (IoCs), and suggest fixes.

3. Incident Report #1: External Brute Force Login Attack

• What Happened: Ran a Hydra password guessing attack from Kali Linux (10.0.2.30) against Remote Desktop (TCP/3389) on Windows 11 (10.0.2.20).
• SIEM Alert Triggered: Wazuh Rule 60122 (Logon Failure: Unknown user or bad password / Windows Event ID 4625).
• Analyst Investigation: Wazuh tagged the base rule under T1531 by default, so I checked the raw Windows 4625 logs and confirmed it was an external Brute Force attack (MITRE ATT&CK T1110).
• Indicators of Compromise (IoCs):
	• Attacker IP: 10.0.2.30 (workstationName: kali)
	• Target Computer: 10.0.2.20 (Win11-Endpoint)
	• Targeted Account: Administrator
	• Failure Details: NTLM login | SubStatus 0xc000006a (Wrong password)

SIEM Screenshots



Recommended Fixes

1. Block the attacker IP 10.0.2.30 on the firewall and limit Remote Desktop (port 3389) to trusted admin computers only.
2. Turn on Network Level Authentication (NLA) and lock accounts after too many failed password attempts.

4. Incident Report #2: Hidden PowerShell & Account Discovery

• What Happened: Ran a hidden, Base64 encoded PowerShell command (powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand ...) on Windows 11 to gather system info (whoami, net user, ipconfig).
• SIEM Alert Triggered: Wazuh Rule 92031 (Discovery activity executed / Sysmon Event ID 1: Process Creation).
• Analyst Investigation: Sysmon showed PowerShell launching net.exe and net1.exe (net1 user) to list local user accounts (MITRE ATT&CK T1059.001 & T1087).
• Indicators of Compromise (IoCs):
	• Target Computer: 10.0.2.20 (Win11-Endpoint)
	• Program Run: C:\WINDOWS\System32\net1.exe (C:\WINDOWS\system32\net1 user)
	• Parent Program: C:\WINDOWS\system32\net.exe (started by powershell.exe)
	• SHA256 File Hash: E5651096208A35651ED6033253085B31C48CE8E4C0102D2D7947C982B14CCA15

SIEM Screenshots



Recommended Fixes

1. Disconnect Win11-Endpoint (10.0.2.20) from the network and stop the suspicious PowerShell process.
2. Turn on PowerShell Script Block Logging (Event ID 4104) and check local user accounts to make sure no unauthorized accounts were added.

5. What I Learned

• Why Sysmon Is Important: Basic Windows logs show simple login events (4625), while Sysmon gives much deeper visibility by showing exact commands and which programs launched other programs (like powershell.exe launching net1.exe).
• Checking Raw Logs Instead of Just Alert Titles: Automated SIEM rules do not always match the exact attack type right away (like Rule 60122 tagging T1531 instead of T1110), which showed me why SOC analysts must check the raw log details to confirm what actually happened.
• Linux & Virtual Lab Troubleshooting: Set up static IP addresses on an isolated virtual network, expanded Ubuntu disk space so Docker containers could run properly, and fixed clock drift across offline virtual machines so alert timestamps stayed accurate.
