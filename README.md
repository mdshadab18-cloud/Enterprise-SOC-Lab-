# Enterprise SOC Lab — Threat Detection and Incident Investigation

## Project Overview

This project demonstrates a hands-on Security Operations Center (SOC) lab built using AWS EC2, Splunk Enterprise, Active Directory, Sysmon and Kali Linux.

The objective is to simulate security-related activities in an authorized lab environment, collect centralized security logs, develop detection rules and practice SOC Analyst L1 investigation workflows.

## Project Objectives

- Configure a centralized SIEM environment.
- Collect Windows, Sysmon and Linux authentication logs.
- Simulate suspicious security activities.
- Develop SPL-based security detection rules.
- Practice alert triage, log correlation and incident investigation.
- Document investigation findings and recommended responses.

## Lab Architecture

![SOC Lab Architecture](architecture/soc-lab-architecture.png)

## Tools and Technologies

| Technology | Purpose |
|---|---|
| AWS EC2 | Lab infrastructure |
| Windows Server | Active Directory and Windows security monitoring |
| Active Directory | Identity and group management |
| Amazon Linux | Linux authentication monitoring and SIEM hosting |
| Splunk Enterprise | Centralized log analysis and security detection |
| Universal Forwarder | Windows log forwarding |
| Sysmon | Endpoint activity monitoring |
| Kali Linux | Controlled security activity simulation |
| SPL | Log searching and detection rules |

## Lab Implementation

### 1. Active Directory Environment

- Configured an Active Directory domain.
- Created organizational units, users and security groups.
- Configured Windows security auditing.
- Examined authentication and account management events.

### 2. Endpoint Monitoring

- Installed and configured Sysmon.
- Examined process creation and endpoint activity logs.
- Investigated process command lines and parent-child process relationships.

### 3. SIEM Implementation

- Deployed Splunk Enterprise on Linux EC2.
- Configured Splunk Universal Forwarder on Windows Server.
- Configured centralized log collection.
- Created separate indexes for Windows, Sysmon and Linux logs.

### 4. Linux Authentication Monitoring

- Configured Linux authentication log collection.
- Monitored SSH authentication activity.
- Simulated invalid-user SSH login attempts using Kali Linux.
- Investigated usernames, source IP addresses and authentication outcomes.

## Security Detection Scenarios

| Scenario | Event ID / Log Source | Validation |
|---|---|---|
| Multiple Failed Windows Logins | Windows 4625 | Lab log investigation |
| Invalid SSH Login Attempts | Linux authentication logs | Lab simulation |
| Encoded PowerShell Execution | Sysmon 1 | Lab simulation |
| User Account Creation | Windows 4720 | Lab simulation |
| Security Group Membership Change | Windows 4728 | Non-privileged test group |
| Security Log Clearing | Windows 1102 | Synthetic sample event |

## SPL Detection Rules

### Multiple Failed Windows Logins

```spl
index=windows EventCode=4625
| stats count
| where count >= 5
```

### Multiple Invalid SSH Login Attempts

```spl
index=linux "Invalid user" NOT "Connection closed"
| stats count
| where count >= 3
```

### Encoded PowerShell Execution

```spl
index=sysmon EventCode=1 "powershell.exe" "EncodedCommand"
```

### User Account Creation

```spl
index=windows EventCode=4720
```

### Privileged Group Membership Monitoring

```spl
index=windows EventCode=4728 "Domain Admins"
```

A non-privileged test group was used to safely demonstrate group membership monitoring.

### Windows Security Log Clearing

```spl
index=windows EventCode=1102
```

A synthetic sample event was used to practice investigation without deleting existing security logs.

## Incident Investigation Workflow

1. Identify suspicious activity.
2. Validate the detection.
3. Examine relevant security logs.
4. Identify the affected user, system and timestamp.
5. Correlate related security events.
6. Determine severity and classification.
7. Document findings and recommend closure or escalation.

## Security Evidence

- [Lab Setup](screenshots/01-lab-setup)
- [Active Directory](screenshots/02-active-directory)
- [Windows Auditing](screenshots/03-windows-auditing)
- [Sysmon Monitoring](screenshots/04-sysmon)
- [Splunk Integration](screenshots/05-splunk-integration)
- [Windows Authentication Investigation](screenshots/06-windows-login-detection)
- [SSH Authentication Investigation](screenshots/07-linux-ssh-detection)
- [PowerShell Investigation](screenshots/08-powershell-detection)
- [Account Creation](screenshots/09-account-creation)
- [Group Membership Changes](screenshots/10-group-membership)
- [Log Clearing Simulation](screenshots/11-log-clearing-simulation)

## Incident Reports

Investigation reports and recommended response actions are available in the [incident-reports](incident-reports) directory.

Individual detection rules are documented in the [detection-rules](detection-rules) directory.

## Skills Developed

- SIEM deployment and log collection
- SPL searching and basic detection engineering
- Windows and Linux security log analysis
- Active Directory security monitoring
- Endpoint process investigation
- Alert triage and event correlation
- Incident classification and reporting
- AWS-based security lab administration

## Limitations

- This is an isolated learning environment, not a production SOC.
- SSH testing involved invalid-user authentication attempts, not password brute-force attacks.
- Group membership testing did not grant actual administrative privileges.
- Security log clearing was demonstrated using synthetic data.
- Detection rules use basic lab thresholds and require further tuning for production environments.
- Automatic alert validation is tracked separately from manual log detection.

## Ethical Disclaimer

All security simulations were conducted against personally controlled lab infrastructure for authorized educational and defensive cybersecurity purposes.

## Author

MD Shadab

Aspiring SOC Analyst | Defensive Cybersecurity | Cloud Security
