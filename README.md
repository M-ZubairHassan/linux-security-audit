# Linux Security Audit Tool

A Bash-based Linux security auditing tool that performs system security checks, identifies potentially risky configurations, and provides basic security recommendations.

## Features

- User and UID information
- Group and sudo membership auditing
- File and directory permission checks
- Running process inspection
- Root-owned process auditing
- Listening TCP and UDP services
- Network socket analysis
- SSH security configuration checks
- Security findings and recommendations
- Automated security summary

## Security Checks

| Category | Description |
|---|---|
| User Audit | Reviews users, UIDs, groups, and sudo privileges |
| Permission Audit | Identifies potentially insecure file and directory permissions |
| Process Audit | Reviews running processes and root-owned processes |
| Network Audit | Identifies listening TCP and UDP sockets |
| SSH Audit | Reviews important SSH server security settings |

## Security Concepts Demonstrated

- Linux permissions and ownership
- Principle of Least Privilege
- User and group management
- Sudo privileges
- Process monitoring
- Network service auditing
- TCP and UDP sockets
- SSH security configuration
- Bash scripting and functions
- Conditional statements and loops
- AWK and text processing
- Security reporting and analysis

## Project Structure

```text
linux-security-audit/
├── security_audit.sh
├── .gitignore
└── README.md
```

Sensitive test files are excluded from Git using `.gitignore`.

## Requirements

- Linux operating system
- Bash
- `stat`
- `ps`
- `ss`
- `awk`
- `grep`
- `sed`

Some checks may require `sudo` privileges for complete system information.

## Installation and Usage

Clone the repository:

```bash
git clone https://github.com/M-ZubairHassan/linux-security-audit.git
```

Enter the project directory:

```bash
cd linux-security-audit
```

Make the script executable:

```bash
chmod +x security_audit.sh
```

Run the audit:

```bash
sudo ./security_audit.sh
```

## Security Findings

The tool categorizes file permission findings into four levels:

| Category | Example | Description |
|---|---|---|
| CRITICAL | 777 | Excessive permissions |
| WARNING | 666 | World-writable permissions |
| GOOD | 600 | Restricted permissions |
| REVIEW | 755 | Requires contextual review |

Example output:

```text
[CRITICAL] test.txt
Permissions: 777
Reason: Everyone has read, write, and execute permissions.
Recommendation: Apply least-privilege permissions.
```

## Network Audit

The tool uses Linux socket inspection to identify listening TCP and UDP services.

```bash
ss -tuln
```

It reviews listening sockets and provides a basic overview of network exposure.

## SSH Security Audit

The tool examines important SSH server configuration settings, including:

- Root login restrictions
- Password authentication
- Public-key authentication
- X11 forwarding
- TCP forwarding

Example findings:

```text
=== SSH Security Audit ===
Root Login: prohibit-password
Password Authentication: yes
Public Key Authentication: yes
X11 Forwarding: yes
TCP Forwarding: yes

[GOOD] Direct root SSH login is restricted.
[WARNING] Password-based SSH authentication is enabled.
[GOOD] Public-key authentication is enabled.
[REVIEW] X11 forwarding is enabled.
[REVIEW] TCP forwarding is enabled.
```

Findings are intended to support manual security review. A configuration requiring review is not automatically considered vulnerable.

## Process Audit

The process audit reviews:

- Running processes
- Process IDs (PIDs)
- Process owners
- Root-owned processes

This helps identify processes running with elevated privileges.

## Security Approach

The project follows the **Principle of Least Privilege**.

It is designed to inspect system security configurations and report potential issues. It does not automatically modify system settings or apply security changes.

## Future Improvements

- Firewall configuration auditing
- Suspicious listening port detection
- Security report logging
- JSON and CSV report generation
- Additional Linux hardening checks
- Configurable security thresholds

## Author

**M-ZubairHassan**

Cybersecurity learning project focused on Linux security, network security, system monitoring, and practical security auditing.
