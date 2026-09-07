# Linux Security Audit Tool

A Bash-based Linux security auditing tool that performs basic system security checks and identifies potentially risky configurations.

## Features

The tool performs several security checks:

* User and UID information
* Group and sudo membership
* File permissions
* Directory permissions
* Running processes
* Root-owned processes
* Listening network services
* TCP and UDP socket counts
* Security findings and recommendations
* Automated security summary

## Security Concepts Demonstrated

This project demonstrates practical understanding of:

* Linux permissions
* Least privilege principle
* User and group management
* Sudo privileges
* Process monitoring
* Network service auditing
* Ports and listening sockets
* File descriptors
* Bash scripting
* Conditional statements
* Functions
* Loops
* Case statements
* Command substitution
* Exit status
* Basic security reporting

## Project Structure

```text
linux-security-audit/
├── security_audit.sh
├── .gitignore
└── README.md
```

Sensitive test files such as `secret.txt` are excluded from Git using `.gitignore`.

## Requirements

* Linux operating system
* Bash
* `stat`
* `ps`
* `ss`
* `awk`
* `grep`

## How to Run

Make the script executable:

```bash
chmod +x security_audit.sh
```

Run the audit:

```bash
./security_audit.sh
```

## Example Security Findings

The tool categorizes file permission findings as:

* **CRITICAL** — permissions such as `777`
* **WARNING** — permissions such as `666`
* **GOOD** — restricted permissions such as `600`
* **REVIEW** — configurations requiring further analysis

Example:

```text
[CRITICAL] test.txt
Permissions: 777
Reason: Everyone has read, write, and execute permissions.
Recommendation: Apply least-privilege permissions.
```

## Network Audit

The tool uses:

```bash
ss -tuln
```

to identify listening TCP and UDP sockets.

It also counts listening TCP and UDP sockets to provide a basic overview of network exposure.

## Process Audit

The tool uses Linux process information to identify:

* Running processes
* Process IDs
* Process owners
* Root-owned processes

This helps demonstrate how process ownership can be reviewed during a security audit.

## Security Approach

The project follows the **Principle of Least Privilege**, which means users, files, directories, and services should have only the permissions necessary for their intended purpose.

The tool is designed as a learning and auditing project and does not automatically modify system configurations.

## Future Improvements

Possible future enhancements include:

* Logging audit results to a report file
* Checking SSH configuration
* Checking firewall status
* Detecting outdated services
* Checking suspicious listening ports
* Adding configurable security thresholds
* Generating JSON or CSV reports
* Adding additional Linux hardening checks

## Author

**M-ZubairHassan**

Cybersecurity learning project focused on Linux security, networking, system security, and practical security auditing.
