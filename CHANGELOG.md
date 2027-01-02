# Changelog

All notable changes and automated CISA KEV threat-intelligence updates are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.1] - 2027-01-02
### Security (Threat Intel Sync — CISA KEV `2026.12.31`)
- **NEW `CVE-2026-149566`** (Broadcom / VMware vCenter): Broadcom VMware vCenter OS Command Injection Vulnerability (EPSS 0.05)
- **NEW `CVE-2026-52728`** (pluginsGLPI / GenericObject): pluginsGLPI GenericObject Improper Control of Generation of Code Vulnerability (EPSS 0.02)
- **NEW `CVE-2020-15175`** (GLPI Project / Teclib / GLPI): Teclib GLPI Files or Directories Accessible to External Parties Vulnerability (EPSS 0.71)
- **NEW `CVE-2026-154269`** (Drupal / Core): Drupal Core Missing Authorization Vulnerability (EPSS 0.24)
- **NEW `CVE-2022-32793`** (Apple / Multiple Products): Apple Multiple Products Out-of-Bounds Write Vulnerability (EPSS 0.02)
- **NEW `CVE-2022-26771`** (Apple / Multiple Products): Apple Multiple Products Out-of-Bounds Write Vulnerability (EPSS 0.03)
- **NEW `CVE-2026-41225`** (F5 / BIG-IP): F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability (EPSS 0.01)
- **NEW `CVE-2025-4123`** (Grafana / Grafana): Grafana Cross-Site Scripting and Open Redirect Vulnerability (EPSS 0.99)
- **NEW `CVE-2025-46337`** (ADOdb / ADOdb): ADOdb SQL Injection Vulnerability (EPSS 0.02)
- **NEW `CVE-2024-38474`** (Apache / HTTP Server): Apache HTTP Server Improper Encoding or Escaping of Output Vulnerability (EPSS 0.05)
- **NEW `CVE-2023-45648`** (Apache / Tomcat): Apache Tomcat Improper Input Validation Vulnerability (EPSS 0.37)
- **NEW `CVE-2026-142383`** (Fortinet / FortiWeb): Fortinet FortiWeb Path Traversal Vulnerability (EPSS 0.78)
- **NEW `CVE-2026-131524`** (Cisco / Secure Firewall Adaptive Security Appliance (ASA) Software a): Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap- (EPSS 0.15)
- **NEW `CVE-2026-142119`** (ONLYOFFICE / Workspace): ONLYOFFICE Workspace Insufficient Verification of Data Authenticity Vulnerability (EPSS 0.34)
- **NEW `CVE-2026-123903`** (Broadcom / VMware vCenter Server): Broadcom VMware vCenter Server Improper Authentication Vulnerability (EPSS 0.83)
- **NEW `CVE-2026-147577`** (Fortinet / FortiAnalyzer and FortiManager): Fortinet FortiAnalyzer and FortiManager Improper Authentication Vulnerability (EPSS 0.12)
- **NEW `CVE-2026-0342`** (Palo Alto Networks / PAN-OS): Palo Alto PAN-OS Improper Verification of Cryptographic Signature Vulnerability (EPSS 0.05)
- **NEW `CVE-2026-105519`** (Microsoft / Windows): Microsoft Windows Improper Resolution of Path Equivalence Vulnerability (EPSS 0.99)

## [1.0.0] - 2026-12-10
### Added
- Initial release of `gov-security-architect` skill for Claude Code, OpenAI Codex CLI, and Gemini CLI.
- OWASP ASVS 5.0 government profile (Level 2 baseline, Level 3 on identity, session, crypto, transport, and logging chapters).
- Production Nginx hardening configuration with reusable security header snippet (eliminating Nginx `add_header` inheritance traps) and ECS-aligned SIEM JSON schema.
- UN EGDI, WCAG 2.1 AA, technical SEO, Post-Quantum TLS (`X25519MLKEM768`), eBPF runtime controls, and OWASP Agentic AI (2026) references.
- Zero-dependency Python 3 audit scripts (`audit_http_tls.py`, `scan_code_sinks.py`, `sync_threat_intel.py`) and cross-platform installer (`scripts/install.py`).
- Automated 6-hour CISA KEV + FIRST EPSS threat sync workflow with SemVer bump, changelog generation, and PR-gated review.
