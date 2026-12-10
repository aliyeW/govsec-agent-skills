# Changelog

All notable changes and automated CISA KEV threat-intelligence updates are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-10
### Added
- Initial release of `gov-security-architect` skill for Claude Code, OpenAI Codex CLI, and Gemini CLI.
- OWASP ASVS 5.0 government profile (Level 2 baseline, Level 3 on identity, session, crypto, transport, and logging chapters).
- Production Nginx hardening configuration with reusable security header snippet (eliminating Nginx `add_header` inheritance traps) and ECS-aligned SIEM JSON schema.
- UN EGDI, WCAG 2.1 AA, technical SEO, Post-Quantum TLS (`X25519MLKEM768`), eBPF runtime controls, and OWASP Agentic AI (2026) references.
- Zero-dependency Python 3 audit scripts (`audit_http_tls.py`, `scan_code_sinks.py`, `sync_threat_intel.py`) and cross-platform installer (`scripts/install.py`).
- Automated 6-hour CISA KEV + FIRST EPSS threat sync workflow with SemVer bump, changelog generation, and PR-gated review.
