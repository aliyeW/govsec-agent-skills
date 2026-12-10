<p align="center">
  <img src="docs/assets/banner.svg" alt="govsec-agent-skills banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/aliyeW/govsec-agent-skills/actions/workflows/validate.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/aliyeW/govsec-agent-skills/validate.yml?branch=main&label=skill-validation" alt="Validation Status" />
  </a>
  <a href="https://github.com/aliyeW/govsec-agent-skills/releases">
    <img src="https://img.shields.io/github/v/release/aliyeW/govsec-agent-skills?include_prereleases&label=version" alt="Release Version" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0 License" />
  </a>
  <img src="https://img.shields.io/badge/OWASP-ASVS%205.0%20(L2%2FL3)-0ea5e9" alt="OWASP ASVS 5.0" />
  <img src="https://img.shields.io/badge/Accessibility-WCAG%202.1%20AA-10b981" alt="WCAG 2.1 AA" />
</p>

**`govsec-agent-skills`** is a structured security engineering skill and verification toolkit for **Claude Code**, **OpenAI Codex CLI**, and **Gemini CLI**. It was built for engineers maintaining public-sector web portals, citizen e-service REST APIs, CMS platforms, and Linux/Nginx infrastructure.

Most coding agents still fall back to outdated OWASP ASVS 4.0.3 citations, drop Nginx `add_header` security headers inside `location` blocks, or suggest `unsafe-inline` CSP rules just to make things compile. This skill enforces current baselines (**OWASP ASVS 5.0**, **WAF/IDS/SIEM**, **PQC/eBPF**, **UN EGDI / WCAG 2.1 AA**) and pairs them with zero-dependency Python checks and an automated CISA KEV watchlist.

---

## Architecture Overview

<p align="center">
  <img src="docs/assets/architecture.svg" alt="GovSec Architecture Pipeline" width="100%" />
</p>

### What This Covers
- **Application & API Security (`OWASP ASVS 5.0`):** Level 2 baseline across all 17 chapters, elevated to **Level 3** on Authentication (V6), Session Management (V7), Authorization (V8), Tokens (V9), OAuth/OIDC (V10), Cryptography (V11), Secure Communication (V12), and Security Logging (V16).
- **Server, Perimeter & Telemetry:** Hardened Linux/Nginx baseline (with proper header inheritance), TLS 1.2/1.3 + hybrid Post-Quantum key exchange (`X25519MLKEM768`), ModSecurity OWASP CRS, Suricata/Wazuh IDS/IPS, L3/L4/L7 DDoS throttling, safe caching rules, and an ECS-aligned SIEM JSON log schema with PII masking.
- **2026 Runtime & AI Defenses:** eBPF kernel enforcement (Falco/Tetragon), FIDO2/Passkeys for privileged users, short-lived Non-Human Identities (NHI), SBOM supply-chain checks, and OWASP Agentic Applications / Skills controls (`ASI01`–`ASI10`, `AST01`–`AST10`).
- **Public Portal Compliance:** UN E-Government Development Index (EGDI) criteria, WCAG 2.1 Level AA (POUR), security-safe technical SEO, and Core Web Vitals targets.
- **Controlled Threat-Intel Updates:** A GitHub Actions job checks official CISA KEV and FIRST EPSS feeds every 6 hours, filters for relevant server/web stacks, strips untrusted text to block prompt injection, bumps the `PATCH` version, writes `CHANGELOG.md`, and opens a reviewable Pull Request. Core `SKILL.md` rules are never modified automatically.

---

## Quick Start

### 1. Clone and Install (Windows, Linux, macOS)
Requires Python 3.9+ (standard library only — no `pip install` needed).

```bash
git clone https://github.com/aliyeW/govsec-agent-skills.git
cd govsec-agent-skills
python3 scripts/install.py all
```

On Windows PowerShell:
```powershell
git clone https://github.com/aliyeW/govsec-agent-skills.git
cd govsec-agent-skills
python scripts/install.py all   # or: py -3 scripts/install.py all
```

### 2. Platform-Specific Invocation
| Agent | Installed Path | How to Invoke |
| :--- | :--- | :--- |
| **Claude Code** | `~/.claude/skills/gov-security-architect` | `/gov-security-architect` or natural prompt |
| **OpenAI Codex CLI** | `~/.agents/skills/gov-security-architect` | `$gov-security-architect` or natural prompt |
| **Gemini CLI** | `~/.agents/skills/gov-security-architect` | `/skills` or natural prompt |

Gemini CLI also supports direct installation from GitHub:
```bash
gemini skills install https://github.com/aliyeW/govsec-agent-skills.git --path .agents/skills/gov-security-architect --scope user
```

---

## Built-In Audit Tools

All scripts run with Python 3 standard library only so they can be executed directly inside restricted or air-gapped server environments.

```bash
# 1. Scan a codebase for hardcoded secrets, raw SQL concatenation, disabled TLS checks, and XSS sinks
python3 .agents/skills/gov-security-architect/scripts/scan_code_sinks.py /path/to/project

# 2. Check TLS protocol, certificate expiry, HTTP->HTTPS redirect, cookies, and headers (authorized targets only)
python3 .agents/skills/gov-security-architect/scripts/audit_http_tls.py https://staging.example.gov.az

# 3. Pull the latest sanitized CISA KEV + FIRST EPSS threat watchlist
python3 .agents/skills/gov-security-architect/scripts/sync_threat_intel.py

# 4. Validate skill structure, JSON schemas, Python compilation, and version alignment
python3 scripts/validate_skill.py
```

---

## Repository Layout

```text
govsec-agent-skills/
├── .agents/skills/gov-security-architect/
│   ├── SKILL.md                              # Core instructions (< 200 lines)
│   ├── agents/openai.yaml                    # Codex CLI metadata
│   ├── references/                           # Loaded on demand by layer
│   │   ├── asvs-5.0-gov-matrix.md
│   │   ├── infra-waf-siem-hardening.md
│   │   ├── api-cms-auth-blueprint.md
│   │   ├── egdi-wcag-seo-perf.md
│   │   ├── nextgen-2026-pqc-ebpf-ai.md
│   │   └── active-kev-watchlist.md           # Auto-synced read-only KEV table
│   ├── scripts/
│   │   ├── audit_http_tls.py
│   │   ├── scan_code_sinks.py
│   │   └── sync_threat_intel.py
│   └── assets/
│       ├── nginx-gov-hardened.conf
│       ├── govsec-headers.conf               # Included per location block
│       ├── siem-event-schema.json
│       ├── live-threat-intel.json
│       └── last-update-notes.md
├── .claude-plugin/marketplace.json
├── .github/workflows/
│   ├── validate.yml                          # CI structural + static checks
│   ├── auto-update-threats.yml               # 6h CISA KEV + EPSS PR bot
│   └── auto-release.yml                      # Auto tag + GitHub Release on VERSION bump
├── docs/assets/                              # Vector SVG banner & diagram
├── scripts/
│   ├── install.py                            # Cross-platform installer (Win/Linux/macOS)
│   ├── install.sh                            # POSIX installer
│   ├── sync_skill.sh                         # Pull + validate + reinstall (Linux/macOS)
│   ├── sync_skill.ps1                        # Pull + validate + reinstall (Windows)
│   └── validate_skill.py
├── VERSION
├── CHANGELOG.md
├── SECURITY.md
├── CONTRIBUTING.md
├── NOTICE
└── LICENSE
```

---

## Versioning & Security Policy
- **`PATCH` (`1.0.x`):** Bumped automatically only when a new government-stack CVE enters CISA KEV or escalates to `Ransomware: Known`.
- **`MINOR` (`1.x.0`):** New reference modules, audit checks, or configuration templates.
- **`MAJOR` (`x.0.0`):** Core `SKILL.md` workflow or major OWASP standard revisions.
- **Responsible Use:** Never run `audit_http_tls.py` against systems you do not own or have explicit written authorization to test. See [`SECURITY.md`](SECURITY.md).

## License & Attribution
Licensed under the **Apache License 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for full terms.
Maintained by **Vusal Aliyev** ([@aliyeW](https://github.com/aliyeW)).
