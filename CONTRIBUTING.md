# Contributing

Pull requests that tighten security controls, add concrete server/API patterns, or reduce false positives in audit scripts are welcome.

## Guidelines

1. Keep `.agents/skills/gov-security-architect/SKILL.md` concise (under 500 lines). Put detailed checklists and configuration tables inside `references/` or `assets/`.
2. Do not add third-party Python dependencies to `scripts/` — everything must run on Python 3.9+ standard library only so it works on restricted servers.
3. Cite exact OWASP ASVS 5.0 chapter/requirement IDs (`ASVS v5.0.0-X.Y.Z`), not deprecated ASVS 4.0.3 numbers.
4. Run validation before opening a pull request:
   ```bash
   python3 scripts/validate_skill.py
   python3 .agents/skills/gov-security-architect/scripts/scan_code_sinks.py scripts
   ```
5. Update `CHANGELOG.md` and `VERSION` (along with `.claude-plugin/marketplace.json`) when submitting a release-level change.
