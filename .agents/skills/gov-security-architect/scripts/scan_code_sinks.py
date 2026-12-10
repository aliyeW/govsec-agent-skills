#!/usr/bin/env python3
"""
Zero-dependency static security pre-scanner for web apps and APIs.
Detects hardcoded secrets, raw SQL concatenation, dangerous execution sinks,
disabled TLS verification, and insecure Web Storage token persistence.
Add `# govsec-ignore` on any audited intentional line to suppress noise.
Usage: python3 scan_code_sinks.py <target_directory>
"""

import json
import os
import re
import sys
from pathlib import Path

SELF_PATH = Path(__file__).resolve()

SKIP_DIRS = {
    ".git", "node_modules", "vendor", ".venv", "venv",
    "__pycache__", "dist", "build", ".next", ".cache",
}
SCAN_EXTS = {
    ".py", ".php", ".js", ".ts", ".jsx", ".tsx", ".java",
    ".go", ".rb", ".cs", ".env", ".yml", ".yaml", ".conf", ".json",
}

RULES = [
    (
        "HARDCODED_SECRET",
        "Critical",
        "ASVS v5.0.0-13.3.1",
        re.compile(
            r"(?i)(api[_-]?key|secret[_-]?key|db[_-]?pass(word)?|jwt[_-]?secret|private[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9+/=_\-]{12,}['\"]"
        ),
        "Possible hardcoded secret or credential",
    ),
    (
        "PRIVATE_KEY_BLOCK",
        "Critical",
        "ASVS v5.0.0-13.3.1",
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "Embedded private key block detected",
    ),
    (
        "RAW_SQL_CONCAT",
        "Critical",
        "ASVS v5.0.0-1.2.4",
        re.compile(
            r"(?i)(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+.{0,80}(\$\w+|['\"]\s*[\.\+]\s*\w+|\{\w+\}|%s\s*%\s*)"
        ),
        "Potential SQL injection via string concatenation (use ORM or prepared statements)",
    ),
    (
        "TLS_VERIFY_DISABLED",
        "High",
        "ASVS v5.0.0-12.2.1",
        re.compile(
            r"(?i)(verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"
        ),
        "TLS certificate verification is explicitly disabled",
    ),
    (
        "DANGEROUS_EXEC_SINK",
        "High",
        "ASVS v5.0.0-1.2.5",
        re.compile(
            r"\b(eval|exec|shell_exec|passthru|proc_open|system|unserialize|pickle\.loads|yaml\.load)\s*\("
        ),
        "Dangerous execution or unsafe deserialization sink",
    ),
    (
        "UNSAFE_HTML_XSS",
        "High",
        "ASVS v5.0.0-1.2.1",
        re.compile(r"(dangerouslySetInnerHTML|v-html\s*=|\.innerHTML\s*=|document\.write\s*\()"),
        "Potential DOM/HTML XSS sink (verify strict sanitization)",
    ),
    (
        "WEAK_CRYPTO_HASH",
        "Medium",
        "ASVS v5.0.0-11.4.1",
        re.compile(r"(?i)\b(md5|sha1)\s*\(|\bhashlib\.(md5|sha1)\b"),
        "Weak hash algorithm (ban MD5/SHA-1 for passwords, tokens, and integrity checks)",
    ),
    (
        "LOCALSTORAGE_TOKEN",
        "Medium",
        "ASVS v5.0.0-3.5.2",
        re.compile(r"(?i)(localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*(token|jwt|auth|session)[^'\"]*['\"]"),
        "Auth token stored in Web Storage (prefer HttpOnly Secure cookies)",
    ),
    (
        "DEBUG_MODE_ENABLED",
        "Medium",
        "ASVS v5.0.0-13.2.1",
        re.compile(r"(?i)\b(APP_DEBUG\s*=\s*true|DEBUG\s*=\s*True|display_errors\s*=\s*On)\b"),
        "Debug mode enabled (must be disabled in production)",
    ),
]


def scan_path(root: Path) -> list:
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.resolve() == SELF_PATH:
                continue
            if fpath.suffix.lower() not in SCAN_EXTS and fname != ".env":
                continue
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or "govsec-ignore" in line:
                    continue
                if stripped.startswith(("#", "//", "/*", "*")):
                    continue
                for rule_id, severity, ref, pattern, desc in RULES:
                    if pattern.search(line):
                        findings.append({
                            "rule_id": rule_id,
                            "severity": severity,
                            "ref": ref,
                            "file": str(fpath.relative_to(root)),
                            "line": idx,
                            "issue": desc,
                            "snippet": stripped[:140],
                        })
    return findings


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python3 scan_code_sinks.py <target_directory>", file=sys.stderr)
        return 2
    target = Path(sys.argv[1]).resolve()
    if not target.is_dir():
        print(f"Error: directory not found: {target}", file=sys.stderr)
        return 2

    findings = scan_path(target)
    summary = {
        "target": str(target),
        "total_findings": len(findings),
        "by_severity": {
            sev: sum(1 for f in findings if f["severity"] == sev)
            for sev in ("Critical", "High", "Medium", "Low")
        },
        "findings": findings,
    }
    print(json.dumps(summary, indent=2))
    return 1 if summary["by_severity"]["Critical"] or summary["by_severity"]["High"] else 0


if __name__ == "__main__":
    sys.exit(main())
