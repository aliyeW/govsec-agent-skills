#!/usr/bin/env python3
"""CI validator for govsec-agent-skills repository."""

import json
import py_compile
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = ROOT / ".agents" / "skills" / "gov-security-architect"
SKILL_MD = SKILL_DIR / "SKILL.md"
MAX_SKILL_LINES = 500
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    if not SKILL_MD.is_file():
        fail(f"Missing {SKILL_MD}")

    text = SKILL_MD.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) > MAX_SKILL_LINES:
        fail(f"SKILL.md exceeds {MAX_SKILL_LINES} lines ({len(lines)} lines)")

    match = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
    if not match:
        fail("SKILL.md is missing valid YAML frontmatter delimited by ---")

    fm = match.group(1)
    if not re.search(r"^name:\s*gov-security-architect\s*$", fm, re.MULTILINE):
        fail("SKILL.md frontmatter 'name' must match 'gov-security-architect'")
    if not re.search(r"^description:\s*", fm, re.MULTILINE):
        fail("SKILL.md frontmatter is missing 'description'")

    for rel_path in re.findall(r"`((?:references|scripts|assets)/[^`]+)`", text):
        if not (SKILL_DIR / rel_path).is_file():
            fail(f"SKILL.md references missing file: {rel_path}")

    for json_file in ROOT.rglob("*.json"):
        if any(part in SKIP_DIRS for part in json_file.relative_to(ROOT).parts):
            continue
        try:
            json.loads(json_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            fail(f"Invalid JSON in {json_file.relative_to(ROOT)}: {exc}")

    for py_file in ROOT.rglob("*.py"):
        if any(part in SKIP_DIRS for part in py_file.relative_to(ROOT).parts):
            continue
        try:
            py_compile.compile(str(py_file), doraise=True)
        except py_compile.PyCompileError as exc:
            fail(f"Python syntax error in {py_file.relative_to(ROOT)}: {exc}")

    version_file = ROOT / "VERSION"
    marketplace_file = ROOT / ".claude-plugin" / "marketplace.json"
    changelog_file = ROOT / "CHANGELOG.md"
    if version_file.is_file() and marketplace_file.is_file():
        ver = version_file.read_text(encoding="utf-8").strip()
        mp_ver = json.loads(marketplace_file.read_text(encoding="utf-8")).get("metadata", {}).get("version")
        if ver != mp_ver:
            fail(f"Version mismatch: VERSION={ver} vs marketplace.json={mp_ver}")
        if changelog_file.is_file() and f"## [{ver}]" not in changelog_file.read_text(encoding="utf-8"):
            fail(f"CHANGELOG.md is missing entry for version [{ver}]")

    print(f"[OK] Skill validated ({len(lines)} lines, JSON/Python/version checks passed).")


if __name__ == "__main__":
    main()
