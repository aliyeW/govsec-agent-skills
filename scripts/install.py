#!/usr/bin/env python3
"""Cross-platform skill installer for Claude Code, OpenAI Codex CLI, and Gemini CLI."""

import shutil
import sys
from pathlib import Path

SKILL_NAME = "gov-security-architect"
REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / ".agents" / "skills" / SKILL_NAME


def copy_skill(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(SRC_DIR, dest)
    print(f"[OK] Installed {SKILL_NAME} -> {dest}")


def main() -> int:
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "all"
    home = Path.home()
    targets = {
        "claude": [home / ".claude" / "skills" / SKILL_NAME],
        "codex": [home / ".agents" / "skills" / SKILL_NAME],
        "gemini": [home / ".agents" / "skills" / SKILL_NAME],
        "all": [
            home / ".claude" / "skills" / SKILL_NAME,
            home / ".agents" / "skills" / SKILL_NAME,
        ],
    }
    if mode not in targets:
        print("Usage: python3 scripts/install.py [all|claude|codex|gemini]", file=sys.stderr)
        return 2
    for dest in targets[mode]:
        copy_skill(dest)
    print(f"Ready. Use '/{SKILL_NAME}' (Claude), '${SKILL_NAME}' (Codex), or '/skills' (Gemini CLI).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
