#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
git pull --ff-only origin main
python3 scripts/validate_skill.py
python3 scripts/install.py all
