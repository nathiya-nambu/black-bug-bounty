#!/usr/bin/env bash
set -euo pipefail

if [ -f .env ]; then
  echo ".env already exists. Skipping generation to avoid overwriting secrets."
  echo "To regenerate, delete .env first (warning: invalidates existing DB passwords)."
  exit 0
fi

python3 - <<'PY'
import secrets
from pathlib import Path

template = Path(".env.example").read_text(encoding="utf-8")

replacements = {
    "CHANGE_ME_GENERATE_64_CHAR_RANDOM_SECRET": secrets.token_hex(32),
    "CHANGE_ME_GENERATE_SERVICE_TOKEN": secrets.token_hex(24),
    "CHANGE_ME_STRONG_DB_PASSWORD": secrets.token_hex(16),
    "CHANGE_ME_STRONG_REDIS_PASSWORD": secrets.token_hex(16),
    "CHANGE_ME_GENERATE_32_CHAR_ENCRYPTION_KEY": secrets.token_hex(16),
    "CHANGE_ME_STRONG_N8N_PASSWORD": secrets.token_hex(16),
}

content = template
for placeholder, secret_val in replacements.items():
    content = content.replace(placeholder, secret_val)

# Fail closed if any non-comment line still contains CHANGE_ME
leftover = [
    line for line in content.splitlines()
    if line.strip() and not line.lstrip().startswith("#") and "CHANGE_ME" in line
]
if leftover:
    raise SystemExit("ERROR: Unreplaced CHANGE_ME placeholder remains:\n" + "\n".join(leftover))

# Rewrite the template instruction comment so grep checks never false-positive
cleaned_lines = [
    "# Generated locally by scripts/init_env.sh with randomized secrets."
    if line.lstrip().startswith("#") and "CHANGE_ME" in line
    else line
    for line in content.splitlines()
]

Path(".env").write_text("\n".join(cleaned_lines) + "\n", encoding="utf-8")
PY

chmod 600 .env
echo "Created .env with randomized secrets and permissions 600."
