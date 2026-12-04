#!/usr/bin/env bash
set -euo pipefail

PASS=0
FAIL=0

check() {
  local desc="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "[PASS] $desc"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $desc"
    FAIL=$((FAIL + 1))
  fi
}

echo "=== Black Bug Bounty AI — Phase 2 Verification ==="

# 1. Core files exist
for f in .gitignore .env.example LICENSE Makefile README.md \
         configs/tool_allowlist.yaml configs/redaction_patterns.yaml \
         backend/app/__init__.py backend/app/scope_engine/__init__.py \
         backend/app/orchestrator/__init__.py backend/app/agents/__init__.py; do
  check "File exists: $f" test -f "$f"
done

# 2. Core directories exist
for d in backend/app/api backend/app/core backend/app/db backend/app/ai_router \
         backend/app/tool_runner backend/app/validation_engine backend/app/reporting \
         backend/migrations/versions backend/tests/security frontend/src \
         workflows docker database/backups docs storage/evidence storage/reports; do
  check "Directory exists: $d" test -d "$d"
done

# 3. Git repository initialized on main branch
check "Git repository initialized" git rev-parse --is-inside-work-tree
check "Git commit history exists" git rev-parse --verify HEAD

# 4. Security test: verify .gitignore blocks secrets and evidence
check ".gitignore blocks .env" git check-ignore -q .env
check ".gitignore blocks private keys (*.pem)" git check-ignore -q test_secret.pem
check ".gitignore blocks evidence artifacts" git check-ignore -q storage/evidence/sample_dump.json
check ".gitignore blocks generated PDF reports" git check-ignore -q storage/reports/report_001.pdf
check ".gitignore still allows .env.example" bash -c '! git check-ignore -q .env.example'

# 5. Docker non-root readiness check
check "Docker runs without sudo" docker ps

echo "--------------------------------------------------"
echo "Passed: $PASS | Failed: $FAIL"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
echo "Phase 2 verification COMPLETE."
