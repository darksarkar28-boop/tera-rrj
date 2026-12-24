#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-darksarkar28-boop/tera-rrj}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Applying branch protection ruleset to ${REPO} (main)..."
gh api \
  --method POST \
  -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/rulesets" \
  --input "${SCRIPT_DIR}/main-rules.json"
echo "Done."
