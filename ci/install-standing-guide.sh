#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-darksarkar28-boop/tera-rrj}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Creating standing engineering guide issue in ${REPO}..."
gh issue create \
  --repo "${REPO}" \
  --title "Standing Engineering & Verification Guide (tera-rrj)" \
  --body-file "${SCRIPT_DIR}/standing-guide-issue.md"
echo "Done."
