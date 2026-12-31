#!/usr/bin/env bash
# Prints config/scan-rules as one regular expression for detect-secrets --exclude-lines.
# Usage: detect-secrets scan --exclude-lines "$(scripts/scan-rules.sh)"
set -euo pipefail
rules="$(cd "$(dirname "$0")/.." && pwd)/config/scan-rules"
grep -v -e '^#' -e '^[[:space:]]*$' "$rules" | sed 's/.*/(?:&)/' | paste -sd'|' -
