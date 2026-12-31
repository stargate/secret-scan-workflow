#!/usr/bin/env bash
# Installs the pinned IBM Detect Secrets into a virtual environment in DIR, for the pull request
# scan, the scheduled scan, the inventory and tests. Changes nothing outside DIR (no git settings,
# no commands on PATH).
#
# Usage: scripts/install-scanner.sh DIR
#   Prints the path of the installed detect-secrets command.
#
# Uses the source commit in dev-setup/ibm-detect-secrets.pin and the hash-checked dependency lock
# dev-setup/requirements.lock. Needs Python 3.11 or later and network access to PyPI and github.com.
set -euo pipefail

dir=${1:?Usage: $0 DIR}
root=$(cd "$(dirname "$0")/.." && pwd)
pin="$root/dev-setup/ibm-detect-secrets.pin"
lock="$root/dev-setup/requirements.lock"
value() { sed -n "s/^$1=//p" "$pin"; }

python=${PYTHON:-python3}
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
  { echo "Error: Python 3.11 or later is required." >&2; exit 1; }

"$python" -m venv "$dir"
pip=("$dir/bin/python" -m pip install --quiet --disable-pip-version-check --no-input)
"${pip[@]}" --require-hashes --only-binary=:all: -r "$lock" >&2
"${pip[@]}" --no-deps --no-build-isolation "detect-secrets @ git+$(value repo)@$(value commit)" >&2

installed=$("$dir/bin/detect-secrets" --version)
[ "$installed" = "$(value version)" ] ||
  { echo "Error: installed $installed, expected $(value version)." >&2; exit 1; }
echo "$dir/bin/detect-secrets"
