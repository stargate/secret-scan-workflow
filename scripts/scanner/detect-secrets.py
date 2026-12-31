"""Scanner adapter: IBM Detect Secrets.

The pull request scan and the scheduled scan call a scanner only through an adapter like this
one, so the scanner can be replaced (for example by Vault Radar) by writing another adapter.

Contract:
    python3 -I detect-secrets.py ROOT LIST
    ROOT  folder holding the files to scan
    LIST  file with the paths to scan, relative to ROOT, separated by NUL bytes
    Prints a JSON array to standard output, one object per finding:
        {"file": "<path>", "line": <number>, "type": "<secret type>", "hash": "<id>"}
    "hash" identifies the secret value without revealing it: the same value gives the same hash.
    Exit status 0 on success, anything else on error. Never prints secret values.

Settings (environment):
    DETECT_SECRETS  path of the detect-secrets command (from scripts/install-scanner.sh)
    SCAN_RULES      regular expression of lines to skip (from scripts/scan-rules.sh)
"""

import json
import os
import subprocess
import sys

CHUNK = 200  # files per scanner run, to stay well under command-line length limits


def main(root, listfile):
    tool = os.environ["DETECT_SECRETS"]
    rules = os.environ.get("SCAN_RULES", "")
    with open(listfile, "rb") as f:
        paths = [p.decode("utf-8", "surrogateescape") for p in f.read().split(b"\0") if p]
    findings = []
    for start in range(0, len(paths), CHUNK):
        args = [tool, "scan", "--no-verify", "--suppress-unscannable-file-warnings"]
        if rules:
            args += ["--exclude-lines", rules]
        args += ["--"] + paths[start:start + CHUNK]
        # The tool waits on standard input when it is a terminal: give it none.
        run = subprocess.run(args, cwd=root, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if run.returncode != 0:
            sys.stderr.write("detect-secrets failed (exit %d)\n" % run.returncode)
            return 2
        for path, items in json.loads(run.stdout).get("results", {}).items():
            for item in items:
                findings.append({"file": path, "line": item["line_number"],
                                 "type": item["type"], "hash": item["hashed_secret"]})
    json.dump(findings, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
