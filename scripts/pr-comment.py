"""Posts or updates the secret scan's pull request comment: one comment per pull request.

Usage: python3 -I scripts/pr-comment.py REPORT_DIR
    REPORT_DIR holds report.json and report.md from scripts/pr-scan.py.

Comments only when there's something to say: a blocking finding, a finding skipped by the ignore
file, a new ignore entry, a baseline marking or an inline allowlist line. Existing findings alone
don't cause a comment (they're handled separately). A pull request that already has the comment
gets it updated, so a fixed pull request shows the passing state. Needs gh, and in the environment
GH_TOKEN, REPO (owner/name) and PR_NUMBER.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

MARKER = "<!-- secret-scan-report -->"
BOT = "github-actions[bot]"


def gh(*args, body=None):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(body or {}, f)
    try:
        command = ["gh", "api", *args] + (["--input", f.name] if body is not None else [])
        run = subprocess.run(command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                             text=True, check=True)
        return run.stdout
    finally:
        os.unlink(f.name)


def main(folder):
    report = json.loads(Path(folder, "report.json").read_text())
    text = Path(folder, "report.md").read_text()
    repo, number = os.environ["REPO"], os.environ["PR_NUMBER"]
    noteworthy = any(report.get(key) for key in
                     ("blocking", "ignored", "ignore_added", "marked_not_secret", "marked_real",
                      "pragma_added"))
    listing = gh("--paginate", "repos/%s/issues/%s/comments?per_page=100" % (repo, number),
                 "--jq", '.[] | select(.user.login == "%s") | select(.body | startswith("%s")) '
                 '| .id' % (BOT, MARKER))
    ids = listing.split()
    if ids:
        gh("-X", "PATCH", "repos/%s/issues/comments/%s" % (repo, ids[0]), body={"body": text})
        print("Updated the scan comment.")
    elif noteworthy:
        gh("-X", "POST", "repos/%s/issues/%s/comments" % (repo, number), body={"body": text})
        print("Posted the scan comment.")
    else:
        print("Nothing to report; no comment posted.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
