"""Pull request secret scan: fails only on secrets the pull request adds.

Compares the secrets in the files a pull request changes with the merge base (the commit where
the branch split off), by hash. See docs/design.md, "Phase 2 decisions".

Usage (in a clone that has both commits):
    python3 -I scripts/pr-scan.py --base MERGE_BASE_SHA [--head SHA] --out DIR

Writes DIR/report.json and DIR/report.md (the pull request comment). Exit status:
    0  no blocking finding
    1  blocking findings: secrets the pull request adds, unless skipped by .secret-scan-ignore or
       an inline allowlist comment, or marked as not a secret in .secrets.baseline
    2  the scan couldn't run; treat as failed
Never prints or stores secret values: findings are reported by type, file and line only.

Settings (environment):
    SCANNER         adapter command (default: scripts/scanner/detect-secrets.py)
    DETECT_SECRETS  for the default adapter: path of the detect-secrets command
    SCAN_RULES      lines to skip (default: output of scripts/scan-rules.sh)
    FULL_BASE_SCAN_TIMEOUT  seconds for the full merge-base scan (default 900)
    HEAD_REPO, HEAD_REF     the pull request's head repository and branch, for the comment's
                            link that adds the ignore entries (optional)

The ignore file, .secret-scan-ignore at the repository root, is plain text: one entry per line,
`PATH [FINDING TYPE]`. PATH is matched against the file's path from the repository root (`*` within
a folder, `**` across folders, a trailing `/` for everything under a folder); the type in square
brackets is optional and limits the entry to that finding type. It holds no hashes or values.
"""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.parse
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASELINE = ".secrets.baseline"
IGNORE = ".secret-scan-ignore"
IGNORE_TEMPLATE = """\
# Secret scan ignore file: findings the pull request secret scan skips in this repository.
# Use it only for findings that aren't secrets (examples, test data, placeholders).
# For a real secret: remove it, and revoke or rotate it with its issuer.
#
# One entry per line:  PATH [FINDING TYPE]
#   PATH   file path from the repository root; * matches within a folder, ** across folders,
#          a trailing / matches everything under a folder.
#   [FINDING TYPE]  optional; copy it from the scan's pull request comment. Without it, every
#          finding type in those files is skipped.
# Examples:
#   config/app-example.json [Secret Keyword]
#   tests/fixtures/** [Base64 High Entropy String]
#
# Every entry a pull request adds is listed in that pull request's secret scan comment.
"""
# The inline allowlist comments the tool honours: the same patterns as ALLOWLIST_REGEXES in
# detect_secrets/plugins/common/constants.py (tests/test-pr-scan.sh checks they still match). The
# pragma counts only in a trailing comment after whitespace, not quoted mid-line.
ALLOWLIST = [re.compile(r"[ \t]+%s *pragma: ?(allow|white)list[ -]secret.*?%s[ \t]*$" % (start, end))
             for start, end in (("#", ""), ("//", ""), (r"/\*", r" *\*/"), ("'", ""), ("--", ""),
                                (r"<!--[# \t]*?", " *?-->"))]
MARKER = "<!-- secret-scan-report -->"


def git(*args, binary=False, check=True):
    run = subprocess.run(["git", "-c", "core.quotepath=off", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         stdin=subprocess.DEVNULL)
    if check and run.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (args[0], run.stderr.decode(errors="replace")))
    return run.stdout if binary else run.stdout.decode("utf-8", "surrogateescape")


def changed_files(base, head):
    """Files added, copied, modified or renamed: (path at head, path at base or None)."""
    out = git("diff", "--find-renames", "--name-status", "-z",
              "--diff-filter=ACMR", base, head, binary=True)
    fields = [f.decode("utf-8", "surrogateescape") for f in out.split(b"\0") if f]
    result, i = [], 0
    while i < len(fields):
        status = fields[i]
        if status[0] in "RC":
            old, new = fields[i + 1], fields[i + 2]
            result.append((new, old if status[0] == "R" else None))
            i += 3
        else:
            result.append((fields[i + 1], fields[i + 1] if status[0] == "M" else None))
            i += 2
    return result


def blob_paths(commit, paths=None):
    """Files (blobs, not submodules) at commit; only those in paths, if given."""
    out = git("ls-tree", "-r", "-z", commit, binary=True)
    wanted = None if paths is None else set(paths)
    keep = []
    for entry in out.split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        path = raw.decode("utf-8", "surrogateescape")
        if meta.split(b" ")[1] == b"blob" and (wanted is None or path in wanted):
            keep.append(path)
    return keep


def materialize(commit, paths, dest):
    """Write the given files as they are at commit into dest."""
    batch = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE)
    for path in paths:
        batch.stdin.write(("%s:%s\n" % (commit, path)).encode("utf-8", "surrogateescape"))
        batch.stdin.flush()
        header = batch.stdout.readline().split()
        if len(header) < 3 or header[1] != b"blob":
            continue
        data = batch.stdout.read(int(header[2]))
        batch.stdout.read(1)
        target = Path(dest, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    batch.stdin.close()
    batch.wait()


def scan(root, paths, timeout=None):
    """Run the scanner adapter on paths under root. Returns a list of findings."""
    if not paths:
        return []
    listfile = Path(root).parent / (Path(root).name + ".list")
    listfile.write_bytes(b"".join(p.encode("utf-8", "surrogateescape") + b"\0" for p in paths))
    adapter = os.environ.get("SCANNER") or str(HERE / "scanner" / "detect-secrets.py")
    command = [sys.executable, "-I", adapter] if adapter.endswith(".py") else [adapter]
    run = subprocess.run(command + [str(root), str(listfile)], stdout=subprocess.PIPE,
                         stdin=subprocess.DEVNULL, timeout=timeout)
    if run.returncode != 0:
        raise RuntimeError("scanner failed (exit %d)" % run.returncode)
    return json.loads(run.stdout)


def read_baseline(commit):
    """Audit markings in .secrets.baseline at commit: {hash: (is_secret, file, line)}."""
    raw = git("show", "%s:%s" % (commit, BASELINE), check=False)
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    marks = {}
    for path, items in (data.get("results") or {}).items():
        for item in items:
            if "is_secret" in item and item["is_secret"] is not None:
                marks[item["hashed_secret"]] = (bool(item["is_secret"]), path,
                                                item.get("line_number"))
    return marks


def parse_ignore(text):
    """Entries of an ignore file: [(entry text, path regex, finding type or None)]."""
    entries = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^(.*?)\s*(?:\[([^\]]+)\])?$", line)
        pattern, kind = match.group(1).strip(), (match.group(2) or "").strip() or None
        if not pattern:
            continue
        glob = pattern.lstrip("/")
        if glob.endswith("/"):
            glob += "**"
        regex, i = "", 0
        while i < len(glob):
            if glob.startswith("**/", i):
                regex, i = regex + "(?:.*/)?", i + 3
            elif glob.startswith("**", i):
                regex, i = regex + ".*", i + 2
            elif glob[i] == "*":
                regex, i = regex + "[^/]*", i + 1
            elif glob[i] == "?":
                regex, i = regex + "[^/]", i + 1
            else:
                regex, i = regex + re.escape(glob[i]), i + 1
        entries.append((line, re.compile(regex + r"\Z"), kind))
    return entries


def read_ignore(commit):
    return parse_ignore(git("show", "%s:%s" % (commit, IGNORE), check=False))


def ignored_by(entries, path, kind):
    """The first entry that skips a finding of this type in this file, or None."""
    for line, regex, entry_kind in entries:
        if regex.match(path) and (entry_kind is None or entry_kind.casefold() == kind.casefold()):
            return line
    return None


def pragma_lines(base, head):
    """Lines the pull request adds that carry an inline allowlist comment: [(file, line)]."""
    out = git("diff", "-U0", "--no-color", "--no-ext-diff", base, head)
    found, path, line = [], None, 0
    for text in out.split("\n"):
        if text.startswith("+++ "):
            path = text[6:] if text.startswith("+++ b/") else None
        elif text.startswith("@@"):
            match = re.search(r"\+(\d+)", text)
            line = int(match.group(1)) if match else 0
        elif text.startswith("+") and path is not None:
            if any(r.search(text[1:]) for r in ALLOWLIST):
                found.append((path, line))
            line += 1
    return found


def run_scan(base, head):
    files = [(new, old) for new, old in changed_files(base, head) if new not in (BASELINE, IGNORE)]
    work = Path(tempfile.mkdtemp(prefix="pr-scan-"))
    try:
        head_paths = blob_paths(head, [new for new, _ in files])
        base_paths = blob_paths(base, sorted({old for _, old in files if old}))
        materialize(head, head_paths, work / "head")
        materialize(base, base_paths, work / "base")
        head_findings = scan(work / "head", head_paths)
        base_hashes = {f["hash"] for f in scan(work / "base", base_paths)}

        head_marks, base_marks = read_baseline(head), read_baseline(base)
        head_ignore, base_ignore = read_ignore(head), read_ignore(base)
        base_hashes |= set(base_marks)

        candidates = [f for f in head_findings if f["hash"] not in base_hashes]
        full_base = "not needed"
        if candidates:
            # A secret copied from a file this pull request doesn't change is not new: check
            # the whole merge base before reporting one.
            timeout = int(os.environ.get("FULL_BASE_SCAN_TIMEOUT", "900"))
            try:
                every = blob_paths(base)
                tree = work / "base-full"
                tree.mkdir()
                archive = subprocess.run(["git", "archive", "--format=tar", base],
                                         stdout=subprocess.PIPE, check=True)
                with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
                    tar.extractall(tree, filter="data")
                base_hashes |= {f["hash"] for f in scan(tree, every, timeout=timeout)}
                full_base = "done"
            except subprocess.TimeoutExpired:
                full_base = "timed out"

        report = {"base": base, "head": head, "files_scanned": len(head_paths),
                  "full_base_scan": full_base, "blocking": [], "marked_not_secret": [],
                  "marked_real": [], "existing": [], "pragma_added": [], "ignored": [],
                  "ignore_added": sorted({e[0] for e in head_ignore} - {e[0] for e in base_ignore}),
                  "ignore_file_exists": bool(head_ignore) or bool(git(
                      "ls-tree", head, "--", IGNORE, check=False).strip())}
        for f in head_findings:
            mark = head_marks.get(f["hash"])
            entry = {k: f[k] for k in ("file", "line", "type")}
            if f["hash"] not in base_hashes:
                skipped = None if mark and mark[0] else ignored_by(head_ignore, f["file"], f["type"])
                if mark and not mark[0]:
                    report["marked_not_secret"].append(entry)
                elif skipped:
                    report["ignored"].append(dict(entry, entry=skipped))
                else:
                    reason = "new; audited as a real secret" if mark else "new"
                    report["blocking"].append(dict(entry, reason=reason))
            else:
                report["existing"].append(entry)
        # Markings this pull request adds or changes in .secrets.baseline. Confirming an existing
        # secret as real doesn't block (existing secrets never do); it's reported to security.
        for h, (is_secret, path, line) in head_marks.items():
            before = base_marks.get(h)
            if before is not None and before[0] == is_secret:
                continue
            item = {"file": path, "line": line, "type": "baseline marking"}
            listed = report["marked_not_secret"] if not is_secret else report["marked_real"]
            if not any(x["file"] == path and x["line"] == line for x in listed):
                listed.append(item)
        report["pragma_added"] = [{"file": p, "line": n} for p, n in pragma_lines(base, head)]
        return report
    finally:
        shutil.rmtree(work, ignore_errors=True)


def by_line(rows):
    """One row per file and line; several detectors matching the same line are joined."""
    grouped = {}
    for r in rows:
        key = (r["file"], r.get("line"))
        if key in grouped:
            for field in ("type", "reason"):
                if r.get(field) and r[field] not in grouped[key][field].split(", "):
                    grouped[key][field] += ", " + r[field]
        else:
            grouped[key] = dict(r)
    return list(grouped.values())


def table(rows, columns):
    head = "| " + " | ".join(title for title, _ in columns) + " |"
    rule = "|" + "---|" * len(columns)
    body = ["| " + " | ".join(str(r.get(key, "")).replace("|", "\\|") for _, key in columns)
            + " |" for r in sorted(rows, key=lambda r: (r["file"], r.get("line") or 0))]
    return "\n".join([head, rule, *body])


def ignore_entry(row):
    return "%s [%s]" % (row["file"], row["type"])


def ignore_link(report, entries):
    """A link that opens GitHub's editor on the pull request branch with the entries filled in,
    or None without the head repository and branch."""
    repo, ref = os.environ.get("HEAD_REPO"), os.environ.get("HEAD_REF")
    if not repo or not ref:
        return None
    branch = urllib.parse.quote(ref, safe="/")
    if report.get("ignore_file_exists"):
        return "https://github.com/%s/edit/%s/%s" % (repo, branch, IGNORE)
    value = IGNORE_TEMPLATE + "\n" + "".join(e + "\n" for e in entries)
    return "https://github.com/%s/new/%s?%s" % (repo, branch, urllib.parse.urlencode(
        {"filename": IGNORE, "value": value}, quote_via=urllib.parse.quote))


def markdown(report):
    rows = [dict(r, ignore="`%s`" % ignore_entry(r).replace("`", "")) for r in report["blocking"]]
    grouped = {}
    for r in rows:  # one row per file and line; several detectors on one line are joined
        key = (r["file"], r.get("line"))
        if key in grouped:
            g = grouped[key]
            for field, sep in (("type", ", "), ("reason", ", "), ("ignore", "<br>")):
                if r[field] not in g[field].split(sep):
                    g[field] += sep + r[field]
        else:
            grouped[key] = dict(r)
    blocking = list(grouped.values())
    entries = sorted({ignore_entry(r) for r in report["blocking"]})
    lines = [MARKER]
    if blocking:
        # The scan doesn't know the ruleset's state (Disabled, Evaluate or Active), so it says
        # the check failed and leaves blocking to GitHub.
        link = ignore_link(report, entries)
        where = ("[add these lines to `%s`](%s) (opens GitHub's editor on this pull request's "
                 "branch%s), then commit" % (IGNORE, link, ", with the lines filled in"
                                             if not report.get("ignore_file_exists") else
                                             "; paste the lines at the end")
                 if link else "add these lines to `%s` at the repository root and push" % IGNORE)
        lines += ["### :x: Secret scan failed: possible secrets added on %d line(s)"
                  % len(blocking),
                  "", "Where the `secret-scan` ruleset is Active, this pull request can't merge "
                  "until this check passes.",
                  "", table(blocking, [("Type", "type"), ("File", "file"), ("Line", "line"),
                                        ("Why it fails", "reason"),
                                        ("Ignore entry, if it isn't a secret", "ignore")]), "",
                  "**What to do:**",
                  "- **A real secret:** remove it from the code, revoke or rotate the credential "
                  "with its issuer, then push again. Removing it isn't enough: it's already been "
                  "pushed.",
                  "- **Not a secret:** %s. The file is plain text (no tool needed); each line "
                  "names a file and a finding type." % where,
                  "", "```", *entries, "```", "",
                  "  Or end the flagged line with the comment `pragma: allowlist secret` (for "
                  "example `# pragma: allowlist secret`, or `// ...`, `-- ...`, `<!-- ... -->`), "
                  "where the file type allows comments.",
                  "", "Skipped findings and new ignore entries are listed on this pull request."]
    else:
        lines += ["### :white_check_mark: Secret scan: no new secrets"]
    if report.get("ignored"):
        lines += ["", "**Skipped by `%s`** (not blocking):" % IGNORE, "",
                  table([dict(r, entry="`%s`" % r["entry"].replace("`", ""))
                         for r in report["ignored"]],
                        [("Type", "type"), ("File", "file"), ("Line", "line"),
                         ("Entry", "entry")])]
    if report.get("ignore_added"):
        lines += ["", "**Entries this pull request adds to `%s`:**" % IGNORE, "", "```",
                  *report["ignore_added"], "```"]
    if report["marked_not_secret"]:
        lines += ["", "**Marked as not a secret in `.secrets.baseline` by this pull request** "
                  "(not blocking):", "", table(by_line(report["marked_not_secret"]),
                                               [("Type", "type"), ("File", "file"),
                                                ("Line", "line")])]
    if report["marked_real"]:
        lines += ["", ":rotating_light: **Confirmed as real secrets by this pull request** "
                  "(existing secrets: not blocking; reported to security for revocation):", "",
                  table(report["marked_real"], [("File", "file"), ("Line", "line")])]
    if report["pragma_added"]:
        lines += ["", "**Lines added with an inline `pragma: allowlist` comment** (skipped by "
                  "the scan):", "",
                  table(report["pragma_added"], [("File", "file"), ("Line", "line")])]
    if report["full_base_scan"] == "timed out":
        lines += ["", "_The check for secrets copied from elsewhere in the repository timed "
                  "out, so some findings above may already exist on the base branch._"]
    lines += ["", "<sub>IBM Detect Secrets; compared with the merge base `%s`; %d file(s) "
              "scanned. Only secrets this pull request adds are checked; existing findings are "
              "handled separately (%d in the changed files). Secret values are never shown.</sub>"
              % (report["base"][:12], report["files_scanned"], len(report["existing"]))]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--base", required=True, help="merge base commit")
    parser.add_argument("--head", default="HEAD", help="pull request head commit")
    parser.add_argument("--out", required=True, help="folder for report.json and report.md")
    args = parser.parse_args()
    if not os.environ.get("SCAN_RULES"):
        os.environ["SCAN_RULES"] = subprocess.run(
            [str(HERE / "scan-rules.sh")], stdout=subprocess.PIPE, check=True,
            text=True).stdout.strip()
    try:
        base = git("rev-parse", "--verify", args.base + "^{commit}").strip()
        head = git("rev-parse", "--verify", args.head + "^{commit}").strip()
        report = run_scan(base, head)
    except Exception as error:  # report the failure without any file content
        sys.stderr.write("Secret scan couldn't run: %s\n" % error)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (out / "report.md").write_text(markdown(report))
    print("Blocking: %d; skipped by the ignore file: %d; ignore entries added: %d; marked not a "
          "secret: %d; confirmed real: %d; inline allowlist lines: %d; existing in changed "
          "files: %d" % (
              len(report["blocking"]), len(report["ignored"]), len(report["ignore_added"]),
              len(report["marked_not_secret"]), len(report["marked_real"]),
              len(report["pragma_added"]), len(report["existing"])))
    return 1 if report["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
