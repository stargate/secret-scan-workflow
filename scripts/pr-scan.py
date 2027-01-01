"""Pull request secret scan: fails only on secrets the pull request adds.

Compares the secrets in the files a pull request changes with the merge base (the commit where
the branch split off), by hash. See docs/design.md, "Phase 2 decisions".

Usage (in a clone that has both commits):
    python3 -I scripts/pr-scan.py --base MERGE_BASE_SHA [--head SHA] --out DIR

Writes DIR/report.json and DIR/report.md (the pull request comment). Exit status:
    0  no blocking finding
    1  blocking findings: secrets the pull request adds, unless marked as not a secret
    2  the scan couldn't run; treat as failed
Never prints or stores secret values: findings are reported by type, file and line only.

Settings (environment):
    SCANNER         adapter command (default: scripts/scanner/detect-secrets.py)
    DETECT_SECRETS  for the default adapter: path of the detect-secrets command
    SCAN_RULES      lines to skip (default: output of scripts/scan-rules.sh)
    FULL_BASE_SCAN_TIMEOUT  seconds for the full merge-base scan (default 900)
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
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASELINE = ".secrets.baseline"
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
    files = [(new, old) for new, old in changed_files(base, head) if new != BASELINE]
    work = Path(tempfile.mkdtemp(prefix="pr-scan-"))
    try:
        head_paths = blob_paths(head, [new for new, _ in files])
        base_paths = blob_paths(base, sorted({old for _, old in files if old}))
        materialize(head, head_paths, work / "head")
        materialize(base, base_paths, work / "base")
        head_findings = scan(work / "head", head_paths)
        base_hashes = {f["hash"] for f in scan(work / "base", base_paths)}

        head_marks, base_marks = read_baseline(head), read_baseline(base)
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
                  "marked_real": [], "existing": [], "pragma_added": []}
        for f in head_findings:
            mark = head_marks.get(f["hash"])
            entry = {k: f[k] for k in ("file", "line", "type")}
            if f["hash"] not in base_hashes:
                if mark and not mark[0]:
                    report["marked_not_secret"].append(entry)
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


def markdown(report):
    blocking = by_line(report["blocking"])
    lines = [MARKER]
    if blocking:
        # The scan doesn't know the ruleset's state (Disabled, Evaluate or Active), so it says
        # the check failed and leaves blocking to GitHub.
        lines += ["### :x: Secret scan failed: possible secrets added on %d line(s)"
                  % len(blocking),
                  "", "Where the `secret-scan` ruleset is Active, this pull request can't merge "
                  "until this check passes.",
                  "", table(blocking, [("Type", "type"), ("File", "file"), ("Line", "line"),
                                        ("Why it fails", "reason")]), "",
                  "**What to do:**",
                  "- **A real secret:** remove it from the code, revoke or rotate the credential "
                  "with its issuer, then push again. Removing it isn't enough: it's already been "
                  "pushed.",
                  "- **Not a secret:** end that line with a comment holding `pragma: allowlist "
                  "secret` (for example `# pragma: allowlist secret`, or `// ...`, `-- ...` or "
                  "`<!-- ... -->` as the file type needs), or mark it in `.secrets.baseline` with IBM Detect Secrets "
                  "(`detect-secrets scan --update .secrets.baseline`, then "
                  "`detect-secrets audit .secrets.baseline`), and push. Either way, the marking "
                  "is listed on this pull request and reported to security."]
    else:
        lines += ["### :white_check_mark: Secret scan: no new secrets"]
    if report["marked_not_secret"]:
        lines += ["", "**Marked as not a secret by this pull request** (allowed; reported to "
                  "security):", "", table(by_line(report["marked_not_secret"]),
                                         [("Type", "type"), ("File", "file"), ("Line", "line")])]
    if report["marked_real"]:
        lines += ["", ":rotating_light: **Confirmed as real secrets by this pull request** "
                  "(existing secrets: not blocking; reported to security for revocation):", "",
                  table(report["marked_real"], [("File", "file"), ("Line", "line")])]
    if report["pragma_added"]:
        lines += ["", "**Lines added with an inline `pragma: allowlist` comment** (skipped by "
                  "the scan; reported to security):", "",
                  table(report["pragma_added"], [("File", "file"), ("Line", "line")])]
    if report["existing"]:
        lines += ["", ":warning: **Existing possible secrets in files this pull request "
                  "changes** (not blocking; tracked by the separate remediation process):", "",
                  table(by_line(report["existing"]), [("Type", "type"), ("File", "file"),
                                             ("Line", "line")])]
    if report["full_base_scan"] == "timed out":
        lines += ["", "_The check for secrets copied from elsewhere in the repository timed "
                  "out, so some findings above may already exist on the base branch._"]
    lines += ["", "<sub>IBM Detect Secrets; compared with the merge base `%s`; %d file(s) "
              "scanned. Secret values are never shown.</sub>"
              % (report["base"][:12], report["files_scanned"])]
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
    print("Blocking: %d; marked not a secret: %d; confirmed real: %d; inline allowlist lines: %d; "
          "existing in changed files: %d" % (
              len(report["blocking"]), len(report["marked_not_secret"]),
              len(report["marked_real"]), len(report["pragma_added"]), len(report["existing"])))
    return 1 if report["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
