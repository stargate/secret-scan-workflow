# Secret scan workflow (copy)

The pull request secret scan, required on default and release branches in this organization by the
organization ruleset `secret-scan`. It runs IBM Detect Secrets on each pull request and fails only
on secrets the pull request adds. Its report lists type, file and line, never secret values.

This repository is a copy. Don't change it here: changes are made in the source repository, reviewed
by SecEng, and copied. The ruleset runs the workflow from the branch `live`, which only the SecEng
team can move, so a change on `main` has no effect until SecEng releases it.

- Source: `riptano/gh-detect-secrets`
- Workflow: `.github/workflows/secret-scan.yml`

If the scan flags something in your pull request, see the comment it posts: remove the secret and
revoke it, or mark a false positive in `.secrets.baseline`.
