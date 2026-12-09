# ADR-0005: Branch-per-issue workflow

Date: 2026-12-08
Status: Accepted

## Context

Work is tracked as GitHub issues grouped into phase milestones. Direct
commits to `main` bypass review and make bug hunting harder. Another agent
reviews each change for bugs before merge.

## Decision

- Every issue is implemented on its own branch named `issue-N-<slug>`
  (for example `issue-3-signed-scope`)
- Branches are pushed and opened as PRs against `main`
- The PR is reviewed (including by a second agent looking for bugs) before
  merge; the issue is closed on merge
- `main` receives only merged PR work; no direct commits
- Exceptions: docs-only tweaks may land directly on `main`

## Consequences

- Every nontrivial change has a reviewable diff and a linked issue
- Merge order matters when issues depend on each other (issue #2 policy
  engine depends on #3 scope model); dependencies are noted in issues
- Small rebases may be needed when parallel branches touch shared packages
