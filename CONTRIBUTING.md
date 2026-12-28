# Contributing to Voodoo Engine

Start with the [roadmap](https://github.com/german-webdev/voodoo-engine/issues/19). Check prerequisite evidence and pick a ready issue. Keep work open while required tests are missing. Record the issue number, scope, verification, blockers and next check. Use English for project communication, code comments, branch topics, commits, pull requests and release notes.

## Branches and reviews

Create a short-lived branch from current `master` named `<type>/<issue>-<short-kebab-topic>`, for example `fix/5-preserve-destination`. Keep one reviewable change per PR. Keep a single mainline without a permanent `develop` branch. Preserve local edits and avoid rewriting shared history. Reserve `release/vX.Y.Z` for release preparation.

Use the PR template. Put `Refs #5` on its own line for partial progress. Use `Closes #5` only with evidence for all acceptance criteria. Leave the roadmap open. Explain unsafe code, ownership, cancellation, affected platforms and native dependency provenance. For performance claims give a comparable baseline, repetitions, p95, failures and resource cost. Use synthetic data. Keep credentials, private paths, research archives and raw logs out of changes and reports.

## Subjects and compatibility

Use English Conventional Commits for commits and PR titles. Choose `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `style`, `build`, `ci`, `chore` or `revert`. Use an optional lower-case scope, a colon and one space, then a lower-case imperative verb. Limit the subject to 72 printable ASCII characters before the generated PR suffix. Avoid extra spaces and final punctuation. The automated grammar check cannot determine language or intent. Verify both during review.

```text
fix(store): preserve the previous checkpoint on sync failure
test(queue): replay interrupted writes
```

Pair incompatible changes with both markers and describe the migration. Review the final squash subject, attribution and body, including the issue reference.

```text
feat(api)!: require the profile generation

Refs #2
BREAKING CHANGE: Pass the generation returned when opening the profile.
```

## Review and merge

Wait for the required checks, then record an independent review for the first PR and for sensitive changes. These include native or unsafe code, credentials, permissions, persistence, deletion, recovery, CI and release infrastructure. Address findings in the same topic branch and review the new head after checks pass. No automatic merging. A maintainer makes the final squash decision.

## Verification and proposed enforcement

Run the [local checks](README.md) and `python tools/checks.py`. CI uses read-only validation on PRs and pushes to master. It checks metadata, quality, Windows MSVC, Ubuntu 24.04 and Android ARM64 linking, with Ubuntu 22.04 compatibility on push. Each applicable job must succeed and emit evidence before the unique `ve-required` job passes. No publishing token or release job belongs in this workflow.

The following settings are proposals. No active branch or tag protection has been verified.

1. Observe the actual check on a disposable PR. Test invalid and corrected metadata, a failed test, cancellation, missing evidence and a clean rerun. Confirm docs-only and fork changes have the same checks.
2. With owner authorization, require an up-to-date PR against master, resolved conversations, linear history and `ve-required` from GitHub Actions. Block deletion and force pushes. Use squash only with the PR title, then remove merged topic branches.
3. For routine changes with one maintainer, document a self-review. Keep the platform-wide minimum at zero external approvals while following the independent review policy above. Once another eligible maintainer is available, require an independent review and dismiss stale approvals.
4. Verify a controlled failure blocks merging without actually merging. Inspect bypass rights. Recheck after any rename. Restrict creation of `v*` tags to the release role and prohibit moves and deletion.

## Release preparation

Track planned versions in GitHub Milestones. The initial v0.1.0 scope is #1 through #8. Optional prerelease versions use `-alpha.N`, `-beta.N` or `-rc.N`. Creating a stable tag requires a separate release decision. Follow SemVer using the workspace version and a matching `vX.Y.Z` tag. During 0.x, increment minor for features or breaking changes and patch for compatible fixes. Track API, schema, CLI and Android ABI independently. Prepare English release notes with observable changes, migrations, risks and known gaps. Rehearse on a reviewed revision with pinned dependencies, checksums, license notices, SBOM, clean installation and recovery tests. Reject mismatched versions, missing packages or altered checksums. Signing, protected tags, drafting and publication require separate authorization and restricted credentials. Never replace a published tag or downgrade a newer database in place.
