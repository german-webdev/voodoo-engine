# Contributing to Voodoo Engine

Use English for project communication, code comments, branch topics, commits, pull requests and release notes.

## Choosing and tracking work

- Start with the [roadmap](https://github.com/german-webdev/voodoo-engine/issues/19). Choose a ready task from the current [milestone](https://github.com/german-webdev/voodoo-engine/milestones) after checking its dependencies.
- Use [Issues](https://github.com/german-webdev/voodoo-engine/issues) for scope, acceptance criteria, verification evidence, blockers and the next check.
- Maintainers update the existing issue card on the [project board](https://github.com/users/german-webdev/projects/5/views/1) at each transition. Move from `Backlog` to `Ready` when prerequisites are met, then to `In progress` when work starts and `In review` when the PR opens. Reserve `Done` for accepted work with a closed issue. Keep incomplete issues open even when CI passes.

## Branches and reviews

`master` is the only permanent branch. Start each task on a short-lived branch from the latest `master` named `<type>/<issue>-<short-kebab-topic>`, for example `fix/5-preserve-destination`. Keep one reviewable task per PR and use the issue's GitHub Milestone for the PR. Preserve local edits and push follow-up commits without rewriting shared history. Remove the topic branch after the owner merges it.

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

Reviewers take issues from the board's `In review` column and check each issue against its acceptance criteria and the linked PR head. Wait for the required checks, then record an independent review for the first PR and for sensitive changes. These include native or unsafe code, credentials, permissions, persistence, deletion, recovery, CI and release infrastructure. Address findings in the same topic branch and review the new head after checks pass. The maintainer checks the evidence behind the review and confirms the current revision passed CI before a manual, owner-authorized squash merge. Keep the issue open until the resulting commit passes validation on `master`. Fix any regression through a follow-up PR, then verify the corrected mainline revision before closing the issue.

## Verification and enforcement

Run the [local checks](README.md) and `python tools/checks.py`. CI uses read-only validation on PRs and pushes to master. It checks metadata, quality, Windows MSVC, Ubuntu 24.04 and Android ARM64 linking, with Ubuntu 22.04 compatibility on push. Each applicable job must succeed and emit evidence before the unique `ve-required` job passes. No publishing token or release job belongs in this workflow.

### Repository rules

The owner has enabled pull requests, linear history and resolved conversations for `master`. Only squash merges are allowed. Deletion and force pushes to `master` are blocked. Only the owner may create `v*` tags. Moving or deleting those tags is prohibited.

The active strict ruleset `30683518` requires an up-to-date branch and a successful `ve-required` check from GitHub Actions before merging into `master`. A passing check leaves the review and acceptance requirements in place.

### Validating the rules

Track evidence for the following checks separately in [#7](https://github.com/german-webdev/voodoo-engine/issues/7).

1. Observe the actual check on a disposable PR. Test invalid and corrected metadata, a failed test, cancellation, missing evidence and a clean rerun. Confirm docs-only and fork changes have the same checks.
2. After workflow changes, compare the emitted check name and GitHub Actions source with the strict rule for `master`. Check the merge status while the result is pending.
3. For routine changes with one maintainer, document a self-review. Keep the platform-wide minimum at zero external approvals while following the independent review policy above. Once another eligible maintainer is available, require an independent review and dismiss stale approvals.
4. Verify a controlled failure blocks merging without actually merging. Inspect bypass rights. Recheck after any rename. Verify owner-only creation and immutability of `v*` tags through the ruleset configuration.

## Release preparation

Track each planned release in [GitHub Milestones](https://github.com/german-webdev/voodoo-engine/milestones). The initial `v0.1.0` milestone covers #1 through #8. Align the workspace version and the release tag using SemVer. Optional stages progress from `vX.Y.Z-alpha.N` through `vX.Y.Z-beta.N` and `vX.Y.Z-rc.N` to stable `vX.Y.Z`. Increase the numeric suffix within each stage. The owner decides separately when to tag and publish each release. Completing a milestone never triggers publication.

During 0.x, increment minor for features or breaking changes and patch for compatible fixes. Track API, schema, CLI and Android ABI independently. Prepare English release notes with observable changes, migrations, risks and known gaps. Rehearse on a reviewed revision with pinned dependencies, checksums, license notices, SBOM, clean installation and recovery tests. Reject mismatched versions, missing packages or altered checksums. Keep release credentials out of validation jobs. Never replace a published tag or downgrade a newer database in place.
