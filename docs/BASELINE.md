# W00 · development baseline · 2026-12-28

[Roadmap #19](https://github.com/german-webdev/voodoo-engine/issues/19) · [Baseline #1](https://github.com/german-webdev/voodoo-engine/issues/1)

The v0.1.0 milestone starts from 73a4157 on `master` and covers the offline engine, repository checks and early ARM64 portability. The milestone does not authorize a release.

## Commitments

- One independent Rust library with a versioned in-process API. Libraries may be evaluated with their licensing and integration costs. The standalone `voodoo` CLI and first HTTP(S) transfer belong to P2.
- Both .torrent and magnet must support v1, v2 and hybrid before desktop qualification. Public discovery requires consent. The BT backend remains open until comparable trials and a recorded decision in #15–#16.
- Single-writer independent profiles, no implicit imports. Preserve both results on conflict. Put the first available number before the full extension or after the common directory name.
- Licensing, package format and distribution require separate decisions.
- Future Android apps should embed the same library without a CLI process. #8 is an early link check. Device and packaging qualification belongs to #18.

## Working assumptions and decision points

One owner serializes commands and journal commits. SQLite WAL with FULL synchronization is the current storage candidate. W04 trials use private local NTFS and ext4 profiles and memory-only secret references. Confirm supported filesystems, the desktop secret providers and headless recovery before allowing real sources. Timing, queue limits and rate budgets remain experimental.

Decide LAN, proxy and validator policy before #9. Confirm comparison thresholds before #13. Select uTP and seeding policies before #14. Review each native dependency for desktop and Android before adoption. Package terms, signing and release authority remain separate from local validation.

## Environment and checklist

| Target | Local evidence |
|---|---|
| Windows 11 x64 | Pro 26H2 build 26300.10253, MSVC, local NTFS |
| Windows 10 x64 | Required desktop target, unavailable |
| Ubuntu 24.04 LTS x64 | Full suite required, unavailable |
| Ubuntu 22.04 LTS x64 | Additional compatibility target. Tested in WSL2 22.04.5, kernel 6.6.87.2, temporary profiles on ext4. Cross-compiled on Windows |
| Android ARM64 | Candidate API 26, NDK r28c. Link test only |

1. Check the repository root, working changes, exact Rust target and `Cargo.lock`. Local tools were rustc and Cargo 1.94.1, Clippy 0.1.94, rustfmt 1.8.0, Python 3.13.11 and Git 2.56.1. Rustup's installed stable toolchain matched the pin. The 1.94.0 patch level was not tested.
2. Use crates.io and the Cargo cache for dependency preparation. Run all validation with frozen resolution. Audit source, native components, advisories and distribution terms separately. The prototype uses rusqlite 0.39.0 with libsqlite3-sys 0.37.0 and bundled SQLite 3.51.3.
3. Build the in-repository test consumer and verify synthetic F and V1. Give each case a fresh temporary profile. Follow [the test record](VERIFICATION.md). Report skipped environments explicitly.
4. Network scenarios are blocked pending independent isolation, egress observation and a negative control. No actual user transfer, public peer, account token or system network rule is part of these tests.
