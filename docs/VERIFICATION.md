# Offline iteration · local verification · 2026-12-28

[Roadmap #19](https://github.com/german-webdev/voodoo-engine/issues/19) is the source of work order and dependencies. The baseline below covers pre-PR tests on a working tree based on 73a4157. Consult the checks on the latest PR head for hosted results. Platform qualification remains separate from issue acceptance.

## Review follow-up

Windows 11 x64 passed `python tools/desktop.py` with the changes in [9507bfe](https://github.com/german-webdev/voodoo-engine/commit/9507bfea19b874467ee2375e85c972197f9b5f46). Both feature configurations passed 35 Rust tests each. New cases cover admission with sustained high-priority backlogs, stale position requests, invalid rates, interrupted publication of multiple results, stage allocation, temporary rename failures and secret loss across both cancellation and conflict resolution.

The desktop checks now exercise one small transfer and 18 cases for each of the file and tree layouts. They include a clean cycle, a lost receipt, a process stop after syncing a fresh stage but before recording its identity, and the 15 write and publication boundaries below. Each completed transfer must produce exactly one publication event and preserve the original destination. The 24 MiB digest and byte counts are unchanged.

## Pre-PR backlog snapshot

| Issue | Local implementation | Verified here | Blocker or remaining work |
|---|---|---|---|
| [#1 W00](https://github.com/german-webdev/voodoo-engine/issues/1) | [Baseline and decisions](BASELINE.md) | Local platform, tools, dependency sources and constraints inventoried | Confirm production filesystem and secret-provider choices |
| [#2 W01](https://github.com/german-webdev/voodoo-engine/issues/2) | Rust workspace, lock, facade, [formats](FORMATS.md), external consumer | Frozen builds, two offline data sources, incompatible major rejected | Reproduce on the remaining platforms |
| [#3 W02](https://github.com/german-webdev/voodoo-engine/issues/3) | Rust fixtures, independent Python oracle, clock, fault points, process fences | F and V1 match, deliberate corruption rejected | Independent egress observation and isolation unavailable. All network scenarios blocked |
| [#4 W03](https://github.com/german-webdev/voodoo-engine/issues/4) | Single owner, bounded queue, leases, stop effects, replay | API-01…06 subsets, including seeds 0…999 | Exercise real adapter cancellation and blocked owner I/O, expand resource tests |
| [#5 W04](https://github.com/german-webdev/voodoo-engine/issues/5) | SQLite, private staging, checksums, publication, memory-only secret input | FS-01…06 and SEC-01 subsets below | Native desktop matrix, mount and power-loss tests, full deletion, migration and secret-provider tests |
| [#6 W05](https://github.com/german-webdev/voodoo-engine/issues/6) | Public API consumer, interrupted child processes, independent byte checks | Paused prefix and one result on Windows 11 and Ubuntu 22.04 under WSL2 | Repeat on Windows 10 and Ubuntu 24.04, including the full repetition budget |
| [#7 WR1](https://github.com/german-webdev/voodoo-engine/issues/7) | [English policy](../CONTRIBUTING.md), PR template, read-only workflow and aggregate gate | Local metadata, YAML structure and success/failure/skip/cancel/missing evidence cases | Verify hosted checks and actual branch and tag enforcement separately |
| [#8 WA1](https://github.com/german-webdev/voodoo-engine/issues/8) | Link probe, Android OS boundary, pinned NDK and mandatory job in proposed gate | AND-01 local ARM64 ELF inspection and incompatible ABI control | Android runtime, AAR, JNI and device acceptance remain open |

No network implementation or delivery work from #9–#17 was attempted. #18 requires a separate device campaign after its prerequisites. The immediate platform task is to reproduce the interruption suite on native Windows 10 and Ubuntu 24.04 before qualifying P1.

## Measured results

- Windows 11 x64 on NTFS passed 27 Rust tests for each of the default and no-default configurations. The Windows suite includes junction, sharing and handle-based deletion cases. Format, Clippy with warnings denied, frozen builds, standalone library and independent oracle passed.
- Ubuntu 22.04.5 x64 under WSL2 passed 25 applicable Rust tests on ext4, including the two barrier tests built separately. The Linux target passed cross-Clippy and the release executable passed the small, file and tree cycles. Platform-specific counts differ because the guest uses a symbolic link test instead of the three Windows-specific tests.
- The 24 MiB cycle confirmed exactly 5,242,880 durable bytes before pause and after reopening. The next 262,144-byte write became visible in the map only after commit, giving 5,505,024 bytes. Final length was 25,165,824 bytes. The external reader matched all bytes and observed one new result alongside the preserved sentinel. The V1 tree retained a.bin, b.bin and c.bin under one numbered root.
- A full series comprises the clean case, lost Add receipt and 15 process fences per layout. Fences cover before/inside/after write, both sides of sync, checkpoint, intent, rename, directory barrier and published commit. For each of the 15 cases another child is killed on recovery entry. The parent then reopens, resumes as needed and reopens the finished result. Separate stale callback tests check the absence of a second write after stop.
- Windows passed ten rounds of the full series for both layouts. The final Windows lab executable SHA-256 was `972bfa2f97dea5ee7cf679e21ad7da886d71edd1fefd4a8ad6a2a9c8e75b4e42`. The additional 100-round runs after rename for file and tree and before the published commit for the tree used the preceding Windows build, before the missing-root and failed-drain changes.
- The initial Linux lab build (`8283845545fc4b544f2de834188b5f0a30d34ecbf79cefad21f1b89c593e5784`) passed ten rounds of the full series for both layouts plus 100 after-rename trials for the tree. The final Linux build (`4d992d23c2c4995a9a2e12191e4802d464e93aba67a0d9a263defc4365ddfdb0`) repeated every boundary once with the stricter phase assertion after the missing-root and drain changes. Repetition evidence from WSL2 is supplementary. The guest cannot qualify either a native Ubuntu host or a physical power interruption.

| Fixture | Independent expected and observed ID |
|---|---|
| F(0), SHA-256 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| F(4097), SHA-256 | `7ca5af2387ca92dc5d199d392bab61ba1e7f6e92e1fa1f3648677e58245951a8` |
| F(24 MiB), SHA-256 | `836a300e0e3d4da45a08fe3a04669dafc33b95ff60842571ee9ef2ee44e689e5` |
| V1 info, SHA-1 | `54a9eaba5a4629f029a91d67e6fdadce7ee3f3e5` |
| V1 private info, SHA-1 | `66177ea404489956aea8e96a580a6f9d5223b44a` |

## Evidence by test ID

| ID | Observed behavior | Boundary |
|---|---|---|
| K01 / API-01 | Cached and generated data yield matching normalized states. Retries reuse a receipt across process exit. Conflicting keys, stale versions, invalid batches and unknown majors leave the snapshot unchanged. 10,001 revisions force reset and fresh subscription succeeds | Full snapshot events, pull replay, one ordinal per transaction |
| K02 / API-02 | Five root slots, two admissions, explicit replacement waits for the busy victim, reduced limit converges to one. A waiting task gets the next ordinary admission after ten bypasses | A test initially counted from one slot too late. Enqueueing the waiting task after the initial admission made the boundary explicit |
| K03 / API-03 | Individual and global holds, StartOnly, repeated ResumeAll and event-based replica match after reopen, including a source failure | Synthetic source |
| K04 / API-04 | 1,000 deterministic reducer permutations, worker held at sync, delayed input and failure, remove, retry, incomplete shutdown, failed drain, replay of failed effect | Seeded model and selected real I/O barriers. A synchronous publication serializes competing control calls |
| K05 / API-05 | One writer credit, 256 ordinary commands, reserved stop, delayed clock, 2 MiB/s per task and 3 MiB/s aggregate. Old lease rejected after resume | Sampled token-bucket boundaries. No real network, TLS buffers or upload rate |
| K06 / API-06 | Class-to-action mapping for 14 categories, null unknowns, safe typed errors | Unknown total is a view serialization test. Offline input itself requires a known length |
| S01 / FS-01 | Unsafe components, hardlink substitution and swapped parents refused. Windows junction and sharing-denied handle tested. Linux symbolic link tested | Caller supplies a trusted private profile. No general path grants, hostile mount swap or security certification |
| S02 / FS-02 | Number gaps, compound extension, bare name, common directory, concurrent claims, Ask, exhaustion and a late collision preserve the original | Fixed file and tree layouts. HTTP filename parsing belongs to P2 |
| S03 / FS-03 | Injected short write, no space, busy, sync and transaction failure preserve the prior watermark. Unconfirmed suffix excluded. A changed byte prevents publication | Synthetic fault hooks and real process termination. No full-volume or power-loss experiment |
| S04 / FS-04 | Prepared intent, old only, target only, both, neither, missing result and competing target. External observer validates complete bytes. One publication event on replay | Windows has no directory fsync in this implementation. Empty stages retained. No cleanup guarantee |
| S05 / FS-05 | Changed bytes with restored timestamp, truncation, missing and restored root, WAL recovery, damaged state checksum and newer schema | No migration implementation or backup restoration campaign |
| S06 / FS-06 | RemoveRecord preserves payload. Windows confirmation rejects changed content, replay, stale revision and restart. Adjacent file survives confirmed single-file deletion | Tree, partial and Linux deletion fail closed. No interrupted multi-object deletion test |
| S07 / SEC-01 | Synthetic markers, including encoded forms, absent in inspected snapshot, events, database and WAL. Reopen requires fresh input and explicit resume | Memory-only provider. No protected provider, crash-dump or diagnostic-archive qualification |

The Windows observer uses a read-only handle with delete sharing so that it can check bytes as soon as the rename becomes visible. A normal Python open occasionally failed during the short lifetime of the rename handle. A separate transient nonempty-directory error during Windows test teardown led to bounded retries of temporary-directory cleanup only. Engine operations and content checks are never retried by that handler.

## Reproduction

Rust 1.94.1, x64, default and no-default builds on Windows. The local Rustup channel named stable supplied the pinned release. Check `rustc -Vv` before using that override. Lock SHA-256 is `2811f7d1ccfffe1a7996715ab742f25892a725840155f5f096f5c8025b80670a`.

```powershell
$env:RUSTUP_TOOLCHAIN = "stable"
rustc -Vv
cargo fetch --locked --offline
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --frozen -- -D warnings
cargo build --workspace --frozen
cargo test --workspace --frozen
python tools/checks.py
python tools/desktop.py
cargo build --release --frozen -p ve-lab
$env:TEMP = (Resolve-Path target).Path
$env:TMP = $env:TEMP
python -B lab/cycle.py target/release/ve-lab.exe --crash --kinds tree file --rounds 10 --jobs 3
python -B lab/cycle.py target/release/ve-lab.exe --kinds file --points AfterRename --rounds 100 --jobs 3
python -B lab/cycle.py target/release/ve-lab.exe --kinds tree --points AfterRename BeforePublished --rounds 100 --jobs 3
```

The cache was initially populated from crates.io. A cold environment needs the dependency preparation step `cargo fetch --locked`. The desktop script also exercises `--no-default-features`. A separate Windows build from a temporary source-only copy checked independence from previous build outputs. The recorded measurements predate the initial feature commits.

### Cross-check on Ubuntu 22.04.5 under WSL2

The guest lacked Cargo and GCC. Compilation ran on Windows using the official Rust 1.94.1 Linux standard library and Zig 0.14.1 as the C compiler and linker. Test executables ran inside the guest, using its ext4 temporary filesystem. This configuration has no native Ubuntu compiler evidence.

For this fallback, place the extracted `rust-std-1.94.1-x86_64-unknown-linux-gnu` tree and the Windows `ziglang` 0.14.1 wheel contents under `target/linux-tools`. The standard library archive SHA-256 matched the installed Rust distribution manifest, `74109ee2c19098f1d7122087dd338a8f643203b3ce678c9d58169db733e17a03`. Run in a new PowerShell process with Rust 1.94.1 selected.

```powershell
.\tools\wsl.ps1
.\tools\wsl.ps1 -Extended
wsl.exe -d Ubuntu-22.04 --exec python3 -B lab/cycle.py target/wsl-check/x86_64-unknown-linux-gnu/release/ve-lab --crash --kinds file tree
```

The extended switch repeats the same file and tree run used in the initial cross-build. The helper uses a separate output directory so it cannot replace a binary in an ongoing test. In a native Linux build the lab accepts the same flags with the Linux binary and Python 3.

### ARM64 link evidence

Use an existing Android SDK with NDK 28.2.13676358 (r28c), the Rust target aarch64-linux-android and a prepared Cargo cache. An explicit NDK directory may be passed as the script's first argument.

```powershell
cargo tree --frozen -p voodoo-engine --target aarch64-linux-android
python tools/android.py
```

The separate cdylib calls the facade to open a disposable host-supplied profile, inspect the snapshot and shut down. The contract, scheduler and writer come from the same library as on desktop. The engine has no dependency on the lab, shell, Java process or CLI. Windows bindings are target-specific. The Android branch uses Bionic and a direct no-replace system call in place of a glibc wrapper. The directory descriptor path, file locks and kernel policy still need device tests. Treat the probe entry point as disposable.

[AND-01 metadata and symbol list](AND-01.json) records the clean build revision, lock, Clang and SHA-256 after the review fixes. The only test .so was linked against API 26 with undefined-symbol checks. Dynamic dependencies were libc.so, libdl.so and libm.so. All four LOAD alignments were 16,384. Only ve_probe was exported. A temporary copy marked x86-64 was rejected. Static alignment says nothing about runtime page support. The required aggregate includes android-arm64. Runtime acceptance, app packaging and publishing remain separate decisions.
