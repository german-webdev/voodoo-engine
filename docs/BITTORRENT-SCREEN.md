# BitTorrent candidate screen

[W12 / #15](https://github.com/german-webdev/voodoo-engine/issues/15) stops at **BT-11 for both builds**. Neither qualifies for the remaining suite or for integration. The [decision](https://github.com/german-webdev/voodoo-engine/issues/16) must retain all mandatory formats. These are isolated API probes. There is no production adapter, engine dependency or CLI change.

## Reproduction

Use an empty staging directory, the [lab prerequisites and controls](BITTORRENT-LAB.md), CPython 3.10 x86-64 on Linux, Rust 1.94.1 and a C toolchain for native crates. Before entering the lab, obtain the [PyPI libtorrent 2.1.3 wheel](https://pypi.org/project/libtorrent/2.1.3/#files) named `libtorrent-2.1.3-cp310-cp310-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` as `target/bt15/lt.whl`. Use the published binary as built. Its exact upstream compiler flags are unknown. The probe additionally checks the unpacked module hash. The [standalone manifest](../lab/bt-rq/Cargo.toml) and adjacent lock pin [librqbit 9.1.0](https://crates.io/crates/librqbit/9.1.0), default features off, `rust-tls` and `disable-upload`, dev profile without debug info. Keep this workspace separate from shipping builds.

```sh
echo '5f15ff022e13deabd863544a9d7ec228e6f4501a215225a01de783e2b18ac534  target/bt15/lt.whl' | sha256sum -c -
python3 -B -m zipfile -e target/bt15/lt.whl target/bt15/wheel
cargo fetch --manifest-path lab/bt-rq/Cargo.toml --locked --target x86_64-unknown-linux-gnu
cargo build --manifest-path lab/bt-rq/Cargo.toml --frozen --target x86_64-unknown-linux-gnu --target-dir target/bt15
cargo tree --manifest-path lab/bt-rq/Cargo.toml --frozen --target x86_64-unknown-linux-gnu -e normal
readelf -d target/bt15/wheel/libtorrent/*.so
readelf -d target/bt15/x86_64-unknown-linux-gnu/debug/ve-bt-screen
python3 -B lab/test_bt.py
bash tools/bt-screen.sh target/bt15/wheel target/bt15/x86_64-unknown-linux-gnu/debug/ve-bt-screen
```

Only run the two trusted artifacts through [the launcher](../tools/bt-screen.sh). Exit zero means the **observations including the failures** reproduced. A changed outcome stops the run for review. Never interpret a successful reproduction as candidate approval.

The [driver](../lab/bt_screen.py) regenerates and checks the full inventory before each build. It repeats the blocked TCP and UDP control, private TCP and uTP transfers and explicit local DHT case. The controls observed 2, 2, 2 and 4 destinations respectively. The candidates use only open synthetic inputs, no trackers, no discovery and one explicitly supplied TCP seed. This bypasses tracker and discovery timing. The seed negotiates the metadata channel, checks the handshake topic, accepts arbitrary peer IDs and serves blocks by index and offset. The fixed reference transcript does not constrain the candidate.

Each add gets a temporary working directory, HOME and payload tree. Only the intentional restart retains its own files. The namespace has loopback only, no external route and dropped capabilities. Independent per-thread `strace -ff -yy` records socket operations and descriptor writes. Allow local kernel route queries and the seed only when expected. Reject unexpected connects, sends, listeners, alternate I/O such as splice or io_uring, and incomplete thread exits. The seed checks actual exchanges separately. These checks cover the pinned processes, not hostile programs, filesystem sandboxing or production privacy certification.

## BT-11 observations

Ubuntu 22.04 x86-64 under WSL, Python 3.10.12, strace 5.16. The Rust executable was cross-built on Windows with the Linux GNU standard library and Zig 0.14.1 as C compiler and linker. The commands above describe a native Linux rebuild with the same dependency choices. CI runs the offline corpus and observer tests. It does not execute this live experiment.

| Open ve-set input | [libtorrent-rasterbar](../lab/bt_lt.py) | [librqbit](../lab/bt-rq/src/main.rs) |
| --- | --- | --- |
| v2-only torrent | Complete | Decode error |
| v2-only magnet | Complete | Requires v1 before contacting seed |
| v1 torrent | Complete | Listed |
| v1 magnet, hex and Base32 | Both complete | Both listed |
| Hybrid torrent | Complete | Listed via v1 |
| Hybrid magnet, btih hex and Base32 | Both complete | Both listed via v1 |
| Hybrid magnet, btmh alone | Complete | Requires v1 before contacting seed |
| Hybrid magnet, both | Complete | Listed via v1 |
| Hybrid magnet, correct btih and conflicting btmh | Metadata failure, no payload | Listed via v1 despite mismatch, no payload |

**Complete** means one handle progressed from the middle file (131,072 bytes) to all three (524,288 bytes), with both hybrid identities checked where applicable. Each of the ten cases served 32 blocks and matched the independent final byte oracle. The subset check uses reported file progress, without a separate publication step. **Listed** means a real list-only add returned the expected v1 identity. It gives no credit for hybrid integrity or payload.

- **librqbit blocker.** Supply the exact `ve-set-v2-open.magnet` without any tracker. The [add path](https://github.com/ikatson/rqbit/blob/4309d38769ef93f6ee4f01a1ab147009a197fa8f/crates/librqbit/src/session.rs#L1106-L1114) requires `as_id20`. Parsing a btmh alone is insufficient. Replacing just the 64 hex digest characters of the hybrid btmh with ones also reproduces the conflicting-topic row. Stop after the input matrix for this build.
- **libtorrent blocker.** Take `ve-edge-hybrid-open.torrent`, whose 524,305-byte tail spans three pieces. Delete only the top-level `piece layers` key and re-encode. Both info hashes stay unchanged. [BEP 52](https://www.bittorrent.org/beps/bep_0052.html) requires rejection of the incomplete local file. Both the original and the invalid copy passed `load_torrent_buffer`, session add and `has_metadata` with matching identities and no peer or payload. Replacing the layer bytes with zeros instead was rejected, as were removal of the tail root, a renamed tree entry, shortening the pad by one and reversing the v1 file order. This disqualifies this direct import path under the local inspection contract. It does not demonstrate corrupt publication. A future adapter could enforce strict host-side validation and repeat admission.
- **Proof interruption.** On `ve-edge-v2-open.magnet` the seed disconnected on the first piece-layer request before serving payload. The harness explicitly reintroduced the peer. The client completed 524,322 logical bytes in 34 blocks with zero proof replies on that connection sequence. A fresh process with the tail truncated to 262,144 bytes received one proof reply and 17 blocks. Both outputs matched. This leaves same-session proof retry unproven.

### Diagnostic samples

One traced run per input, no performance ranking. For the seven ve-set magnets the libtorrent interval from resume to metadata was 516–517 ms. The five successful librqbit magnet adds took 56–60 ms from add to list response. These include different wrappers and polling costs. The interrupted libtorrent case took 516 ms to metadata, then separately 1,038 ms from explicit peer reinjection to full completion. Restart metadata took 517 ms. No peer recovery sample exists for librqbit. Process `VmHWM` sampled before exit across ve-set positives and refusals was 33,092–33,440 KiB for the Python binding and 14,848–17,536 KiB for the Rust probe. The binding includes Python and the Rust run stops at listing. These samples cannot establish production memory budgets.

## Integration risks and unrun work

| Area | libtorrent-rasterbar | librqbit |
| --- | --- | --- |
| Release dependencies | Wheel declares BSD. ELF needs libstdc++, libgcc_s, libc, libpthread, libm, libdl, libutil and the loader. Verify embedded libraries, Boost, TLS, notices and build flags from source before redistribution. | Apache-2.0 crate. ELF needs libc, libm, libpthread, libdl and the loader. The resolved graph includes Tokio 1.54.1, librqbit-utp 0.7.0, rustls 0.23.46, platform verifier 0.7.1 and native aws-lc-sys 0.47.0. Audit transitive licenses and notices independently. |
| Ownership and shutdown | The process owns the session and handles. A native bridge needs opaque handles, paired destruction, exception containment, copied alerts and a [session shutdown barrier](https://www.libtorrent.org/reference-Session.html) before returning storage. | The probe owns the runtime and session. [Stop](https://github.com/ikatson/rqbit/blob/4309d38769ef93f6ee4f01a1ab147009a197fa8f/crates/librqbit/src/session.rs#L1070-L1086) cancels and waits one second. Establish worker and disk completion explicitly before reuse. |
| Android ARM64 | The CPython wheel cannot serve as the mobile ABI. A pinned NDK build, C++ runtime packaging and device teardown tests remain open. | Cross-link all native code, validate platform trust integration and test runtime cancellation and storage grants on device. The engine's link job excludes this probe. |

Both processes exited with clean thread traces. In-process cancellation, callback drain and late writes remain unverified. Windows native network trials and Android trials were skipped. Ubuntu 24.04 CI only checks offline behavior. No public swarm, private tracker qualification, large-file series, adversarial peer proof, or full restart matrix was attempted after the early failures. Candidate BT-01 through BT-10 and PERF-07 were **skipped for both**. Discovery consent, private failover, transport fallback, stalls, selection isolation, durable resume, rechecks, upload enforcement and seeding remain unqualified. Reference controls cannot substitute for these results.
