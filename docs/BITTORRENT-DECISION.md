# BitTorrent backend decision

**Defer selection.** Neither tested build passed BT-11. Keep both out of the engine, CLI and packages. Closing [#16](https://github.com/german-webdev/voodoo-engine/issues/16) records the evaluation outcome only. Integration, [desktop qualification](https://github.com/german-webdev/voodoo-engine/issues/17) and the integrated release remain blocked. [Android embedding](https://github.com/german-webdev/voodoo-engine/issues/18) also needs a positive decision and independent device evidence.

One production adapter must handle **v1, v2-only and hybrid** through both local `.torrent` and magnet inputs. For hybrid accept either topic independently and verify both when supplied. Never drop a conflicting topic, retry as v1 or switch libraries behind the user's back.

## Why both stopped

Use the [common contract and controls](BITTORRENT-LAB.md), [pinned builds and reproduction steps](BITTORRENT-SCREEN.md#reproduction) and [input-by-input results](BITTORRENT-SCREEN.md#bt-11-observations) from [#15](https://github.com/german-webdev/voodoo-engine/issues/15). An [independent rerun](https://github.com/german-webdev/voodoo-engine/pull/29#issuecomment-8161849721) reproduced both failures. The screen succeeds when it reproduces the recorded observations, including the blockers.

| Tested path | Decisive failure | Limits of the positive evidence |
| --- | --- | --- |
| libtorrent-rasterbar 2.1.3, CPython wheel | Remove only the required top-level `piece layers` from the local multi-piece `ve-edge` hybrid. Direct import reached session metadata with unchanged identities. Local inspection must reject this file before adding it. | All ten valid `ve-set` cases progressed from subset to full bytes. The missing-layer case used no peer or payload and establishes no corrupt publication. |
| librqbit 9.1.0, Rust probe with `rust-tls` and `disable-upload` | The v2-only torrent failed decoding. The v2-only magnet and lone hybrid `btmh` required v1. A conflicting hybrid still listed via `btih`. | Listing via v1 proves neither hybrid verification nor transfer. There was no payload or recovery trial. |

These findings apply to these builds and entry points. A new version or a host validator changes the candidate and needs fresh evidence.

## Evidence by target

The [three required desktops](BASELINE.md#environment-and-checklist) each need independent results. For **both** builds, candidate BT-01 through BT-10 and PERF-07 were skipped. Unmeasured cells carry no credit. CI checks the workspace and lab fixtures separately from live candidate trials.

| Target | Correctness and privacy | Restart and resource use | Release dependencies |
| --- | --- | --- | --- |
| Windows 10 x64, NTFS | No candidate trial or validated network isolation | Unmeasured | Neither native build nor clean installation verified |
| Windows 11 x64, NTFS | Offline inventory and observer tests only. No native candidate traffic tested | Unmeasured | Cross-building the Linux probe gives no Windows runtime evidence |
| Ubuntu 24.04 x64, ext4 | Offline lab checks in CI. Neither candidate exercised | Unmeasured | No candidate package or installation verified |
| Ubuntu 22.04 x64 under WSL, additional evidence | Both failures above. Loopback traces covered explicit TCP seeds with discovery off. Private and DHT controls used the reference client | Limited libtorrent restart and process samples below | Linux wheel and development executable inspected only |
| Android ARM64 | Neither candidate linked or exercised on device | Process death, storage revocation, teardown and resource use untested | Engine link check excludes both. No candidate NDK build or AAR verified |

In the separate WSL v2 proof interruption, libtorrent finished after explicit peer reinjection with zero proof replies. A new process with a truncated tail obtained one proof and 17 blocks and matched the full tree. Same-session proof retry, automatic peer recovery and durable pause remain open. Neither clean process exit demonstrates in-process callback or write drain.

The [diagnostic samples](BITTORRENT-SCREEN.md#diagnostic-samples) show peak process memory of 33,092–33,440 KiB including Python versus 14,848–17,536 KiB for the list-only Rust probe across `ve-set` cases. Different work, wrapper overhead and single observations preclude a comparison. CPU cost, sustained memory pressure, disk contention and recovery percentiles remain unknown. Repeat paired runs on matched hardware within each OS.

## Integration and maintenance costs

- **C++ via FFI.** Budget a versioned C interface, per-target builds and debugging across two runtimes. Keep opaque handles and paired allocation and destruction on the owning side. Contain exceptions and panics. Copy alerts before the next drain, bound the queue and reconcile overflow from current state. Test cancellation during blocking work, disk confinement and session teardown under load. Maintain matching DLL/SO and runtime packages across upgrades. The wheel has unknown build flags. Verify Boost, TLS, embedded components and C++ runtime provenance in a pinned source build.
- **Rust library.** A direct Rust call avoids a custom C++ ABI. It still requires runtime ownership, storage and endpoint controls, and proof that workers have stopped. The observed stop implementation's fixed wait cannot certify this. Verify native AWS-LC builds, trust integration and upload controls with the actual shipping features.
- **Both.** The [dependency inventory](BITTORRENT-SCREEN.md#integration-risks-and-unrun-work) records BSD and Apache-2.0 declarations respectively. Audit exact artifacts, transitive licenses, notices and redistribution terms before acceptance. On ARM64 verify NDK dependencies, runtime packaging, JNI lifetime, page sizes, private storage and revoked provider grants on device. No mobile support claim follows from desktop results.

Under the [adapter contract](../lab/src/bt.rs) the host must retain the storage grant until confirmed shutdown drains sockets, callbacks and writes. Reject stale generations. On failure keep ownership and block reuse. Treat resume data as versioned hints, recheck disk on incompatible state and restore neither peer consent nor upload permission.

## Conditions for reconsideration

1. First try strict bounded offline validation before libtorrent import. Reject missing or inconsistent required layers in local files while allowing magnets to acquire and verify proofs. Retest librqbit when it can complete v2-only and enforce hybrid identities. Consider another library under the same contract if both remain blocked. A new protocol implementation would require separate scope and interoperability work.
2. Pin the complete adapter and dependencies. Repeat isolation controls and BT-11 on each required desktop with the same inventory. Require all topic forms, subset then full selection, exact bytes, interrupted proof recovery, restart, rejection of malformed inputs and bad peer proofs, and no false publication. Stop on any mandatory failure.
3. Run BT-01 through BT-10 on survivors. Require safe paths, no payload before selection, consent before public discovery, private tracker isolation through failover, transport and stall recovery, recheck, pause and shutdown without late writes, upload limits and read-only seeding. Verify effective capabilities and explicit refusals for unsupported optional modes. Require reproducible builds and distribution clearance on every mandatory target.
4. Run PERF-07 per target and format on 64 MiB inputs. Require 20/20 correct runs per scenario and p95 to the first verified piece within 10 s for local metainfo, 20 s for magnets and 15 s after approved peer return with a free slot. Separate metadata time, discovery delay and recovery. Report failures, worst delay and completion fraction over five 30-minute runs with interruptions every five minutes.

## Comparison after admission

**Neither build is eligible.** No score or winner. The worst mandatory desktop result is unknown for both. WSL cannot replace a required target. Never average away a failure or rank incomplete evidence.

| Category | Weight | Score per candidate and desktop, 0 to 5 |
| --- | ---: | --- |
| Long-run reliability | 30% | Five times the fraction completed within deadline |
| Recovery and metadata time | 20% | Mean of normalized time scores |
| Memory and CPU | 15% | Mean of normalized resource scores |
| Maintenance and delivery | 20% | One each for repeatable build, single runtime, no custom ABI, verified clean install and rehearsed update |
| Transport and diagnostics | 15% | One each for uTP, recovery after UDP loss, peer-source counters, stalled-request diagnostics and disk pressure reporting |

For each measured cost use `5 × best eligible cost / candidate cost` on the same target. Sum `weight in points × score / 5` per desktop and compare the lowest total for each candidate. Required formats earn no bonus. For gaps below five points prefer simpler proven delivery at comparable reliability. Record a superseding reviewed decision selecting one fully qualified adapter before starting integration. Until then keep BitTorrent unavailable.
