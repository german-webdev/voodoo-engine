# BitTorrent evaluation lab

[#14](https://github.com/german-webdev/voodoo-engine/issues/14) defines the common inputs and admission tests for [#15](https://github.com/german-webdev/voodoo-engine/issues/15). It does not choose a library or enable the CLI. Keep all identifiers in this corpus inside the lab.

## Adapter contract

Implement [BtBackend and Session](../lab/src/bt.rs) in an evaluation harness. The host owns the profile, task generation, cancellation flag, approved endpoints and publication. A backend owns its worker threads, sockets, internal indices, alerts and piece state. No library handle crosses the boundary. Keep inputs, peer details, paths, tracker strings and resume blobs out of diagnostics.

1. Report the exact build and effective capabilities. Require local metainfo and magnet for v1, v2-only and hybrid, including either hybrid topic and both together. Reject conflicts and unsupported requests explicitly. TCP-only, uTP-only and mixed are distinct trials. Never silently substitute TCP for requested uTP. Mixed mode must recover over TCP when UDP is lost.
2. Inspect locally within all supplied limits before file or network activity. Reject noncanonical metadata, unsafe paths and inconsistent layers. Return a stable manifest identity bound to the verified info, ordered logical files and tracker tiers. Preserve library mappings internally. Resolve magnets with metadata requests only. Match all supplied topics, honor cancellation and pause before payload requests. Obtain and check missing v2 proofs before trusting payload.
3. Default to silence, including DNS, inbound traffic, port mapping, local discovery and cached peers. Consent applies to one source and generation. An approved tracker grants only its own peers. Public discovery requires explicit permission per mechanism. Private metadata forbids public mechanisms even after earlier consent. On late discovery of private status, stop, isolate caches, report prior exposure and require a new local source. Drain the previous private tracker and its peers before failover. Ignore stale replies. Never inherit discovery from resume data.
4. Prepare paused. Bind selection to manifest file IDs, reject unknown or duplicate IDs and stale epochs. Confine writes to the grant. Only the owner may publish verified selected files. Never expose padding or adjacent bytes. Sample progress in selected verified bytes. For the middle v1 file verify both overlapping pieces. Pause drains workers before checkpoint. Treat resume data as untrusted hints and recheck from disk on restart, without uploading or automatically resuming. Missing or incompatible state requires a full check. Reconcile lost events from current state. Shutdown must acknowledge that callbacks, I/O and network activity have stopped. Keep ownership on failure.
5. Upload defaults to disabled. A positive byte rate is a ceiling. Post-completion seeding also requires explicit read-only permission and a verified complete tree. Stop on change without repair. Track unpaused seconds and uploaded payload divided by full non-padding bytes in thousandths. Reject a zero denominator. Stop at the first active limit or on manual stop. Preserve counters across restart. Keep seed status separate from successful publication.

## Reproduce the corpus offline

Use Python 3.10+ and a fresh destination. The desktop suite runs the test in a disposable directory. To retain inputs for independent trials run the other two commands once.

```sh
python -B lab/test_bt.py
python -B lab/bt_generate.py target/bt-inputs
python -B lab/bt_verify.py target/bt-inputs
```

The expected SHA-256 of `inventory.json` is `a1314ba93a7d2d233bc89fd2e09149f2ae28aa7d0e7dcd42893e123eb03ec09a`. It binds 20 torrent files, 46 exact-topic inputs, both kinds of identifiers, logical file names, byte counts, SHA-256 digests, v2 roots, piece layers and hybrid padding offsets. Use the same digest on every platform. Regenerate on mismatch and block trials until independently explained. The reader parses original bencoded spans, computes fixture bytes directly and walks the hash tree recursively. It imports neither the generator nor a candidate.

| Tree | Logical content | Specific check |
| --- | --- | --- |
| ve-set | First 524288 fixture bytes split into a.bin, b.bin, c.bin at 196608 and 327680 | Existing v1 IDs, hybrid gaps of 65536 and 131072 bytes |
| ve-edge | empty, short (17 bytes), tail (524305 bytes) | No root for empty, short final block and three piece hashes for tail |
| ve-large.bin | 64 MiB | Recovery and recheck |
| ve-meta.bin | 256 MiB, v1 only | Metadata spans multiple 16 KiB messages |

Each set has open and private variants. The first three cover all formats. Piece length is 256 KiB. See [BEP 3](https://www.bittorrent.org/beps/bep_0003.html), [BEP 47](https://www.bittorrent.org/beps/bep_0047.html), [BEP 52](https://www.bittorrent.org/beps/bep_0052.html) and [BEP 9](https://www.bittorrent.org/beps/bep_0009.html). These scripts accept only the fixed synthetic corpus.

## Network admission

Run `bash tools/bt.sh` from the repository root on Linux with unprivileged user and network namespaces, util-linux, iproute2, Python 3 and strace. On a Windows host use `wsl.exe -d Ubuntu-22.04 -- bash tools/bt.sh` from the same directory. This exercises the Linux network stack. For native Windows use the [disconnected Hyper-V trial](BITTORRENT-WINDOWS.md). Never run candidates on the host network. If isolation is unavailable, skip network trials and record that gap.

Every run creates a separate network namespace with only loopback, drops the capability bounding set and uses fresh temporary profiles. The launcher checks namespace identity, interfaces and routes. Only the independent observer may admit a run. It requires the exact set of protocols, operations, addresses and ports for each case using `strace -yy`. Two TCP refusals cannot satisfy the TCP and UDP control. No DNS, public bootstrap or host firewall changes are needed.

| Order | Required observation |
| --- | --- |
| Negative control | Both TCP connect and UDP send to the documentation address 192.0.2.1 fail with ENETUNREACH inside the namespace. Missing evidence fails the suite. |
| Private TCP | Only HTTP tracker 19080 and seed 19200 on 127.0.0.1. Verify both v1 pieces and the exact three-file tree. |
| Private uTP | Start separately with only tracker 19081 and UDP seed 19201. Repeat the same transfer. |
| Explicit public discovery within the lab | Bootstrap at 19100, follow two [DHT](https://www.bittorrent.org/beps/bep_0005.html) referrals to 19102 and reach TCP seed 19202. Start with only the v2 magnet. Check full metadata identity, a sibling proof and all file bytes. |

The seed and reference client implement fixed transcripts. The [uTP](https://www.bittorrent.org/beps/bep_0029.html) probe uses a lossless stop-and-wait subset. These controls demonstrate fixture behavior, not general transport conformance. The trace parser targets the reference client's ordinary IPv4 socket calls. It is not a sandbox for arbitrary native code. Keep external routes absent and extend observation for other I/O paths before testing candidates.

## Evidence and next gate

See the [strict libtorrent follow-up](BITTORRENT-STRICT.md) for the guarded path under #31.

See the [BT-11 candidate results](BITTORRENT-SCREEN.md) for the separate live exercise and its admission failures.

Windows 11 x64 (Python 3.13.11) and Ubuntu 22.04 under WSL (Python 3.10.12) reproduced the inventory and passed corruption and observer controls. Two consecutive isolated Ubuntu runs observed 2, 2, 2 and 4 distinct destinations respectively. The desktop CI suite covers offline inputs and simulated observations. The live namespace test is separate.

For each pinned build repeat admission, then BT-11 first. Check each topic form, subset and full selection, interrupted proof recovery, restart and negative fixtures. Preserve minimal failures and mark unsupported or skipped scenarios. Only eligible builds proceed to BT-01 through BT-10 and PERF-07 with identical fresh profiles and controlled endpoints. Record metadata latency separately from peer recovery. These controls do not score any library or establish native Windows interoperability.
