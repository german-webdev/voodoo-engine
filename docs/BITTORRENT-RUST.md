# Rust libtorrent trial

[#31](https://github.com/german-webdev/voodoo-engine/issues/31) remains open. The [backend decision](BITTORRENT-DECISION.md) still gates integration. This is a lab-only implementation of [BtBackend and Session](../lab/src/bt.rs). No service, engine command, public API, package or release changes.

## Ownership

The [Rust owner](../lab/src/rasterbar.rs) starts one disposable [worker](../lab/bt_worker.py) for each inspection. The trusted supervisor supplies the interpreter, script and extension paths. The worker starts with isolated Python, disabled site initialization and no bytecode writes. It retains the bounded immutable admission object through prepare. Rust checks the digest of local bytes, caches an exact copy of the manifest and consumes the pending worker once. A later source invalidates the pending admission. Both metainfo and magnet use the [strict path and pinned extensions](BITTORRENT-STRICT.md). No native import happens during inspection.

- Only explicit `LabSeed` authorization permits the original synthetic endpoint. Other [lab policies](#discovery-and-transport) require their own grants. Silent discovery, unknown trackers and unapproved seeding fail closed. PEX and upload each require a separate explicit public profile. No tracker URL becomes authority. Magnet resolution checks caller limits during metadata and proof acquisition. The Rust host owns the selection, accepted epoch per task and command order. A later epoch cannot acquire the task until the previous session confirms shutdown, even with a different grant. No implicit selection change while running.
- The process boundary contains the CPython to C++ binding. Rust never receives a handle from libtorrent. The Windows-only filesystem check uses one unsafe Win32 call with a live local file handle. A bounded request queue and a single pump handle the two blocking pipe directions. The owner polls deadlines and cancellation. Unexpected frames, lost replies and worker failures stop the transaction. Forced process termination is a failed session. Only an acknowledged shutdown followed by successful process exit and a joined pump releases the claim normally.
- The [Windows trial](BITTORRENT-WINDOWS.md) uses a separate NTFS lease and independent ETW observation inside disconnected Hyper-V guests.
- On Linux the owner locks the staging directory and checks existing entries against the admitted file tree. It rejects links, unexpected entries and oversized files. Trials require a fresh, exclusive supervisor-owned directory with no external writers. This does not prevent adversarial replacement after admission. The adapter reports confined storage as unavailable.
- Checkpoints return no blob. Never restore peers, paths or permissions from resume state. Each restart uses the original source and a fresh grant containing only the logical tree. The first v1 restart exposed an extra libtorrent part file from overlapping pieces. The supervisor now keeps all auxiliary files in the retired grant and restores the payload alone. The Rust owner still rejects unexpected files. The staged result must pass an independent full disk recheck and a successful shutdown before the harness accepts it. The lab has no publication operation.

## Run

Use Rust 1.94.1 and the locked workspace. Prepare the dependency cache first. The desktop suite runs the offline Rust tests without a native extension. For direct checks run

```sh
cargo test --frozen -p ve-lab --test rasterbar
cargo build --frozen -p ve-lab --example bt_trial --example bt_inspect
```

On an Ubuntu 24.04 x86-64 ext4 test VM with Python 3.12, curl, iproute2, util-linux and strace, run `bash tools/bt-ubuntu.sh`. The [launcher](../tools/bt-ubuntu.sh) stages a checksum-pinned wheel before isolation. If strace is absent it extracts the distribution package to the temporary directory. Only creating a private network namespace and raising its loopback need privilege. It drops privileges, clears the environment, checks the [isolation controls](BITTORRENT-LAB.md#network-admission) and runs the full matrix. It refuses WSL for this target. The Ubuntu 24.04 CI job runs this sequence, including live synthetic traffic. A successful build or an offline test alone provides no transfer evidence.

For an additional Ubuntu 22.04 WSL run with the pinned CPython 3.10 wheel and Linux executable use the original lab launcher with an explicit second argument

```sh
bash tools/bt-strict.sh target/bt15/wheel target/debug/examples/bt_trial
```

Never invoke the trial binary or worker on the host network. Omitting the binary runs the [original Python trial](BITTORRENT-STRICT.md). The [Rust driver](../lab/examples/bt_trial.rs) exercises the actual trait methods. The independent seed, observer and byte oracle require the same inventory and controls in both modes.

## Source inspection

The native launchers run [BT-01](../lab/bt_sources.py) after BT-11. The supervisor reads synthetic ve-set metainfo from disk and retrieves identical bodies from a loopback HTTPS origin. It checks the peer against a fresh certificate for the loopback IP without changing system trust. Only the supervisor handles HTTPS. This tests source parity at the adapter boundary and does not qualify a production HTTP client.

Each batch sends 40 framed inputs to the [Rust inspector](../lab/examples/bt_inspect.rs). Require exact format, paths, file IDs, lengths, tracker tiers, privacy flag and source digest for v1, v2 and hybrid. Require three distinct manifest IDs and the same IDs in both batches. Regenerate the negative corpus from the small mutations in the source suite. It covers duplicate keys, noncanonical integers, length overflow, trailing data, zero piece length, path traversal, inconsistent hash counts and file layouts where applicable, plus each of the five caller limits exceeded by one.

All 37 invalid inputs must leave no pending admission. Three exceed the byte limit before worker startup. Count 37 workers per batch including the three valid cases. Require clean exits, no observed network destinations under ETW or strace and an empty working directory afterward. The inspector supplies no grant or native binding and never prepares a transfer. The directory check alone cannot exclude transient file opens. These batches give no evidence of tracker or payload behavior after prepare.

## Delayed selection

The [BT-02 peer](../lab/bt_magnets.py) generates a separate 183-file fixture. Each format has multiple 16 KiB metadata blocks. Verify the advertised handshake topic independently for both v1 encodings, v2 alone and all four hybrid variants. The peer sends the blocks in reverse order and repeats one exactly. An offline test crosses a request window boundary and exercises the duplicate limit.

For each magnet the first Rust owner must recover from a rejection and an inconsistent total size. Require one verified manifest and a 15-second delay before exit. The peer expects no extra bytes on the metadata connections and no new connection during the delay. Leave the staging directory empty. The supervisor starts a new owner from the same input without resume data. It requires a conflicting duplicate and a canonical but forged info dictionary to fail before a valid retry succeeds. Require the same manifest ID and admitted digest, the second file's exact piece set and bytes, then one complete staged result with every file verified. Each owner has an independent trace. Require all seven cases to succeed.

This covers a supervisor restart between resolution and selection. No production queue, persistent task row, public discovery, upload or publication is exercised. Keep queue deduplication and crash recovery outside this result. The deliberate delay is not a performance sample.

## Discovery and transport

The [supervisor](../lab/bt_routes.py) adds 28 trials after BT-02. It runs the same Rust owner and pinned binding. Independently require the exact destination set for each owner and worker, the wire transcript, selected digest and complete file contents. A private disclosure must stop before prepare and leave no payload. Run only through the disconnected launchers.

- Eight tracker trials exercise IPv4 and IPv6 with compact and dictionary HTTP responses, HTTPS with a per-trial certificate and UDP. Two unavailable HTTP trackers precede the working tier. Reject malformed replies and mismatched UDP actions and transactions. Renew a refused connection ID. Check started and stopped in order for each selection. Completion is never announced in this staging-only exercise.
- Three local private inputs grant one tracker each. A public hybrid magnet grants one tracker for resolution and transfer. Two private magnets stop after metadata disclosure via DHT or a single tracker. They require a trusted local source before transfer.
- Two additional hybrid magnets supply only the v2 topic. Require the same truncated v2 identifier for resolution, discovery on each resume and every peer handshake, separately through an approved tracker and DHT. Offline tests reject the direct-only seed in discovered lists, an IPv6 tracker as an IPv4 DHT fallback and cleanup that would mask cancellation or a private disclosure.
- Three DHT-only inputs use a three-node synthetic chain, then reuse the final referral within the same worker. A missing or wrongly typed token prevents announcement without discarding validated peers. A fourth input explicitly allows both DHT and one fallback tracker when bootstrap fails. No shared or persistent cache exists.
- A v1 peer offers the first piece, waits for the client to report it and requests a block. Require no unchoke or block response, then verify completion on reconnection. With zero unchoke slots alone the local peer received 16 KiB before the worker failed. Disable the native local-network exemption as well. This test does not qualify positive upload limits or seeding.
- One v1 tracker returns two peers. The first sends a corrupt block twice and delays the end of the piece. Require a second connection, the same block from the clean peer, correct subset coverage and exact bytes.
- Three tracker trials start with a synthetic 8 MiB prefix on disk and no resume authority. Change one byte in piece seven and restore the timestamp. Require requests for exactly that piece and the missing suffix for each format, followed by full verification of all 64 MiB. This isolates disk recovery from interruption and blob handling.
- Three public v1 inputs exercise native uTP only, UDP loss before handshake and loss during transfer. An independent UDP relay observes the SYN and data packets between the client and a separate pinned seed. A TCP seed must observe block requests after loss in mixed mode. After three seconds without payload progress the mixed worker pauses, flushes and retries the same approved endpoint over TCP. There is no downgrade in uTP-only mode.

The [discovery worker](../lab/bt_discovery.py) accepts only fixed numeric loopback endpoints. It never gives tracker URLs or native discovery authority to libtorrent. The protocol subset has bounded packet sizes and peer lists, rotates through validated peers from the current tracker when disconnected, and omits persistent discovery, periodic announces outside private pairs and general HTTP interoperability. DHT is IPv4 only. Magnet proof acquisition uses TCP. The Rust owner binds resolution consent to the pending admission.

The empty interface list prevented uTP progress for 60 seconds. With an explicit interface this binding also opened a TCP listener despite disabled incoming protocols. Permit exactly the fixed loopback port for these public uTP tests and require an independent unsolicited handshake to close without a reply. This does not demonstrate a listener-free uTP configuration. Private inputs are TCP only. The first mid-transfer loss also stalled for 60 seconds before the explicit fallback was added. Keep both failures in the record.

## Transfer policy

The [policy supervisor](../lab/bt_policy.py) runs four independent cases for each of v1, v2 and hybrid. Only local metainfo and loopback TCP are used. Every trial checks the exact endpoint set, wire messages, final bytes and a fresh disk recheck. Keep these observations separate from complete BT-05 and BT-10 acceptance.

- Public PEX requires consent for the originating tracker and exchange. The [receiver](../lab/bt_exchange.py) advertises one extension, accepts at most one 4 KiB packet per origin in the session and validates every compact address and flag count. The synthetic tracker supplies only P1. Only PEX supplies P2, which must accept the connection after the referral and deliver the file. The receiver caches the referral in this owner and never forwards peer lists. Native PEX stays disabled.
- A private pair explicitly binds two tracker indices. Only the active tracker receives announces. Refresh on a sample after its interval. A successful empty start or refresh keeps the same authority and clears any retry list. Require a live P1 through an empty refresh before the actual failure, with P2 accepting only after tracker two supplies it. On failure pause, drain, flush and remove the native handle before switching. Retire on pause as well, so a failed restart cannot revive P1 on P2's tracker. The first peer must still be connected at the failed refresh and closed before the second tracker starts. A separate trial injects unsolicited PEX pointing at a forbidden port. The client must never advertise PEX or contact the trap.
- A positive rate is limited to 16 KiB/s through 1 MiB/s on a fresh public single-file download with at least three pieces and one approved tracker. Withhold the final piece before granting one native upload slot. Disable the local rate exemption and redundant connection pruning in this profile. A peer announcing the last missing piece could otherwise be dropped as an uninteresting seed. On pause or completion of the other pieces, drain and retire the handle. Only a fresh zero-slot session can request the final piece. No upload permission survives this barrier.
- The witness advertises the reserved piece immediately. It demands 16 distinct 16 KiB blocks at 64 KiB/s before offering the middle piece. Allow 0.6 s for native scheduling and block granularity over four seconds. Require the exact 256 KiB count both from Rust and in the stopped announce. Keep the final connection interested and request another block after Rust reports verification. Reject any unchoke or block on that connection.

General upload and seeding remain unqualified. These trials do not cover simultaneous public and private transfers, private consent idle time, persistent counters, long interruptions or publication.

## Explicit read-only seeding

The [post-publication supervisor](../lab/bt_seeding.py) extends the isolated TCP trial with nine cases. Run it only through the disconnected launchers. The owner creates a separate synthetic result after a full recheck, reports one publication and explicitly grants a read-only root. Only a fresh single-file public grant with one component, three or more pieces, at most 4 MiB, a positive rate and an approved tracker is eligible. Omission and explicit off both leave seeding disabled. The generic read-only capability stays false outside this bounded trial.

Keep native storage confined to the paused staging lease. The [seed worker](../lab/bt_readonly.py) requests pieces through libtorrent read alerts and independently checks the published file. Only this worker handles outbound seed messages. It opens the result for reading, rejects links and reparse points, checks identity and size, periodically checks all bytes against a bounded snapshot and compares each block before sending. Retirement closes the socket, stops the tracker and joins the sender before releasing the lease. A stopped grant cannot resume downloads or publish again.

The peer queues 16 requests. The worker paces each reply and checks time and cumulative uploaded payload before the next block. The ratio denominator excludes padding. In each format the download already contributed 256 KiB. A limit of 500 thousandths on 768 KiB must stop after exactly eight more 16 KiB blocks. Hybrid also exercises time alone, both limits in both orders, manual stop, replacement and an in-place edit with the timestamp restored. Neither modified result may be repaired. The independent peer, owner sample and final tracker counter must agree.

A separate native polling experiment on the same size fixture exposed the reason for the send boundary. At 1 MiB/s the native counter reached 240 KiB for a 192 KiB threshold and the peer observed a truncated message. At 32 KiB/s the stream also ended mid-frame. The worker therefore makes each send decision before queuing the block. The live trial does not qualify arbitrary peers, general CLI or production publication, durable counters, concurrent untrusted filesystem writers or restart while seeding.

## Evidence boundary

The first Ubuntu CI run stopped during observer admission. A connected send lacked the expected address evidence. The single-threaded control client is now traced through close as well as connect. The observer correlates process, descriptor, protocol and destination, rejects reuse after close and checks endpoint or inode information when available.

The next run reached the candidate but could not classify a connected send. For a TCP write showing only a local endpoint the observer now requires the source port from the independent seed. An inode-only write must match a traced TCP connect to the permitted endpoint. The observer still rejects explicit destination changes.

The Rust trial passed the four controls on [Ubuntu 24.04 x86-64 ext4](https://github.com/german-webdev/voodoo-engine/actions/runs/52433462073/job/162198634164) at d0d2c74 and separately on Ubuntu 22.04 x86-64 under WSL. There were 30 correct initial transfers, ten restarts after truncation and 17 negative cases without payload. Every successful case checked stale epoch, duplicate selection, mutation while running, pause, empty checkpoint, pre-cancelled recheck, disk recheck and terminal shutdown. The multi-file cases also verified subset piece coverage at the seed and selected bytes on disk.

The first [mainline Ubuntu job](https://github.com/german-webdev/voodoo-engine/actions/runs/52435310499/job/162204797912) stopped with an unconfirmed worker result after six initial transfers. The output did not identify the failed operation or distinguish the sixth restart from the next initial transfer. Keep this failure in the record. The follow-up identifies unconfirmed command exchanges, including a failed worker exit after a shutdown reply. It reports the restart count, excludes paused and checking snapshots from completion and requires both a pause notification and a subsequent explicit disk flush notification before reading back files. These changes address possible timing windows. The original cause is unconfirmed.

The Rust sequence now also requires ten more v2 transfers alternating local metainfo and magnets, each followed by a fresh restart after truncation. This brings the required counts to 40 initial transfers, 20 restarts and 17 refusals. An earlier failure cannot be discarded by retrying.

Windows 11 x64 NTFS passed the offline Rust protocol tests. The Linux namespace and strace observer cannot serve as Windows evidence. Use the [Windows trial](BITTORRENT-WINDOWS.md) for native observation on disconnected targets. Neither Windows Server nor an ARM runner substitutes for x64 desktop Windows. Require the exact controls and transfer matrix on each target. Report source inspection separately. Keep the remaining BT-03 through BT-10 and PERF-07 gates open. A pinned wheel and process teardown cannot establish complete native build provenance, distribution clearance, in-process FFI drain, mobile portability or resource qualification.
