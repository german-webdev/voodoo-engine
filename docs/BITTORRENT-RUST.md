# Rust libtorrent trial

See the [PERF-07 trial](BITTORRENT-PERF.md) for separate first-piece measurements.

[#31](https://github.com/german-webdev/voodoo-engine/issues/31) remains open. The [backend decision](BITTORRENT-DECISION.md) still gates integration. This is a lab-only implementation of [BtBackend and Session](../lab/src/bt.rs). No service, engine command, public API, package or release changes.

## Ownership

The [Rust owner](../lab/src/rasterbar.rs) starts one disposable [worker](../lab/bt_worker.py) for each inspection. The trusted supervisor supplies the interpreter, script and extension paths. The worker starts with isolated Python, disabled site initialization and no bytecode writes. It retains the bounded immutable admission object through prepare. Rust checks the digest of local bytes, caches an exact copy of the manifest and consumes the pending worker once. A later source invalidates the pending admission. Both metainfo and magnet use the [strict path and pinned extensions](BITTORRENT-STRICT.md). No native import happens during inspection.

- Only explicit `LabSeed` authorization permits the original synthetic endpoint. Other [lab policies](#discovery-and-transport) require their own grants. Silent discovery, unknown trackers and unapproved seeding fail closed. PEX and upload each require a separate explicit public profile. No tracker URL becomes authority. Magnet resolution checks caller limits during metadata and proof acquisition. The Rust host owns the selection, accepted epoch per task and command order. A later epoch cannot acquire the task until the previous session confirms shutdown, even with a different grant. No implicit selection change while running.
- The process boundary contains the CPython to C++ binding. Rust never receives a handle from libtorrent. The Windows-only filesystem check uses one unsafe Win32 call with a live local file handle. A bounded request queue and a single pump handle the two blocking pipe directions. The owner polls deadlines and cancellation. Unexpected frames, lost replies and worker failures stop the transaction. Forced process termination is a failed session. Only an acknowledged shutdown followed by successful process exit and a joined pump releases the claim normally.
- The [Windows trial](BITTORRENT-WINDOWS.md) uses a separate NTFS lease and independent ETW observation inside disconnected Hyper-V guests.
- On Linux the owner locks the staging directory and checks existing entries against the admitted file tree. It rejects links, unexpected entries and oversized files. The [Linux worker](../lab/bt_pins.py) binds native I/O to open files. Confined storage remains unavailable as a general capability.
- Checkpoints return no blob. Never restore peers, paths or permissions from resume state. Each restart uses the original source and a fresh grant containing only the logical tree. The first v1 restart exposed an extra libtorrent part file from overlapping pieces. The supervisor now keeps all auxiliary files in the retired grant and restores the payload alone. The Rust owner still rejects unexpected files. The staged result must pass an independent full disk recheck and a successful shutdown before the harness accepts it. The lab has no publication operation.

## Linux staging

The Linux owner requires the `proc-fd-1` admission field before sending
a grant. Use a matching owner and worker. Retire older Linux lab checkpoints.
The owner uses the already locked rustix version to open the root with
`openat2` and `RESOLVE_NO_SYMLINKS`. The worker walks from the filesystem
root with no-follow directory descriptors. The final device and inode must
match the locked directory before it creates any entries. The 512-descriptor
budget includes the ancestors, directories and logical files. Missing kernel
support, inaccessible procfs or insufficient descriptors abort the trial.

The worker creates files exclusively or inspects existing entries with
`O_PATH`. Require regular single-link files on the staging volume within
their declared lengths. For a multi-file grant, extend empty nonzero-length
targets to one sparse byte. This keeps skipped v1 boundary bytes in private
staging under the pinned library's existing-file rule. Only hash checks
grant progress. Map every non-padding index to its own `/proc/self/fd`
entry via `renamed_files`. Verify the mapping on every native add. Keep
the procfs directory as the fallback so an auxiliary part file cannot
be created under an unverified name. Recheck through the same pins.
Name changes still present at a command boundary fail the session.
Keep the descriptors through native retirement, including tracker
switches and the final-piece upload cutoff.

The [Linux witness](../lab/bt_pin_trial.py) holds the first resume and
the next owner poll apart. Substitute a symlink at the root, parent or
leaf, or a hard link at the leaf. Require the selected bytes at the
original inode while the substitution exists, then restore the name.
Check the full transfer and every outside sentinel in all three formats.
Run only under the disconnected supervisor with independent observation.

The grant covers file identities. Moving an already granted inode or
adding another name to it cannot revoke ongoing writes to that inode.
Keep exclusive control of the private profile, its mounts and publication.
This lab does not isolate a malicious process with the same account or
defend against changes to the mount namespace.

## Run

Use Rust 1.94.1 and the locked workspace. Prepare the dependency cache first. The desktop suite runs the offline Rust tests without a native extension. For direct checks run

```sh
cargo test --frozen -p ve-lab --test rasterbar
cargo build --frozen -p ve-lab --example bt_trial --example bt_inspect
```

On an Ubuntu 24.04 x86-64 ext4 test VM with Python 3.12, curl, iproute2, util-linux and strace, run `bash tools/bt-ubuntu.sh`. The [launcher](../tools/bt-ubuntu.sh) downloads five pinned inputs and [builds the binding from source](BITTORRENT-LINUX.md) before isolation. It requires dpkg-deb with Zstandard support. If strace is absent it extracts the distribution package to the temporary directory. Only creating a private network namespace and raising its loopback need privilege. It drops privileges, clears the environment, checks the [isolation controls](BITTORRENT-LAB.md#network-admission) and runs the full matrix. It refuses WSL for this target. The Ubuntu 24.04 CI job runs this sequence, including live synthetic traffic. A successful build or an offline test alone provides no transfer evidence.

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
- A v1 peer offers the first piece, waits for the client to report it and requests a block. Require no unchoke or block response, then verify completion on reconnection. With zero unchoke slots alone the local peer received 16 KiB before the worker failed. Disable the native local-network exemption as well. Assign both IP families to the global class with the peer class filter before adding the handle. This also covers ABI 2, which removed the earlier boolean setting. Read the paused flag from the status bitmask on both ABIs. This test does not qualify positive upload limits or seeding.
- One v1 tracker returns two peers. The first sends a corrupt block twice and delays the end of the piece. Require a second connection, the same block from the clean peer, correct subset coverage and exact bytes.
- Three tracker trials start with a synthetic 8 MiB prefix on disk and no resume authority. Change one byte in piece seven and restore the timestamp. Require requests for exactly that piece and the missing suffix for each format, followed by full verification of all 64 MiB. This isolates disk recovery from interruption and blob handling.
- Three public v1 inputs exercise native uTP only, UDP loss before handshake and loss during transfer. An independent UDP relay observes the SYN and data packets between the client and a separate pinned seed. A TCP seed must observe block requests after loss in mixed mode. After three seconds without payload progress the mixed worker pauses, flushes and retries the same approved endpoint over TCP. There is no downgrade in uTP-only mode.

The [discovery worker](../lab/bt_discovery.py) accepts only fixed numeric loopback endpoints. It never gives tracker URLs or native discovery authority to libtorrent. The protocol subset has bounded packet sizes and peer lists, rotates through validated peers from the current tracker when disconnected, and omits persistent discovery, periodic announces outside private pairs and general HTTP interoperability. DHT is IPv4 only. Magnet proof acquisition uses TCP. The Rust owner binds resolution consent to the pending admission.

The empty interface list prevented uTP progress for 60 seconds. With an explicit interface this binding also opened a TCP listener despite disabled incoming protocols. Permit exactly the fixed loopback port for these public uTP tests and require an independent unsolicited handshake to close without a reply. This does not demonstrate a listener-free uTP configuration. Private inputs are TCP only. The first mid-transfer loss also stalled for 60 seconds before the explicit fallback was added. Keep both failures in the record.

## Waiting for a tracker peer

A successful empty public tracker response previously failed the Rust run immediately. For TCP downloads with one explicit tracker, hold the native handle paused and poll the same authority on a sample after its advertised interval. An empty refresh updates the deadline without resetting the original clock. A failed refresh fails closed. On the first nonempty list resume the handle and connect to a validated candidate. Pause cancels the wait and stops the announce cycle without waiting for a second native pause alert. Resolution, read-only seeding, PEX and private failover retain their own policies.

Version 7 of the lab worker protocol requires an explicit `stall` reason in every transfer sample. The Rust owner rejects unknown reasons, a stall at completion or while paused, and peers during `no_candidates`, `local_limited` or `waiting_peers`. A continuous wait of at least 30 seconds yields `State::Stalled(Stall::NoCandidates)`. The [tracker witness](../lab/bt_policy.py) returns an empty compact list, an empty expanded list and finally a single peer. Check the exact announce order, minimum intervals, referral before acceptance, observed endpoints, disk recheck and payload on every format. For v1 require the first stall report between 30 and 31 seconds from starting the run. For v2 pause through the first interval and reject a stale epoch before restarting. Hybrid exercises the short uninterrupted path.

## Upload across grants

Use `--outage-share` with the same one-slot queue and 120-second outage as [the no-upload trial](#losing-a-live-peer). The owner explicitly grants up to 1 MiB/s on both acquisitions of the main task. The intervening task receives no upload grant. Retain the cumulative payload count outside libtorrent, whose native session statistics can reset on resume.

Version 7 adds the staging directory identity to the private prepare acknowledgement. For a public single-file TCP transfer with seeding disabled, retain the validated envelope digest, original magnet URI digest when present, tracker choice, staging path, directory identity and rate within the live Rust owner. The next epoch of the same task requires a new matching policy. Only a paused sample with zero peers followed by worker exit and lease release makes the prior count available. Reject a changed scope or directory. The original source distinguishes local bytes from a magnet and binds every supplied topic and tracker even when the reconstructed envelope and tracker index match. Never import counts from resume data. Recheck offline with no peers and no upload slots before restoring the final-piece reservation. A process restart loses this in-memory state.

Repeat this profile with storage exhaustion in `--outage-disk`. Require a second `LocalLimited` sample before draining. The paused native handle still exposes its counters, so freeze the cumulative count at the first pressure pause. Both samples and the stopped announce must retain exactly 16 KiB.

Two Windows 11 attempts ended with a connection reset during the handoff. A focused reproduction recorded 3,568 blocks delivered before the reserved piece and five trailing bytes of an incomplete message. Those bytes alone do not identify the message. Disable redundant HAVE notifications on the returning upload handle and check that newly offered pieces are never echoed. Keep rejecting incomplete frames on reset.

The synthetic peer offers piece zero first. Verify one 16 KiB block uploaded before serving the rest of the 8 MiB prefix. On return require that same block from the rechecked file before offering any additional pieces. The tracker must see exactly 0 and 16 KiB for the first start and stop, 0 for the queued task, then 16 and 32 KiB for the returning task. Verify that only a separate zero-slot connection can fetch the final piece. Challenge it after verified completion and reject any unchoke or upload. Require exact payloads, the original retry schedule and per-worker observation. This is a functional check. It measures neither sustained bandwidth nor PERF-07.

## Recovery across owner exit

The long profile runs the [restart witness](../lab/bt_recovery.py) with [two separate Rust owners](../lab/examples/bt_trial/recovery.rs) and independent traces for each owner and worker. The seed offers all 256 pieces of a public 64 MiB input, serves the first 32 chosen pieces and waits for verified progress. The first owner drains and exits. Staging survives that process. The host records only a need for a full check. There is no native resume blob and no peer or path authority in a checkpoint.

After exit change one byte inside a served piece, sync the file and restore its precise modification time. For each of v1, v2 and hybrid use four new profiles.

- Remove the host record before restart.
- Supply an opaque hint marked with a different build.
- Supply a hint naming a directory outside the grant. Keep a sentinel there.
- Force an exclusive-create collision when recording the checkpoint disposition. Require the previous file to remain intact and use no hint.

On restart keep the handle paused until an explicit run on the new epoch. The tracker withholds the seed for two replies. In both lifetimes record the first nonempty referral just before the tracker sends it. Require the earliest peer connection attempt across the client tree (Linux `strace -ttt` or Windows Winsock AFD entry) strictly after that timestamp, independently of when the listener accepts. Missing or tied times fail. Never import hints. Require exactly the missing pieces plus the damaged one, 225 pieces in all, no uploads and a complete byte comparison. The collision exercises failure to save the host disposition. This profile does not implement native fast resume.

For the final disk check, the [worker](../lab/bt_recheck.py) yields read progress at the first block boundary crossing each MiB. Progress does not authorize seeding. Cancel after a real MiB of I/O, close the suspended scan before acknowledging cancellation and require a paused session with zero peers. Restart at byte zero and require all 64 reports and the terminal successful hash checks. A stuck read gets at most one second after cancellation before the owner treats the worker as unconfirmed. Keep the grant on failure. Version 6 introduced the private recheck protocol. The public engine API is unchanged.

## Shutdown during a transfer

The [owner](../lab/src/rasterbar.rs) reserves the OS lease before exposing a
staging path to the worker. A missing prepare reply can leave an open file.
Retain the task generation and the lease in that case. Once exposed, only a
confirmed shutdown releases the handle. Losing the session object or even the
backend must leave the lease held until the owner process exits. The lab bounds
active and abandoned leases together to 64 per process. At capacity refuse
new grants before consuming a seed checkpoint. After an unconfirmed exit,
retire the disposable profile. A new process must start from a trusted grant
and recheck any payload it keeps.

The [binding](https://github.com/arvidn/libtorrent/blob/87b77c039e98200e0e7625ddc5bdc55b44c7f2c1/bindings/python/src/session.cpp#L635-L646)
wraps pointers into the current alert queue. Copy values or bytes before the
next drain. Wait for a fresh pause, explicit flush and removal as applicable.
The [removal alert](https://github.com/arvidn/libtorrent/blob/87b77c039e98200e0e7625ddc5bdc55b44c7f2c1/include/libtorrent/alert_types.hpp#L256-L270)
can precede the end of I/O. Join the seed sender, release its references,
drop the torrent handle and destroy the session before the final reply.
The worker creates no session proxy. The pinned
[destructor](https://github.com/arvidn/libtorrent/blob/87b77c039e98200e0e7625ddc5bdc55b44c7f2c1/src/session.cpp#L442-L459)
joins the owned session thread. Rust must also observe a clean process exit
and join its pipe thread.

Private worker protocol version 8 ends with exactly one `{"retired":8}` line
and EOF. Accept LF or CRLF. A duplicate pause reply cannot confirm shutdown,
even on a successful exit. Reject extra bytes, repeated fields and missing
replies. Keep the EOF wait on the pipe thread under the request deadline.
Update the lab worker and owner together. Seed checkpoints bind the build
and cannot cross this version change. Finish any existing handoff with the
matching lab build or retire the profile without resuming upload.

The [offline pipe tests](../lab/tests/rasterbar.rs) also drop the second
prepare reply after a clean seed suspension. A new worker may have touched
staging. Its failure must invalidate the previous exit as evidence for
releasing the lease.

Run the long profile on each desktop. For each format the
[witness](../lab/bt_recovery.py) serves a 64 MiB input until the owner asks
for shutdown with a live peer and at least 8 MiB verified. The
[test worker](../lab/bt_drain.py) withholds piece completion alerts. Check
progress against the discarded piece indices, actual requests and disk bytes.
Require the pause, flush and removal sequence and expired weak references to
both native wrappers before the reply. Repeat with an extra field in the
final reply. Both processes must exit cleanly in both cases. The negative
case requires the Rust owner to reject the reply and keep the OS lease even
after dropping the session.

Check the lease during transfer, after shutdown while the owner is alive,
one second later and after owner exit. Compare payload bytes and modification
time over that interval and check the digest again after exit. Reject any
unexpected tracker or peer destination, upload or publication. This checks
loss of piece notifications and the observed window for late writes. It does
not simulate loss of every native alert category or a power failure.

## Losing a live peer

Use the [long supervisor](../lab/bt_outage.py) after the standard suite. The Windows launcher requires it. On Ubuntu run [the long profile with a disposable scratch volume](BITTORRENT-LINUX.md#storage-pressure) for fifteen two-minute interruptions and nine initial stalls. The ordinary CI invocation omits this long profile.

For a public single-file transfer over TCP with one approved tracker and no seeding, track high water marks for file progress and verified pieces separately. Reset the idle clock on new progress and exclude file checking. A diagnostic run made 59 attempts in one minute despite pacing explicit calls. On a disconnect with no established peer, use the handle's session-local IP filter to evict the cached address until the next permitted probe. A pending handshake cannot reset the peer absence clock. Queue a retry on a drained handle and use the native resume boost. A queued address alone does not indicate a connection attempt. Use the outgoing connection alert to prevent a delayed dispatch from shortening the next interval. The independent listener must see four retries near 2, 6, 14 and 30 seconds. Surface `Stall::AfterProgress` after 30 seconds without progress and `State::WaitingPeers` after 60 seconds with no peers. This is a request to drain the current grant. The owner still holds the slot until pause, flush, worker exit and lease release succeed.

The native session can scan its cached list between two owner polls. One Windows 10 v2 long trial saw a second connection only 23 ms after the scheduled attempt. Waiting to evict the failed address on the next sample leaves a race. Set the native minimum reconnect interval to 120 seconds for this public TCP profile, beyond the 60-second slot lifetime without peers. Apply it on every grant and on the replacement handle for the reserved final piece. Remove the cached entry on disconnect and again before adding a permitted candidate on a paused handle. Only the host schedules the 2, 4, 8 and 16 second retries. The listener still rejects every additional connection.

The [Rust trial](../lab/examples/bt_trial/outage.rs) uses one slot and two tasks. The only seed advertises all 256 pieces of a 64 MiB input. Record the first 32 distinct indices requested by the native picker and serve those pieces completely. Withhold the remaining pieces. Require one established peer in the sample confirming 8 MiB. The witness checks for EOF or reset after that confirmation before initiating a 120-second outage. Check that the second task transfers 768 KiB and exits during this interval. A supervisor signal allows a fresh grant without passing an address. Only the approved tracker may supply the returning peer. Reject the old epoch, require exactly the complement of the recorded piece set on the wire and recheck both results. Audit the owner and each of the three workers separately.

Report milliseconds from 8 MiB confirmation to the first stall and to the drain request, drain duration, time from observing both availability and permission to resume to grant, time in the discovery command, time from that command's return to additional verified bytes and total time from 8 MiB confirmation through final shutdown. Also record connection attempts accepted during the outage. These are single lab observations. The trial does not qualify a production scheduler or PERF-07.

### Return without notification

In the timer control the same approved tracker always lists the same address, even when the seed is unavailable. The supervisor never signals availability or resume. After yielding to the second task, the Rust owner retries through the queue 60 seconds after releasing the slot. The new grant polls the original tracker on its own. Reject any earlier contact and record milliseconds from actual seed availability at second 120 to the first tracker and peer connections separately. This control uses an outgoing tracker request. The earlier four probes use the original candidate without another announce.

For this control only, [delay eviction](../lab/bt_retry_gap.py) by at least 2.5 seconds after the first failed retry following 8 MiB of verified progress. The native session remains active during this delay. Require evidence that the delay ran, exactly four independently timed attempts and the same stall and release bounds. Keep this injection out of PERF-07.

### Pausing during an outage

Repeat on every format with a manual pause 40 seconds after disconnect. Require the Rust owner to confirm a paused state, zero peers, zero upload and the same verified count before closing the worker. Release the slot and finish the other transfer. The seed becomes available at 120 seconds. Continue enforcing silence for two more seconds until explicit resume. Allow no tracker or peer contact for the paused task between the barrier and resume.

Exercise [upload across grants](#upload-across-grants) with an actual full volume instead of a manual pause. Require the same verified count through the second pressure sample. Retiring the uploading handle on explicit pause discards its native progress snapshot. Check the original pieces independently on disk after release. Only the original task uses that volume. At 40 seconds the independent witness fills a sibling file until a 4 KiB write fails with ENOSPC. Require less than one block of free space both initially and after the seed returns. The worker receives no test signal. On a sample with less than 16 KiB free, pause and flush, suppress discovery and latch `State::LocalLimited` until the owner drains the grant. For both interventions require slot release before second 43. Restore space before issuing a new grant. Each trial requires exactly four unsuccessful probes before the intervention and exactly 224 pieces on return. This tests storage exhaustion during a quiescent interval. A write error during active transfer remains a separate failure case.

### Initial stalls

The [idle peer supervisor](../lab/bt_idle.py) exercises three cases on each format with the same single-tracker policy. The Rust owner reports the observed reason after 30 seconds. The worker receives no scenario hint. A successful handshake without useful payload must not reset the probe interval. Disable redundant connection pruning in this profile so an initially empty peer can later supply pieces.

- Hold TCP open without answering the BitTorrent handshake. Expect `ConnectFailed`, pause the transfer and verify a new announce on explicit resume.
- Complete three handshakes, observe interest and close without unchoking. Require intervals of at least 2, 4 and 8 seconds. Keep the fourth connected but choked through the stall. Expect `ConnectedIdle` before unchoking.
- Advertise no pieces and unchoke. Expect `NoUsefulPieces` before sending HAVE messages on the same connection. This distinction applies before any payload progress in a fresh single-file task.

Require the expected reason within one second of the threshold, the tracker transcript, per-worker network observations, complete wire payload, disk recheck and independent byte comparison.

## Transfer policy

The [policy supervisor](../lab/bt_policy.py) runs five independent cases for each of v1, v2 and hybrid. Only local metainfo and loopback TCP are used. Every trial checks the exact endpoint set, wire messages, final bytes and a fresh disk recheck. Keep these observations separate from complete BT-05 and BT-10 acceptance.

- Public PEX requires consent for the originating tracker and exchange. The [receiver](../lab/bt_exchange.py) advertises one extension, accepts at most one 4 KiB packet per origin in the session and validates every compact address and flag count. The synthetic tracker supplies only P1. Only PEX supplies P2, which must accept the connection after the referral and deliver the file. The receiver caches the referral in this owner and never forwards peer lists. Native PEX stays disabled.
- A private pair explicitly binds two tracker indices. Only the active tracker receives announces. Refresh on a sample after its interval. A successful empty start or refresh keeps the same authority and clears any retry list. Require a live P1 through an empty refresh before the actual failure, with P2 accepting only after tracker two supplies it. On failure pause, drain, flush and remove the native handle before switching. Retire on pause as well, so a failed restart cannot revive P1 on P2's tracker. The first peer must still be connected at the failed refresh and closed before the second tracker starts. A separate trial injects unsolicited PEX pointing at a forbidden port. The client must never advertise PEX or contact the trap.
- A positive rate is limited to 16 KiB/s through 1 MiB/s on a fresh or explicitly regranted public single-file download with at least three pieces and one approved tracker. Withhold the final piece before granting one native upload slot. Disable the local rate exemption and redundant connection pruning in this profile. A peer announcing the last missing piece could otherwise be dropped as an uninteresting seed. On pause or completion of the other pieces, drain and retire the handle. Only a fresh zero-slot session can request the final piece. No native upload slot survives this barrier. If the owner explicitly resumes an unfinished upload within the same lease and epoch, recheck staging offline with no peers or slots, wait for the checked alert, then pause and flush. Reject a present final piece. Grant the original limit again only if other pieces remain. A pause after the cutoff cannot reactivate upload.
- The witness advertises the reserved piece immediately. It demands 16 distinct 16 KiB blocks at 64 KiB/s before offering the middle piece. Allow 0.6 s for native scheduling and block granularity over four seconds. Require the exact 256 KiB count both from Rust and in the stopped announce. Keep the final connection interested and request another block after Rust reports verification. Reject any unchoke or block on that connection.
- In each upload pause trial, withhold the middle piece after the first 256 KiB upload. Ask Rust to pause twice, confirm no peers, reject a stale epoch and wait 1.2 seconds with unchanged counters. A new connection must wait at least one second after the old peer observes closure. Check another rate-limited 256 KiB upload from the retained first piece before offering the middle piece. Verify both pairs of tracker events and exactly 512 KiB uploaded across them. Require the same zero-slot final transfer and post-verification challenge.

Before the resume check, the first v1 pause trial requested the reserved final piece immediately on reconnection. Retiring the old session had silently disabled upload for the rest of the transfer. These pause trials cover a single owner and grant. They do not establish persistent accounting across owner restart, long interruptions or publication.

## Explicit read-only seeding

The [post-publication supervisor](../lab/bt_seeding.py) extends the isolated TCP trial with 16 cases. Run it only through the disconnected launchers. The owner creates a separate synthetic result after a full recheck, reports one publication and explicitly grants a read-only root. Only a fresh single-file public grant with one component, three or more pieces, at most 4 MiB, a positive rate and an approved tracker is eligible. Omission and explicit off both leave seeding disabled. The generic read-only capability stays false outside this bounded trial.

Keep native storage confined to the paused staging lease. The [seed worker](../lab/bt_readonly.py) requests pieces through libtorrent read alerts and independently checks the published file. Only this worker handles outbound seed messages. It opens the result for reading, rejects links and reparse points, checks identity and size, periodically checks all bytes against a bounded snapshot and compares each block before sending. Retirement closes the socket, stops the tracker and joins the sender before releasing the lease. A stopped grant cannot resume downloads or publish again.

The peer queues 16 requests. The worker paces each reply and checks time and cumulative uploaded payload before the next block. The ratio denominator excludes padding. In each format the download already contributed 256 KiB. A limit of 500 thousandths on 768 KiB must stop after exactly eight more 16 KiB blocks. Hybrid also exercises time alone, both limits in both orders, manual stop, replacement and an in-place edit with the timestamp restored. Neither modified result may be repaired. The independent peer, owner sample and final tracker counter must agree.

A separate native polling experiment on the same size fixture exposed the reason for the send boundary. At 1 MiB/s the native counter reached 240 KiB for a 192 KiB threshold and the peer observed a truncated message. At 32 KiB/s the stream also ended mid-frame. The worker therefore makes each send decision before queuing the block. The live trial does not qualify arbitrary peers, general CLI or production publication, durable counters, concurrent untrusted filesystem writers or recovery after the owner itself exits.

### BT-10 policy through the lab API and command

The supervisor runs the same hybrid fixture through typed Rust policies and
the [lab command](../lab/examples/bt_trial.rs). Only the isolated supervisor
may launch it. The installed command remains unchanged. The v1 lab policy
defaults to `Seed::Off`. The owner reports the effective policy from the
prepared session, creates one synthetic publication after a complete check,
then asks the session to start under that policy. An off decision returns
`Stop::Disabled` with no seed worker activity. Upload during the download
has its own positive rate in these trials.

The lab's `--publish` command requires `--upload-bps` from 16384 through
1048576. The [parser](../lab/src/bt/seed_options.rs) accepts unsigned decimal
integers and rejects unknown, duplicate or incomplete options. No option
supplies an endpoint or path. The supervisor always sets 65536 bytes/s.

| Additional arguments | Effective policy and observed result |
| --- | --- |
| Omitted or `--seed off` | No post-publication announce or uploaded block |
| `--seed manual` | Run until stopped. Exercise a manual stop and a separate replacement after one block |
| `--seed limited --seconds 2` | Count two active seconds |
| `--seed limited --ratio-milli 500` | Stop at 50% of the full size including bytes already uploaded. Repeat across two owners |
| `--seed limited --seconds 2 --ratio-milli 500` | Reach the time limit first |
| `--seed limited --ratio-milli 500 --seconds 30` | Reach the ratio first |
| `--seed limited --seconds 30 --ratio-milli 250` | The upload during download already exceeds 25%. Stop without renewed contact |

Manual stop and pause requests come from the witness via fresh profile
markers. Only a separate `--resume-seed` invocation with the same options
may spend the checkpoint. Compare each mode, publication count, stop reason,
peer payload, tracker counters and active time against the same expectations
as the API trials. After restart also request a manual stop on the first new
block. Require exactly one resumed block, a manual reason below the ratio
threshold and the same cumulative peer and tracker counts across both owners.
Require eleven command trials and three additional API
controls for omission, explicit off and an occupied checkpoint. In the
collision case the old bytes must survive, seeding must stay stopped, and a
second task must fail to claim the staging directory until shutdown. After
shutdown prepare and retire that task without contacting a peer or tracker.

### Restart while seeding

On a local single-file grant the Rust owner can suspend an active seed. Join the sender, record cumulative payload, active nanoseconds and the result identity, then require confirmed worker exit. Keep the staging lease, epoch, original bounded metainfo and policy in the owner. Never restore seed authority from a resume blob. Explicit stop revokes restart. A terminal time or ratio decision cannot be resumed.

Require another explicit grant of the same published root. Inspect the retained bytes again with the original bounds, match the full manifest and reopen the staging tree with no discovery, remembered peers or upload slots. Recheck staged data before resuming the native handle offline, then pause and flush it. Check the original result identity and contents before contacting the tracker. The published file stays outside native storage. This procedure restarts the isolated worker while the same Rust task remains alive.

The witness requires two child lifetimes in each restart trial. It queues requests on a different piece after the pause. Compare both tracker cycles and both peer counts with the owner. Each format must still stop at eight cumulative blocks after publication. Hybrid also requires two active seconds across a 2.2 second pause. Measure the sum of connected intervals from handshake to EOF within one 250 ms block of the requested duration, excluding the gap. A replacement during pause must stop the task without another seed connection. In a separate case explicitly stop while suspended. Require refusal of the original root, no new worker, no second seed announce and no peer reconnect. Finally set 64 KiB/s, 30 seconds and 250 thousandths. The download has already satisfied this ratio, so no additional announce or connection is allowed.

### Restarting the Rust owner

For a local single-file seed, pause through the worker exit barrier first. The
owner creates a fresh checkpoint file in its trusted profile, separate from
staging and publication. `Session::handoff_seed` retires the old permission
before writing. It records the exact uploaded bytes, active nanoseconds and
the two file identity stamps. The [checkpoint](../lab/src/rasterbar/handoff.rs)
binds these fields to the schema, adapter build, task, epoch, original metainfo
digest, both roots, tracker, rate and limits. It contains no paths, source
bytes, addresses or authority to resume. A successful sync releases the
lease. On failure keep the old permission retired and call shutdown. Never
overwrite an earlier record.

The next owner inspects the same metainfo and supplies a fresh grant for the
immediate successor epoch. Only an explicit `Rasterbar::resume_seed` call with
matching policy and the published root can use the owner's read/write handle.
Lock the file, bound the record to 1 KiB and check the complete report. A
mismatched grant leaves it available. Append and sync a consumption marker
before native prepare so a later failure cannot authorize a replay. Recheck
staging offline, then check the published identity and bytes before discovery.
The ordinary download and resume-blob paths never read this file.

Run the five owner trials in the standard suite. Observe each process lifetime
and its worker separately. Across a pause of at least 2.2 seconds require the
same eight-block ratio result for all three formats and the same two active
seconds for hybrid. Challenge a changed policy before the correct grant. A
replacement with identical bytes during the pause must stop hybrid without
any resumed contact. Start a third owner after each ratio grant and require
silence and rejection. Check one publication across the first two processes
and compare the cumulative counters with peer bytes and tracker requests.

These are orderly restarts. A lost or spent record leaves no restart permission.
The owner must keep one authoritative file, with no copies, links, rollback
or competing writers. The checksum detects corruption in that trusted profile.
It provides no authentication against another writer. No power-loss durability,
automatic recovery of an active sender or production profile migration is claimed.

## Magnet consent and parallel transfers

Staging a magnet revokes the previous pending source and drains its worker. An approval must refer to the current allocation, even if an earlier URI had identical bytes. Reject stale tracker and DHT approvals without consuming the new request. Cancellation revokes the pending generation. Synchronous resolution stages and approves a single request. Keep staging separate from an already running session and its storage lease.

Run the [independent privacy trials](../lab/bt_privacy.py) after the policy and seed trials. Hold an unapproved hybrid magnet for at least 120 seconds with no worker, network destination or output. The positive tracker and DHT magnet cases still require their exact transcripts.

For each format start a private tracker transfer and a public DHT transfer on one Rust owner with separate workers and grants. Use the same filename and length with different bytes. Supply a stale compact peer in the private resume hint and unused tracker endpoints. Require a live, choked private peer throughout public discovery and verification. Check the exact topic at every tracker, DHT node and peer. Send an unsolicited PEX referral to the private connection. Require disconnect and reconnection to the approved peer, no contact with the trap and both final trees independently verified. An earlier diagnostic expected the same connection to remain open after unsolicited PEX and received no payload.

Check the overlap per worker. The Rust owner launches the private worker first, then the public worker from the same thread. Neither worker may create a process. On Linux, trace process and thread creation and attach every thread to its originating process before auditing its sockets. A missing child, duplicate identifier or unrecognized launch fails the run. Only the private worker may contact its tracker and peer. Only the public worker may reach the three DHT nodes and public peer. Check the owner against the empty set. Require both the expected connections and the matching peer-side source ports for writes that lack a remote address. Reject a cross-worker attempt even if it leaves the combined endpoint set unchanged.

These checks cover the lab host and its approved numeric endpoints. They do not establish arbitrary DNS policy, a persistent global tracker configuration or the production consent interface.

## Evidence boundary

The first Ubuntu CI run stopped during observer admission. A connected send lacked the expected address evidence. The single-threaded control client is now traced through close as well as connect. The observer correlates process, descriptor, protocol and destination, rejects reuse after close and checks endpoint or inode information when available.

The next run reached the candidate but could not classify a connected send. For a TCP write showing only a local endpoint the observer now requires the source port from the independent seed. An inode-only write must match a traced TCP connect to the permitted endpoint. The observer still rejects explicit destination changes.

The Rust trial passed the four controls on [Ubuntu 24.04 x86-64 ext4](https://github.com/german-webdev/voodoo-engine/actions/runs/52433462073/job/162198634164) at d0d2c74 and separately on Ubuntu 22.04 x86-64 under WSL. There were 30 correct initial transfers, ten restarts after truncation and 17 negative cases without payload. Every successful case checked stale epoch, duplicate selection, mutation while running, pause, empty checkpoint, pre-cancelled recheck, disk recheck and terminal shutdown. The multi-file cases also verified subset piece coverage at the seed and selected bytes on disk.

The first [mainline Ubuntu job](https://github.com/german-webdev/voodoo-engine/actions/runs/52435310499/job/162204797912) stopped with an unconfirmed worker result after six initial transfers. The output did not identify the failed operation or distinguish the sixth restart from the next initial transfer. Keep this failure in the record. The follow-up identifies unconfirmed command exchanges, including a failed worker exit after a shutdown reply. It reports the restart count, excludes paused and checking snapshots from completion and requires both a pause notification and a subsequent explicit disk flush notification before reading back files. These changes address possible timing windows. The original cause is unconfirmed.

The Rust sequence now also requires ten more v2 transfers alternating local metainfo and magnets, each followed by a fresh restart after truncation. This brings the required counts to 40 initial transfers, 20 restarts and 17 refusals. An earlier failure cannot be discarded by retrying.

Windows 11 x64 NTFS passed the offline Rust protocol tests. The Linux namespace and strace observer cannot serve as Windows evidence. Use the [Windows trial](BITTORRENT-WINDOWS.md) for native observation on disconnected targets. Neither Windows Server nor an ARM runner substitutes for x64 desktop Windows. Require the exact controls and transfer matrix on each target. Report source inspection separately. Keep the remaining BT-03 through BT-10 and PERF-07 gates open. A pinned wheel and process teardown cannot establish complete native build provenance, distribution clearance, in-process FFI drain, mobile portability or resource qualification.
