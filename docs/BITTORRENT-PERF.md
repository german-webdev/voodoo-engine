# First verified piece on a disconnected desktop

This is a lab measurement for [#31](https://github.com/german-webdev/voodoo-engine/issues/31).
Keep the [decision](BITTORRENT-DECISION.md) in force. A probe, partial batch or an
aggregate over different formats cannot qualify PERF-07.

## Inputs and observation

Use the [Windows kit](BITTORRENT-WINDOWS.md) with its pinned MSVC source module
or the pinned Linux source module and Rust lab owner on disconnected Ubuntu 24.04
x64 ext4. Record the OS build, file system, CPU and RAM allocation, Rust flags,
interpreter and binary digests. Run one guest at a time. The observer runs all four
network controls before each batch and independently audits each trial using
ETW or strace. Each process starts in a fresh temporary profile. Only the single
approved tracker and single peer on IPv4 loopback may be contacted. Each worker
must reach both. The owner must use no sockets.

The synthetic peer serves the same independently checked 64 MiB input over TCP
with 256 KiB pieces. The HTTP tracker replies immediately. The peer models 20 ms
request/response latency at the application layer, including the handshake,
BEP 9 and required piece layers. A FIFO of at most 512 pending replies overlaps
latency across requests. Serialization costs 160 ns per byte including message
framing, capped at 50 Mbit/s. Scheduling and disk delays can make it slower.
This measures an application link model on loopback. It does not impose a
kernel-level RTT on TCP acknowledgments. The client permits 1 MiB/s upload until
its reservation cutoff. This seed never requests an upload. Require exactly one
copy of every block across all connections, zero uploaded bytes and a matching
external tree, byte comparison and SHA-256 after recheck and shutdown.

The return trial disconnects after 8 MiB verified, observes the four paced
retries, 30 s stall and 60 s release, then signals availability after 120 s.
The slot is free. The same owner must obtain a fresh grant and recheck staging.
Measure from immediately before the supervisor sends permission until it observes
a verified count **above** 8 MiB. Include detection, preparation and discovery.
Queue contention and long interruptions need separate trials.

## Reproduction

On [Windows](BITTORRENT-WINDOWS.md), supply the same kit parameters as for the
functional suite. Select one batch per invocation. Keep the results separate.

```powershell
./tools/bt-windows.ps1 -VMId $vmId -Credential $credential -Kit $kit -SHA256 $digest -PerfKind v1 -PerfBatch probe
```

On Linux use a dedicated guest without network adapters. Stage the lab Python
sources including `verify.py` and `process_usage.py`, the owner and the pinned
`binding/libtorrent/libtorrent.so`. Use a fresh ext4 work directory, an
unprivileged user, strace on PATH and an additional network namespace with only
loopback. Inside the namespace after recording the original namespace in
`VE_PARENT_NET`, bringing up lo and dropping capabilities, run

```sh
python3 -B lab/bt_perf.py binding ./bt_trial v1 probe
```

Repeat separately for `v1`, `v2` and `hybrid`. A probe checks the wiring once
per scenario. Use `base` for alternating torrent and magnet order and `early`
then `late` for return indices 1–10 and 11–20. Each batch includes two warmups
per scenario (indices −1 and 0). Exclude only the declared warmups and probes.
Each started trial must have exactly one sample. Reject a missing completion,
failed trace, timeout, skipped index, duplicated index or mismatched digest.
Retain failed attempts separately even after a fix. The trial deadlines are
180 s for clean transfers and 360 s including the planned outage for return.

## Interpretation

All time fields use microseconds. The supervisor starts the clock before the
add signal. Startup includes observer setup. The owner measures admission,
immediate selection of all files, preparation, discovery command, first verified
progress, completion and shutdown. Sampling uses a 50 ms schedule with the
maximum lag and missed ticks reported separately. The supervisor's timestamps
include observation delay. The peer records announce, connection, first block,
first complete piece offered and last block at the sender. These are wire
observations, not receiver timestamps. The lab records shutdown and external
verification without publishing user files. RSS or working set and FD or handle
counts are sampled maxima across owner and workers at approximately 50 ms
intervals. CPU includes user and kernel time through worker exit and the
owner's final barrier. It excludes the external observer and final owner exit.
Multiply seconds per trial by 16 for CPU seconds per GiB.

Use `bt_perf.summarize` on each ordered series of 20 measured (index, sample)
pairs. Report the 19th ordered `first_us`, worst observation, failures, resource
use and phase breakdown. The inclusive thresholds are 10 s for torrent, 20 s for
magnet and 15 s after approved return. No comparison to another engine or
production performance claim follows from these trials.

## Repeated outages and queue turnover

Run the separate `long` batch five times per format on each target using the
same isolation checks as above. Each invocation is one 30-minute trial with
one Rust owner. Record an ordinal and binary digests outside the fresh profile.
Keep each invocation's result, including failures, separate from the short
series. On Windows select `-PerfBatch long`. On Linux pass `long` as the final
argument. Leave room for setup, trace processing and independent verification
outside the 30-minute measurement.

The peer advertises one new piece at a time for the first 48 MiB. It closes the
connection only after the owner has confirmed the next 8 MiB boundary. The
scheduled disconnects are 155, 455, 755, 1055, 1355 and 1655 seconds from Add.
Require each within the following second. Each 120-second outage includes the
four independently observed retries and the same stall and shutdown deadlines
as the single return trial. The released slot must complete a fresh 768 KiB task
via a separate tracker and peer before the first task gets permission to return.
The final HAVE for each prefix is withheld until the scheduled time. Reject
a queued announce earlier than 60 seconds after that time, independently of
the release marker. This allows less than one second of skew relative to the
observed disconnect. Check the queued bytes and prefix during every outage. Each new
grant must verify more than the previous prefix. The final grant completes the
remaining 16 MiB, rechecks and drains before the 30-minute boundary. Observe
the idle owner through the end of the window, then independently verify all
seven trees before acknowledging the owner and again after exit and witness
shutdown. The network observer attributes traffic separately to the owner
and each of the 13 workers.

Report completed trials out of five, each failure and the worst observed
permission-to-new-piece delay across the six returns per trial. Include the
resource samples, missed polls and maximum scheduling delay. Preserve the
per-cycle loss, release, queue transfer and recovery times. A failed trial
cannot be replaced by a single successful cycle. This lab uses an explicit
single-slot queue and exclusive temporary storage. It does not qualify the
production scheduler or publication path.
