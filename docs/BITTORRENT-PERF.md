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
