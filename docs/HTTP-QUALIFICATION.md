# HTTP qualification for v0.4.0

[Issue #13](https://github.com/german-webdev/voodoo-engine/issues/13) evaluates the [v0.3.0-alpha.1 packages](https://github.com/german-webdev/voodoo-engine/releases/tag/v0.3.0-alpha.1). **Keep one stream by default. Leave adaptive reassignment opt-in.** The measurements do not establish parity or justify a change of strategy.

[Protocol and commands](../lab/PROTOCOL.md) · [Frozen inputs and thresholds](../lab/qualification.json) · [Windows observations](http/windows.csv) · [Ubuntu WSL observations](http/ubuntu-wsl.csv)

The CLI executables came from `062459d93aa8`. The plan was frozen at `1cc644bd0a4d` with SHA-256 `181fefdfc221c88a94bbbec4fc53cc5dc287880d485f20d2770e9cac16a07e92` over the LF JSON. Each observation file records the plan and binary hashes. Both were checked before the timed runs. The Windows series and control probe used `8476c9dd5788`. The recovery-enabled memory run used the instrumented probe at `9aad0d58fdb8`. The Linux observer amendment is described below.

## PERF-02 · Queue control on Windows 11

The release-mode lab consumer used 1,000 records, eight active synthetic sources and two outstanding real disk writes per call. This exercises the host queue separately from the synchronous HTTP owner. The 600-second run issued 6,000 alternating commands, with 3,000 physical pause barriers. Command depth peaked at one and no credits remained. There were no timeouts.

| Measurement | Result | Threshold |
| --- | ---: | ---: |
| Call to receipt p95 | 36.582 ms | ≤100 ms |
| Call to receipt p99 | 41.095 ms | ≤250 ms |
| Active progress age p95 across 44,976 observations | 460.271 ms | ≤500 ms |
| Age including prior idle time p95 | 477.031 ms | descriptive |
| Call to drained pause p95 | 102.337 ms | descriptive |

The host averaged ten commands per second. It dispatched 124 ticks at least one period late, with 40.147 ms p95 lag and 934.655 ms worst lag. Receipt timings begin at the call and exclude that scheduling delay. These figures do not guarantee uniform 100 ms dispatch or eight simultaneous HTTP transfers in one queue.

## PERF-03 · HTTP process on Windows 11

The first, zero-retry attempt lost one connection around 380 seconds. That attempt failed. The connection failure was observed at a wave boundary. The root cause was not established.

The separate recovery-enabled run allowed two retries per generation. After 300 seconds of warmup, the observer captured 36,000 samples in 3,600 seconds at 100 ms intervals with no missed samples. The maximum gap was 111 ms. The consumer ran eight owners. Median and peak concurrent requests were both 32. The fixture and independent verifier ran outside the measured process.

| Counter | Result |
| --- | ---: |
| Peak Windows working set, sampled and OS high water | 22,589,440 bytes |
| Peak sampled private bytes | 16,982,016 bytes |
| First and last measured five-minute medians | 19,722,240 and 21,774,336 bytes |
| Growth of the median | 2,052,096 bytes |
| Maximum and last measured handle counts | 407 and 407 |
| Process CPU during observation | 61.953 s |
| Peak pending parallel submissions | 32 blocks, 2,097,152 bytes |
| Largest submitted block | 65,536 bytes |

The measured memory and median drift were below 256 MiB and 16 MiB. The submission counters exclude transport buffers. At most 32 more 64 KiB reads and 32 default 8 KiB buffered readers add 2.25 MiB on this toolchain. The 1 MiB probe is streamed in blocks. Even counting eight full prefixes conservatively leaves this payload estimate below 32 MiB. OS socket queues are outside it.

Including warmup and drain, 127 independent F(64 MiB) files passed verification, with 1,238 requests, 30 server-observed disconnects, 29 client retries and 3,932,160 extra submitted bytes. These counts describe different events. The final pending byte and credit counts and unfinished lane count were zero. There was no Linux soak. The Windows probe SHA-256 was `3e0f99ea6e84a1846d902d9a0ed4b15228e474e34f59cf0cb31a75396a28e4da`.

## API-07 and PERF-04 · Installation and recovery

The unpacked Windows and Ubuntu executables passed the synthetic CLI cycle, including no-replace publication. The existing [desktop CI checks](https://github.com/german-webdev/voodoo-engine/actions/runs/52290530895) also repeated debug package installation, clean-terminal discovery and removal on Windows Server 2025 and Ubuntu 24.04. Those runners contain development tools. Clean Windows 10 and 11 installations and a native Ubuntu release-package installation remain unmeasured.

Each cycle used F(256 MiB), one clean interruption and 30 forced stops. A separate observer retained completed writes and checked the resumed offsets, the interval union and the final digest. The first cycle verified the archives. The second additionally recorded the individual overlaps for nearest-rank p95. All four clean interruptions had zero overlap. All final hashes matched.

| Platform | Cycle | p95 after crash, bytes | Maximum, bytes | Overlap union, bytes | Total extra body, bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| Windows 11 | Archive | unmeasured | 394,752 | 5,428,921 | 5,428,921 |
| Windows 11 | Repeat | 394,834 | 395,428 | 6,192,601 | 6,192,601 |
| Ubuntu 22.04 WSL | Archive | unmeasured | 442,867 | 6,824,725 | 6,824,725 |
| Ubuntu 22.04 WSL | Repeat | 418,041 | 450,809 | 6,796,895 | 6,796,895 |

[Overlap samples](http/overlaps.json) are in interruption order. The first value in each series is the clean pause. Every crash was within 16 MiB.

## PERF-01, PERF-05 and PERF-06 · Local CLI series

Each series has four profiles, three modes, two warmups and 30 measured rounds per mode. F(25 MiB) uses one origin in the single, tail and repeat profiles. Concurrent uses three CLI processes with three independent origins. Timings include launch, transfer, publication, exit, polling and the last external hash. Every successful case requires a correct file tree, intact sentinel, contiguous write coverage and one verified completion per job. The observer polls at 50 ms. Read the CSV for individual process launch, publication, lag, skipped intervals, submitted body, completed write coverage and handle counts. Use `python -B lab/report_http.py docs/http/windows.csv` or substitute the guest CSV for the complete statistics.

The [original WSL series](http/ubuntu-wsl-first.csv) failed in 13 of 384 attempts. All four profile comparisons were blocked. Linux withdrew access to a terminating process's descriptor directory before its exit could be collected. The observer could also stop a sibling while it was publishing. Its no-publication and false-completion labels in this series are inconclusive. The teardown race reproduced in 80 of 80 short version probes and in zero of 80 with the amended observer. Keep the original data separate from the full repeat at `ecc1c8446e84`.

### Windows 11 x64

384 attempts, 0 failures. Report times in milliseconds, CPU in milliseconds per attempt, resident memory in MiB and extra submitted body in bytes. Use the maximum sampled sum of live processes for memory. All p95 values use nearest rank.

| Profile | Mode | Median verified | p95 verified | p95 publication | Median CPU | Peak RSS or WS | Max extra |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| single | one | 676.73 | 828.80 | 750.91 | 140.63 | 8.29 | 0 |
| single | fixed | 676.12 | 840.93 | 757.77 | 156.25 | 9.80 | 0 |
| single | adaptive | 677.66 | 826.95 | 750.82 | 171.88 | 9.75 | 0 |
| concurrent | one | 1616.71 | 1730.80 | 1650.74 | 460.94 | 24.74 | 0 |
| concurrent | fixed | 1806.10 | 1976.20 | 1900.82 | 554.69 | 29.09 | 0 |
| concurrent | adaptive | 1817.62 | 1977.01 | 1851.14 | 546.88 | 29.25 | 0 |
| tail | one | 12677.03 | 12726.70 | 12651.03 | 140.63 | 8.41 | 0 |
| tail | fixed | 6225.99 | 6278.27 | 6250.72 | 156.25 | 9.79 | 0 |
| tail | adaptive | 6225.53 | 6276.31 | 6201.68 | 148.44 | 9.68 | 65536 |
| repeat | one | 424.78 | 428.08 | 400.81 | 125.00 | 8.27 | 0 |
| repeat | fixed | 425.59 | 427.28 | 400.96 | 156.25 | 9.82 | 0 |
| repeat | adaptive | 425.21 | 429.33 | 400.79 | 164.06 | 9.85 | 0 |

Paired 95% bootstrap intervals for verified-time ratios follow. Each cell gives the median ratio interval followed by the p95 ratio interval.

| Profile | Fixed / one | Adaptive / fixed |
| --- | --- | --- |
| single | 0.9687–1.0771 / 0.8761–1.1516 | 0.9625–1.0751 / 0.8604–1.0670 |
| concurrent | 1.0678–1.1837 / 1.1156–1.1494 | 0.9501–1.0458 / 0.9494–1.0253 |
| tail | 0.4893–0.4913 / 0.4931–0.4971 | 0.9994–1.0001 / 0.9916–1.0008 |
| repeat | 0.9989–1.0058 / 0.9972–1.0022 | 0.9969–1.0015 / 0.9982–1.1160 |

The observer skipped 4 polling intervals with a maximum lag of 138.49 ms. Adaptive tail runs issued additional ranges in 7 of 30 measured attempts. The adaptive to fixed p95 ratio was 0.9997.

### Ubuntu 22.04 x64 under WSL

384 attempts, 0 failures. Report times in milliseconds, CPU in milliseconds per attempt, resident memory in MiB and extra submitted body in bytes. Use the maximum sampled sum of live processes for memory. All p95 values use nearest rank.

| Profile | Mode | Median verified | p95 verified | p95 publication | Median CPU | Peak RSS or WS | Max extra |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| single | one | 816.27 | 915.37 | 901.80 | 110.04 | 5.25 | 0 |
| single | fixed | 815.76 | 976.01 | 901.96 | 136.06 | 6.75 | 0 |
| single | adaptive | 818.21 | 967.87 | 950.99 | 135.15 | 6.88 | 0 |
| concurrent | one | 1494.73 | 1697.07 | 1602.14 | 378.70 | 15.50 | 0 |
| concurrent | fixed | 1451.87 | 1652.80 | 1551.44 | 454.44 | 19.88 | 0 |
| concurrent | adaptive | 1456.17 | 1642.06 | 1553.00 | 463.11 | 20.00 | 0 |
| tail | one | 12914.95 | 13120.67 | 13052.12 | 100.44 | 5.25 | 0 |
| tail | fixed | 6314.03 | 6366.93 | 6352.13 | 116.53 | 6.88 | 0 |
| tail | adaptive | 6289.49 | 6369.59 | 6352.06 | 117.03 | 7.00 | 0 |
| repeat | one | 664.31 | 664.80 | 651.93 | 82.90 | 5.25 | 0 |
| repeat | fixed | 664.19 | 665.01 | 651.73 | 102.98 | 6.75 | 0 |
| repeat | adaptive | 664.45 | 665.08 | 652.06 | 103.54 | 6.88 | 0 |

Paired 95% bootstrap intervals for verified-time ratios follow. Each cell gives the median ratio interval followed by the p95 ratio interval.

| Profile | Fixed / one | Adaptive / fixed |
| --- | --- | --- |
| single | 0.9431–1.0036 / 0.9471–1.0665 | 0.9969–1.0050 / 0.9393–0.9997 |
| concurrent | 0.9651–1.0319 / 0.7160–1.0608 | 0.9689–1.0368 / 0.9622–1.0263 |
| tail | 0.4851–0.4890 / 0.4815–0.4893 | 0.9922–1.0039 / 0.9919–1.0085 |
| repeat | 0.9995–1.0004 / 0.9999–1.0741 | 0.9997–1.0008 / 0.9317–1.0009 |

The observer skipped 0 polling intervals with a maximum lag of 15.98 ms. Adaptive tail runs issued additional ranges in 0 of 30 measured attempts. The adaptive to fixed p95 ratio was 1.0004.

## Decision and limits

Neither local slow-tail series met a 15% p95 improvement. The trigger is sensitive to scheduling here. A 3 MiB range at 512 KiB/s reaches the 2 MiB remaining threshold exactly at two seconds. Most adaptive attempts never split the slow response. The clean and repeat series also differed in absolute time, so comparisons across their run order require caution.

The server deliberately stops the initial open range at 1 MiB for split jobs. It cannot measure a real server's probe overrun. The table shows successfully submitted server bytes minus completed client writes, excluding headers, socket buffering and transport retransmission. Actual client body overhead and the 2% gate are **unmeasured**. The first and last clean profiles are diagnostics, with no formal 5% regression decision.

No independently approved Next 3.1.5, Classic or Motrix binary was available. Matched TLS, traffic shaping, native Ubuntu 24.04, Windows 10 and the full H-A, H-B and H-C comparisons remain **unmeasured**. WSL and synthetic loopback cannot establish external parity. No shared runner timings were used.
