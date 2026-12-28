# HTTP qualification v1

The decision for #13 concerns the published v0.3.0-alpha.1 executables. Keep one stream and adaptive reassignment off unless every applicable gate passes on comparable hosts. Shared CI only checks correctness. Missing evidence, timeouts, an interval crossing a limit or a changed environment block promotion. Do not rank platforms together.

## Frozen local series

Use qualification.json, synthetic VE-FIXTURE-1 blocks, fresh private directories on a local disk and explicit IPv4 loopback on ephemeral ports. The primary host is Windows 11 x64 build 26300, NTFS, 16 logical processors, about 62 GiB RAM, CPython 3.13.11 and psutil 7.2.2. Use Rust 1.94.1 and frozen dependencies for the queue and instrumented memory probes. Run each long probe separately. Use the same host's Ubuntu 22.04 WSL guest for a separate CLI series and recovery checks. Cache state is warm and unmanaged. No background cache eviction, production transfers or changes to host network settings.

- PERF-01/05/06 use HTTP/1.1, identity encoding, strong stable ETag, a pre-generated memory source, no retries, expected SHA-256, trace writes, default user agent, no bandwidth cap except the induced slow tail. Each job has a distinct server and CLI process. For split transfers the fixture declares the full length but sends exactly 1 MiB on the open range. The client deliberately stops there. This prevents probe overrun by construction, so the resulting extra bytes cannot validate a real server's 2% gate. Use one process group per variant and measure through verification of the last file. The slow fixture releases the request ending at EOF after 75% of the unique body and paces its remaining data at 512 KiB/s. No successor inherits the delay. Repeat the clean profile last.
- Rotate the three modes left by round index within each half, reverse the second half. Keep both warmup rounds out of statistics. Retain every attempt. Record launch to observed publication and independent verification including process overhead. Inspect the result tree, sentinel and complete ordered write coverage. Report submitted server body separately from completed client writes. Neither is a TCP counter. Record sampling lag and misses. Use the arithmetic median, nearest rank p95/p99 and paired resampling with replacement of complete triples using Python Random(777). A failed round prevents a comparative result for that series. No automatic reruns.
- PERF-02 uses the host-driven queue with eight synthetic sources, real disk credits and 1,000 records. Alternate pause and resume, schedule against monotonic time and separate receipt from physical completion. A single owner cannot concurrently execute eight synchronous HTTP calls. Report this distinction.
- PERF-03 uses one instrumented Rust consumer, eight owners with independent profiles, eight origins and four parallel requests per owner. Repeat F(64 MiB), keep one generation per lane, verify each result externally, then discard it. Sample the consumer only. Track pending parallel payload and credit high water on every transition. Include the bounded prefix and socket read buffers separately. Exclude warmup and final drain from window statistics.
- PERF-04 uses the independent write journal and fixed 30 crash positions of resume.py on F(256 MiB). Require zero overlap on clean interruption and at most 16 MiB per crash. Recheck API-07 and installation in disposable CI systems.

### Soak amendment

The original Windows soak stopped after a transport connection failure in one lane near the start of the second measured wave. Keep this failure in the record. A separate recovery-enabled soak allows two bounded retries per generation and records retries, request counts, disconnections and extra submitted body. Keep every other parameter, including the zero-retry comparison profiles, unchanged. Require all output digests and complete windows. The repeat cannot establish a clean zero-retry pass.

### Linux observer amendment

Retain the entire first WSL series as failed and exclude it from timing comparisons. The observer could lose access to a terminating child's descriptor directory before collecting its exit status. For a separate, complete WSL repeat, allow up to 10 ms to collect an exit after a counter read error. An exited process contributes no live resources. A still-running process with a missing sample invalidates the row without interrupting siblings. Keep the same executable, workload, ordering and thresholds. Do not pool the series.

## Reproduce

Use the repository root with dependencies prepared as described in the README. Run the following separately on an idle host. Substitute the absolute path of the unpacked CLI from the corresponding release archive. Windows executables have the .exe suffix. Use a new local CSV path each time. The observer checks the executable SHA-256 before a full series. Only the soak observer requires psutil. It was tested with version 7.2.2. Allow space for temporary files and the queue's retained history.

```text
cargo build --release --frozen -p ve-lab --example control
cargo build --release --frozen -p ve-lab --features lab-metrics --example soak
python -B lab/test_qualification.py
python -B lab/soak.py target/release/examples/soak.exe
target/release/examples/control.exe --full
python -B lab/qualify.py <unpacked-cli> target/observations.csv
python -B lab/report_http.py target/observations.csv
python -B lab/http_cycle.py <unpacked-cli>
python -B lab/resume.py <unpacked-cli>
```

Append `--smoke` to qualify.py or soak.py for a wiring check. Use `--smoke` instead of `--full` for the queue. These modes do not establish timing evidence. The desktop CI script only runs a three-attempt CLI smoke, observer unit tests, Clippy on the probes and the existing correctness suites. The two installation jobs run only on disposable hosted machines.

The queue uses eight active task slots and 128 KiB/s per source. It delivers two blocks per tick to tasks with the oldest samples, pauses one of the writers on even ticks and resumes that ID on odd ticks. The owner schedules a replacement from the queue. Receipt time includes enqueue and dispatch. Pause time also includes waiting for the committed effect. Sample age is time since the observer last saw durable progress on a currently running task. The first progress observation within the current admission epoch starts each clock. The separate with_idle metric includes prior pauses and queue time. Report missed ticks separately.

CSV timestamps are relative microseconds. The CLI has no subprocesses. Sum kernel and user time over the direct children and sample their combined resident bytes and descriptor or handle counts. Use the maximum simultaneous request count per origin, not a TCP connection estimate. Launch time covers process creation, not the first response. The observer does not see internal header or socket-read timestamps. With retries disabled and eight 3 MiB ranges after the probe, more than nine requests per job indicate reassignment. The EOF range has only 2 MiB remaining after two seconds at 512 KiB/s. Scheduling jitter can prevent the trigger. Report how many adaptive attempts issued additional ranges. Verification includes CLI exit, the observer's poll delay and an additional SHA-256 pass over every output. The trace is validated outside that interval. Reported ratio intervals use the paired median and p95 of verified time, in that order. Treat all local comparisons as descriptive.

## Decision limits

The local profiles are diagnostic. Full H-A requires F(256 MiB), TLS, 40 ms RTT and shaped 200/40 Mbit/s. H-B uses three simultaneous F(64 MiB) origins on that shared link. H-C modifies H-A at 75% and includes a separate silent case. Parity requires a separately approved, hashed Next 3.1.5 build, identical options, 30 measured pairs per platform and the median and p95 ratios in the plan. Adaptive admission needs at least 15% lower tail p95, at most 2% extra response body in every clean comparison and at most 5% median regression on the repeated clean series. Incomplete topology or client wire measurements leave these comparisons unmeasured. Historical timings and CI duration are never substitutes.
