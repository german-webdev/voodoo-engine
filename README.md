# Voodoo Engine

A Rust transfer library and the `voodoo` command for single-file HTTP and HTTPS downloads. [v0.4.0-alpha.1](https://github.com/german-webdev/voodoo-engine/releases/tag/v0.4.0-alpha.1) targets Windows and Ubuntu x64. This release adds an [HTTP qualification report](docs/HTTP-QUALIFICATION.md) and reproducible lab tests. Transfer behavior and defaults are unchanged.

The report measures the **v0.3.0-alpha.1 binaries** on Windows 11 and Ubuntu 22.04 under WSL. Adaptive splitting did not reach the 15% p95 improvement target over fixed splitting in either local slow-tail test. External parity remains unverified. Keep one stream by default and opt in to adaptive splitting with `--adaptive` when testing multiple streams.

## Build and try the CLI

Use Rust 1.94.1 and a native C compiler. From the repository root, prepare dependencies once with `cargo fetch --locked`. The remaining build and tests run from that cache.

```sh
cargo build --frozen -p voodoo
cargo test --frozen -p ve-http
cargo test --frozen -p voodoo-engine --features http
python -B lab/http_cycle.py target/debug/voodoo
```

On Windows use `target/debug/voodoo.exe` for the last command. The fixture binds only to 127.0.0.1 and pins the command to its temporary port.

```sh
voodoo --help http
voodoo https://example.org/archive.zip -d .
voodoo --http --out download
voodoo list --json
voodoo resume 1 --http
voodoo batch --json
```

Arguments are visible to other processes. Use `--http` for private input and all URLs with a query. Batch reads one JSON object per line from a trusted pipe and emits NDJSON. Supported operations include `{"command":"get","url":"https://example.org/file","out":"example"}`, `{"command":"list"}` and `{"command":"resume","id":1,"url":"https://example.org/file"}`. Unsupported handlers include FTP, SFTP, HLS, DASH and BitTorrent. A playlist fetched over HTTP remains a single file.

Use a trusted local directory where another process cannot replace staging files. Unix publication checks identity on both sides of the no-replace rename. It cannot exclude a hostile writer running as the same user. The private profile defaults to `.voodoo` below the working directory. Supply the same `--profile`, existing output directory and source again to resume. Input URLs stay in memory. The profile stores file identities, progress, checksums and final names. Use non-sensitive output names. A graceful interruption preserves a hidden partial file. The engine checkpoints synchronized intervals with SHA-256 and checks them again before reuse. It keeps a salted source fingerprint and server metadata including the strong ETag in the private profile. Protect this directory. The CLI asks for the original URL again and sends the exact missing range with If-Range. A changed representation, a missing strong validator, a varying response or a redirect prevents combining responses. Only a fully framed, verified local copy can finish without a new request.

- `resume ID` and `retry ID` keep the same ID and verified intervals. Both read the URL from standard input. Retry starts a new bounded attempt budget. Use `--retries 0` to disable automatic retries. The default upper bound is four. Delays over two seconds return control to the caller. A waiting event in JSON mode gives the earliest retry time in Unix milliseconds. The profile shares origin deadlines across restarts.
- `restart ID` explicitly starts from zero in a new staging file for the same unfinished task. The previous hidden file remains on disk for manual recovery. Use this for interrupted v0.2 transfers with no interval proofs.
- `redownload ID` creates a new task from a completed one. The old result stays intact. A checksum is inherited unless overridden. The same verbs work in batch with an ID and URL.

Run `python -B lab/resume.py target/debug/voodoo` for the synthetic recovery tests. This uses two private loopback origins and kills only the child processes it creates. It logs each completed write with `--json --trace-writes` and measures the union of repeated body bytes across 30 interruptions of one 256 MiB transfer. Write notifications precede synchronization and do not prove durability. On Windows append `.exe` to the binary path.

The optional `http` feature exposes `Engine::download_http`, `Engine::transfer_http` and `Engine::http_list`. HTTP runs synchronously under the idle profile owner with a separate checksummed table. One transfer runs at a time, up to 8 GiB. The default uses one HTTP/1.1 stream with up to 16 responses per call. TLS advertises HTTP/1.1. HTTP/2-only endpoints are unsupported. `-j` remains an upper bound on sequential jobs.

Use `-x 4` to allow up to four concurrent ranges (1 to 16). For a large 206 response with a strong validator the engine retains the first MiB and uses bounded requests for the remaining gaps. Workers receive disjoint offsets and wait for writer acknowledgement after each block of at most 64 KiB. Only the profile owner writes. Workers finish before the next set of leases starts. The aggregate rate limit applies to accepted body bytes. The server may transmit additional bytes before an intentionally shortened connection closes.

Fixed splitting is the default when parallelism is enabled. `--adaptive` allows reassignment of a slow tail after another request succeeds. Local throttling or prolonged disk waits suppress this optimization. No performance gain is assumed. Run `python -B lab/ranges.py target/debug/voodoo` to check observed concurrency, file offsets, stalls and interruption against a synthetic loopback server. The engine verifies staged bytes before no-replace publication. Only a matching `--checksum` with 64 hexadecimal SHA-256 digits sets `verified`. The default collision policy adds a number before the extension. With `--conflict ask`, resolve the name explicitly before retrying.

Exit codes are 0 for success, 2 for invalid input or unsupported operations, 3 for incomplete work, 4 for an occupied profile, 5 for recovery or shutdown failures and 130 for interruption. Interrupt handling is cooperative between reads and writes. Network timeouts can delay shutdown.

## Local packaging

Build with `cargo build --frozen --release -p voodoo`, then run `python tools/package.py` on the target x64 system. Packages under `target/packages` are unsigned. On Windows extract the ZIP and run `.\\install.ps1` in Windows PowerShell to add the per-user command, then open a fresh terminal. Run `.\\install.ps1 -Uninstall` from the extracted directory to remove it. On Ubuntu build the Debian package on the oldest supported system and use `sudo dpkg -i ./target/packages/voodoo-0.4.0-alpha.1-amd64.deb` and `sudo dpkg --purge voodoo-engine`. The CI installation tests use disposable machines. Keep profiles and downloads outside the program directory.

## Offline queue

- One writer per private profile. API v1 includes versioned requests, replayable receipts, queue order, priority, pause, cancellation, snapshots and bounded event replay.
- The host acquires a lease before reading a block. A worker synchronizes payload bytes before the owner commits progress. The host drives completion with `poll` or `drain`.
- After reopening, unfinished transfers wait for explicit action. Recovery verifies committed ranges and reconciles interrupted publication. Inspect the final name through `inspect_local`.
- Use only a new, empty, local test directory. Output layouts and root slots are fixed for the lab. Secrets are memory-only. There is no management listener, background service, or BitTorrent implementation.

## BitTorrent evaluation

**[Backend selection is deferred](docs/BITTORRENT-DECISION.md).** Both [tested builds](docs/BITTORRENT-SCREEN.md) failed mandatory format checks. BitTorrent remains unavailable in the engine and CLI. Integration and desktop release qualification remain blocked.

The [isolated lab](docs/BITTORRENT-LAB.md) defines a candidate adapter contract, deterministic torrent and magnet inputs and loopback reference transfers. Run `python -B lab/test_bt.py` for offline verification.

## HTTP transport

The standalone `ve-http` crate provides a blocking HTTP/1.1 GET with single-use connections. The default public policy filters the entire resolver answer and connects to one approved IP. HTTPS verifies the original host against the bundled WebPKI roots. Redirects repeat admission, stop after five hops and clear range state across resources. Arbitrary authorization is unavailable. The separate loopback policy permits only 127.0.0.1 on one explicit port. Neither mode reads proxy variables, follows redirects in a lower layer or retries failed connections. Errors report categories without the URL. The transfer layer validates framing, byte ranges and strong validators before joining responses. Close-delimited transfers require an expected checksum. Chunk extensions and trailers are unsupported.

Run `cargo test --frozen -p ve-http` for the injected DNS and TLS cases. On a disposable Ubuntu runner with iproute2, util-linux and strace, `bash tools/isolated.sh` creates a loopback-only network namespace with sudo, drops privileges and checks actual socket destinations. A private mount supplies the local DNS server. Only the isolated loopback interface carries the synthetic IP. The observer must see the blocked control and three approved connections. DNS waits up to 5 seconds, with at most 16 live lookups. Each hop allows 20 seconds from connection setup through headers, then a 5-second idle timeout per socket operation on the body.

## Local verification

Use Rust 1.94.1 with Clippy and rustfmt, a native C compiler for bundled SQLite and Python 3.10 or later. The declared minimum Rust version is 1.94. Run from the workspace root. Prepare Cargo dependencies separately with `cargo fetch --locked` if needed. The following commands run from a prepared cache.

```sh
cargo build -p voodoo-engine --frozen
python tools/checks.py
python tools/desktop.py
```

The desktop script runs formatting, Clippy, workspace builds and tests with default features and with defaults disabled, an isolated library build, independent fixture checks and subprocess recovery tests. Use `python3` on hosts where that is the Python command.

## Reproduce the transfer

On Windows run the following in PowerShell.

```powershell
cargo build --release --frozen -p ve-lab
python -B lab/cycle.py target/release/ve-lab.exe --kinds file
python -B lab/cycle.py target/release/ve-lab.exe --crash --kinds file tree
```

The lab supplies 5 MiB of a deterministic 24 MiB file, pauses, exits and reopens the profile. A new process resumes the transfer. Python checks the result byte for byte, the original sentinel and the number of published objects. The crash suite kills only its own child at named boundaries. The lab executable is a test consumer.

See [verification and limitations](docs/VERIFICATION.md), [platform decisions](docs/BASELINE.md), [API and storage notes](docs/FORMATS.md) and [contribution rules](CONTRIBUTING.md).
