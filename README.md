# Voodoo Engine

A standalone Rust library for managing transfers. The current prototype accepts offline blocks from its caller, writes them to disk, resumes a verified prefix and publishes a complete file or a fixed three-file tree without replacing an existing object.

## Scope

- One writer per private profile. API v1 includes versioned requests, replayable receipts, queue order, priority, pause, cancellation, snapshots and bounded event replay.
- The host acquires a lease before reading a block. A worker synchronizes payload bytes before the owner commits progress. The host drives completion with `poll` or `drain`.
- After reopening, unfinished transfers wait for explicit action. Recovery verifies committed ranges and reconciles interrupted publication. Inspect the final name through `inspect_local`.
- Use only a new, empty, local test directory. Output layouts and root slots are fixed for the lab. Secrets are memory-only. There is no management listener, background service, BitTorrent implementation or installable CLI.

## HTTP transport

The standalone `ve-http` crate provides a blocking HTTP/1.1 GET with single-use connections. The default public policy filters the entire resolver answer and connects to one approved IP. HTTPS verifies the original host against the bundled WebPKI roots. Redirects repeat admission, stop after five hops and clear range state across resources. Arbitrary authorization is unavailable. The separate loopback policy permits only 127.0.0.1 on one explicit port. Neither mode reads proxy variables, follows redirects in a lower layer or retries failed connections. Errors report categories without the URL. The transport exposes raw response bodies. File framing and verification are still pending.

Run `cargo test --frozen -p ve-http` for the injected DNS and TLS cases. On a disposable Ubuntu runner with iproute2, util-linux and strace, `bash tools/isolated.sh` creates a loopback-only network namespace with sudo, drops privileges and checks actual socket destinations. A private mount supplies the local DNS server. Only the isolated loopback interface carries the synthetic IP. The observer must see the blocked control and three approved connections. DNS waits up to 10 seconds, with at most 16 live lookups. Each hop allows 20 seconds from connection setup through headers, then a 15-second idle timeout per socket operation on the body.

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
