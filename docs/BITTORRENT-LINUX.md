# Linux source build for the isolated adapter

Use this profile only for the [Rust lab](BITTORRENT-RUST.md). Keep [the original wheel](BITTORRENT-STRICT.md) as a separate pinned control. The engine does not load either module.

## Inputs

Use the same [libtorrent, try_signal and Boost source archives](BITTORRENT-MSVC.md#inputs) as the Windows build. The [shared extractor](../tools/bt_sources_native.py) checks their digests and rejects links, traversal and collisions. Supply these additional files for Linux x86-64.

| File | Source | SHA-256 |
| --- | --- | --- |
| `python.deb` | [Ubuntu Noble libpython3.12-dev 3.12.3-1 amd64](https://archive.ubuntu.com/ubuntu/pool/main/p/python3.12/libpython3.12-dev_3.12.3-1_amd64.deb) | `f5924a06298ae0689128498276d3a555e02615a4ecfa8f4417d679a097586f35` |
| `zig.whl` | [ziglang 0.14.1 Linux x86-64 on PyPI](https://pypi.org/project/ziglang/0.14.1/#files) | `6eb9d4d759b292c83810dbee2e9e8e3fbfbf01d864e6e9811bae711fd74e1c2f` |

The [launcher](../tools/bt-ubuntu.sh) specifies the exact URLs. The header package hash comes from the Ubuntu archive signed Noble release index, main binary-amd64 Packages.xz, SHA-256 `2a6a199e1031a5c279cb346646d594993f35b1c03dd4a82aaa0323980dd92451`. Only the headers enter the compilation. The static Python library in the archive stays unused. The Python interpreter for the trial is the system CPython 3.12 on Ubuntu 24.04. Extract the Zig compiler and standard libraries from the pinned wheel. No package installation, package scripts, host C++ compiler, system Boost or native TLS library is needed.

## Reproduce

Use Python 3.10 or later, dpkg-deb with Zstandard support, a trusted, private input directory and a fresh output directory. Set `archives` to the three source archives' directory and `tools` to the directory holding the other two inputs. The [builder](../tools/bt-linux.py) takes one to eight parallel jobs. Each invocation uses a fresh temporary directory for sources, compiler and caches. It never imports the output.

```sh
set -eu
mkdir -p target
out=$(mktemp -d target/bt-linux.XXXXXXXX)
python3 -I -S -B tools/bt-linux.py "$archives" "$tools" 4 "$out/first.so"
python3 -I -S -B tools/bt-linux.py "$archives" "$tools" 2 "$out/second.so"
cmp "$out/first.so" "$out/second.so"
readelf -d "$out/first.so"
```

The required module digest is `ead69db4cdadd4d963e6c70875c7111655e91233ba59b0d2bccb697dd4b6d66e`. The supervisor and worker check it independently for `libtorrent.so`. Keep the old wheel name and digest separate. Reject any other module. To run the live gate use `bash tools/bt-ubuntu.sh` on native Ubuntu 24.04 x86-64 ext4. It builds once and requires that digest before the disconnected trial can start. Do not import the module to test it on a connected host. Use `bash tools/bt-ubuntu.sh --outage` to include six [shutdown trials](BITTORRENT-RUST.md#shutdown-during-a-transfer), twelve [restart trials](BITTORRENT-RUST.md#recovery-across-owner-exit), three [long peer interruptions](BITTORRENT-RUST.md#losing-a-live-peer), three manual pauses, three returns without notification, three [upload handoffs](BITTORRENT-RUST.md#upload-across-grants) and nine [initial stalls](BITTORRENT-RUST.md#initial-stalls).

### Storage pressure

For the three additional [full-volume interruptions](BITTORRENT-RUST.md#pausing-during-an-outage), provision a separate disposable ext4 loop mount inside a disconnected guest. Use a fresh 160 MiB image, label `VE31`, zero reserved blocks and mount options `nodev,nosuid,noexec`. Give the unprivileged test account an empty directory named `ve-scratch` directly below that mount. Supply its absolute path as `VE_BT_SCRATCH` when running `bash tools/bt-ubuntu.sh --outage`. Keep temporary files, traces and the second task on another device. The trial deliberately exhausts the small filesystem. Unmount it after the trial. A run without this volume provides no disk pressure evidence.

## Build and evidence limits

Use upstream source lists as data. Build 180 libtorrent and try_signal units including DHT and encryption, 27 Boost.Python units and 24 binding units with C++17, PIC, ABI 2 and no WebTorrent. Use Zig C++ targeting baseline x86-64 with glibc 2.35, fixed link order, no debug information, a mapped source prefix and stripped output. An initial unstripped link retained the temporary path and failed the build check. An attempted compiler option for the Zig library directory was rejected. Keep the path check active. Static ELF inspection found the Python entry point and two required shared libraries, `libc.so.6` and `ld-linux-x86-64.so.2`.

A repeated digest verifies the compiled extension for this profile. Record the runtime, kernel and actual transfer results separately. A WSL build counts only toward build reproduction. Distribution still requires runtime and toolchain provenance review, dependency notices and redistribution clearance. The [deferred decision](BITTORRENT-DECISION.md) remains in force. A rollback must restore the previous launcher with its wheel checks intact.
