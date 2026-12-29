# Windows source build for the isolated adapter

Build the Windows x64 CPython binding locally, with no system install or release output. Use this profile only with the [disconnected Windows trial](BITTORRENT-WINDOWS.md). It exercises a different artifact from the [wheel control](BITTORRENT-STRICT.md). Keep [the deferred decision](BITTORRENT-DECISION.md) until the full matrix, distribution and integration gates pass.

## Inputs

Use a trusted local developer environment with CPython 3.13.11 x64 including headers and import library, Visual Studio 2019 Build Tools 16.11, MSVC 19.29.30159.0, Windows SDK 10.0.19041.0 and the bundled CMake 3.20.21032501-MSVC_2. The [builder](../tools/bt-msvc.py) checks the Python headers and import library, CMake version and detected compiler version. It expects these three local archives and checks each SHA-256 before extraction.

| File | Source | SHA-256 |
| --- | --- | --- |
| `libtorrent.tar.gz` | [libtorrent 2.1.3](https://codeload.github.com/arvidn/libtorrent/tar.gz/87b77c039e98200e0e7625ddc5bdc55b44c7f2c1) | `8be5ddd1c442a9e6658084fdd8dc8133a87a102d47e408a02200b2db7a88aa2c` |
| `try_signal.tar.gz` | [try_signal submodule](https://codeload.github.com/arvidn/try_signal/tar.gz/105cce59972f925a33aa6b1c3109e4cd3caf583d) | `6f111b0d77429a8051be4faed06cf23fb03cf6ee233967c84fdd9d8d3b42ba8e` |
| `boost.tar.bz2` | [Boost 1.87.0](https://archives.boost.io/release/1.87.0/source/boost_1_87_0.tar.bz2) | `af57be25cb4c4f4b413ed692fe378affb4352ea50fbe294a11ef548f4d527d89` |

Confirm the [release tree](https://github.com/arvidn/libtorrent/tree/87b77c039e98200e0e7625ddc5bdc55b44c7f2c1/deps) and [Boost manifest](https://archives.boost.io/release/1.87.0/source/boost_1_87_0.tar.bz2.json). A changed source archive requires review. Keep archives, generated projects, logs, binaries and absolute paths private.

## Build and verify

Use a clean shell without custom compiler or build hooks. Set `$archives` to the input directory and `$cmake` to the full executable path. Use a short private checkout path and two new build directories under the ignored target directory. Avoid whitespace, quotes and equals signs in the build path. Do not reuse intermediate objects.

```powershell
$ErrorActionPreference = 'Stop'
foreach ($name in 'native-a', 'native-b') {
    python -I -S -B tools/bt-msvc.py $archives $cmake "target/$name"
    if ($LASTEXITCODE) { throw 'Binding build failed' }
}
$module = 'binding/bindings/python/Release/libtorrent.cp313-win_amd64.pyd'
$wheel = "target/native-a/$module"
if ((Get-FileHash $wheel).Hash -ne (Get-FileHash "target/native-b/$module").Hash) {
    throw 'Binding mismatch'
}
```

The expected final module digest is `41af8a1b7ae612d1ba04fd3ac8be57371e9f68e996d9991a41792e235ee10faf`. Only that source-built module may enter the kit as `libtorrent.pyd`. The previous wheel keeps its own archive digest, filename and module digest. Both the supervisor and the worker check the module before use. Follow the [host and guest checks](BITTORRENT-WINDOWS.md) and report the kit, owner and module hashes separately. A mismatch or failed trace invalidates the run.

## Build boundary

The profile links Boost.Python and libtorrent statically into the module and uses the dynamic Microsoft CRT. Compile the 27 non-NumPy Boost.Python sources with C++17. Use the upstream CMake Release targets with ABI 2, DHT, extensions and encryption, without WebTorrent, native OpenSSL, GnuTLS or Libgcrypt. The host implements HTTPS with the pinned Python runtime. Native tracker and web seed access stay disabled. This profile does not establish native TLS support. No package is installed or published.

Two initial builds matched but contained absolute Boost.Asio source locations. Disabling source location capture removed the paths. The next pair matched with separate object directories but shared sources. A fresh extraction changed the digest and failed the build. Use `/Brepro` with `/experimental:deterministic` and map the entire build root, including the extracted sources, to a fixed logical location with `/pathmap`. The builder supplies these compiler options through a private child environment. The intermediate static archives can differ by build directory even when the linked extension matches. Compare the final extension without rewriting its bytes.

The ABI 2 trial first failed during preparation with the removed local exemption setting, then during sampling with the removed paused property. Use a global peer class filter and the status flag bitmask. Keep the positive and zero-upload peer challenges and disk barriers mandatory.

A local repeat is evidence for one compiler and environment. It does not establish a hermetic toolchain, Linux reproducibility, third-party notices, runtime redistribution clearance, mobile support, direct C ABI ownership or teardown under load. Keep the existing wheel as a control. A rollback can use the original wheel input and a fresh kit. Never loosen a pin to accept a different output.
