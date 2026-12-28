# Run in a fresh PowerShell process at the repository root.
param([string]$Distribution = 'Ubuntu-22.04', [switch]$Extended)
$ErrorActionPreference = 'Stop'
$tools = (Resolve-Path target/linux-tools).Path
$std = Join-Path $tools 'rust-std-1.94.1-x86_64-unknown-linux-gnu/rust-std-x86_64-unknown-linux-gnu'
if (!(Test-Path "$std/lib/rustlib") -or !(Test-Path "$tools/ziglang/zig.exe")) {
    throw 'Prepare the local Linux sysroot and compiler as described in docs/VERIFICATION.md'
}
rustc tools/zig-driver.rs -o "$tools/cc.exe"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Copy-Item -LiteralPath "$tools/cc.exe" -Destination "$tools/ar.exe"
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = "--sysroot=$std"
$env:CARGO_INCREMENTAL = '0'
$env:ZIG_GLOBAL_CACHE_DIR = "$tools/cache"
$env:ZIG_LOCAL_CACHE_DIR = "$tools/local"
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = "$tools/cc.exe"
$env:CC_x86_64_unknown_linux_gnu = "$tools/cc.exe"
$env:AR_x86_64_unknown_linux_gnu = "$tools/ar.exe"
$triple = 'x86_64-unknown-linux-gnu'
# Separate builds from any running release crash experiment.
$env:CARGO_TARGET_DIR = 'target/wsl-check'

cargo clippy --frozen --workspace --target $triple --all-targets -- -D warnings
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$build = cargo test --frozen --workspace --target $triple --no-run --message-format json
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$tests = $build | ConvertFrom-Json | Where-Object { $_.profile.test -and $_.executable }
if (!$tests) { throw 'No test binaries' }
foreach ($test in $tests) {
    $file = Split-Path -Leaf $test.executable
    wsl.exe -d $Distribution --exec "./target/wsl-check/$triple/debug/deps/$file"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
cargo build --frozen --release -p ve-lab --target $triple
if ($LASTEXITCODE) { exit $LASTEXITCODE }
wsl.exe -d $Distribution --exec python3 -B lab/verify.py
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$lab = "target/wsl-check/$triple/release/ve-lab"
wsl.exe -d $Distribution --exec python3 -B lab/cycle.py $lab
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if ($Extended) {
    wsl.exe -d $Distribution --exec python3 -B lab/cycle.py $lab --crash --kinds file tree --rounds 10
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
