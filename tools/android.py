"""AND-01. Use a preinstalled NDK. Leave the host toolchain and SDK untouched."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

NDK = "28.2.13676358"
ABI = "aarch64-linux-android"
API = 26
ROOT = Path(__file__).resolve().parents[1]


def output(*args):
    return subprocess.check_output(args, text=True, cwd=ROOT).strip()


def require(value, message):
    if not value:
        raise SystemExit(message)


def valid_header(text):
    return "AArch64" in text and "ELF64" in text and "DYN" in text


def main():
    sdk = os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT")
    home = Path(sdk) if sdk else Path.home() / "AppData/Local/Android/Sdk"
    ndk = Path(sys.argv[1]) if len(sys.argv) > 1 else home / "ndk" / NDK
    require((ndk / "source.properties").is_file(), "Missing NDK " + NDK)
    require(f"Pkg.Revision = {NDK}" in (ndk / "source.properties").read_text().splitlines(),
            "Use the pinned NDK " + NDK)
    win = platform.system() == "Windows"
    host = "windows-x86_64" if win else "linux-x86_64"
    tools = ndk.resolve() / "toolchains/llvm/prebuilt" / host / "bin"
    clang = str(tools / ("clang.exe" if win else "clang"))
    ar = str(tools / ("llvm-ar.exe" if win else "llvm-ar"))
    elf = str(tools / ("llvm-readelf.exe" if win else "llvm-readelf"))
    target = f"{ABI}{API}"
    os.environ.update({
        "CC_aarch64_linux_android": clang,
        "CFLAGS_aarch64_linux_android": "--target=" + target,
        "AR_aarch64_linux_android": ar,
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER": clang,
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS":
            f"-C link-arg=--target={target} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,--no-undefined"
    })
    subprocess.run(["cargo", "build", "--release", "--frozen", "--target", ABI,
                    "-p", "ve-android-probe"], check=True, cwd=ROOT)
    directory = Path(os.getenv("CARGO_TARGET_DIR", ROOT / "target")) / ABI / "release"
    lib = directory / "libve_android_probe.so"
    header = output(elf, "-h", lib)
    dynamic = output(elf, "-d", lib)
    symbols = output(elf, "--dyn-syms", "--wide", lib)
    loads = [int(line.split()[-1], 0) for line in output(elf, "-lW", lib).splitlines()
             if line.strip().startswith("LOAD ")]
    deps = sorted(re.findall(r"Shared library: \[(.*?)\]", dynamic))
    imports = sorted({line.split()[-1] for line in symbols.splitlines() if " UND " in line and len(line.split()) >= 8})
    exports = [line.split()[-1] for line in symbols.splitlines()
               if " GLOBAL " in line and " UND " not in line]
    require(valid_header(header), "Unexpected ABI")
    # Negative control. Only mutate e_machine in a temporary ELF copy.
    import tempfile
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        incompatible = Path(tmp) / "wrong-abi.so"
        data = bytearray(lib.read_bytes())
        data[18:20] = (62).to_bytes(2, "little")
        incompatible.write_bytes(data)
        require(not valid_header(output(elf, "-h", incompatible)), "Accepted x86-64 control")
    require(loads and min(loads) >= 16384, "Insufficient LOAD alignment")
    require(exports == ["ve_probe"], "Unexpected exports " + str(exports))
    require(deps and set(deps) <= {"libc.so", "libm.so", "libdl.so", "liblog.so"}, "Review dependencies " + str(deps))
    require("GLIBC_" not in symbols, "glibc dependency")
    report = dict(abi=ABI, api=API, ndk=NDK, rust=output("rustc", "-V"),
                  clang=output(clang, "--version").splitlines()[0],
                  revision=output("git", "rev-parse", "HEAD"),
                  dirty=bool(output("git", "status", "--porcelain")),
                  lock=hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest(),
                  sha256=hashlib.sha256(lib.read_bytes()).hexdigest(), needed=deps,
                  load_align=loads, imports=imports, exports=exports)
    (directory / "AND-01.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k:v for k,v in report.items() if k != "imports"}, indent=2))


if __name__ == "__main__":
    main()
