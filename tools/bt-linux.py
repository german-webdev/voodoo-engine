"""Build the x86-64 lab module from pinned local inputs. Never load the result."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bt_sources_native import digest, require, sources

HEADERS = "f5924a06298ae0689128498276d3a555e02615a4ecfa8f4417d679a097586f35"
TOOLCHAIN = "6eb9d4d759b292c83810dbee2e9e8e3fbfbf01d864e6e9811bae711fd74e1c2f"
MODULE = "ead69db4cdadd4d963e6c70875c7111655e91233ba59b0d2bccb697dd4b6d66e"


def inventory(root):
    # Read the upstream lists as data. Avoid host tool and library discovery.
    main = (root/"lt/CMakeLists.txt").read_text(encoding="utf-8")
    units = []
    for group, where in [("sources", "src"), ("kademlia_sources", "src/kademlia"),
                         ("ed25519_sources", "src/ed25519"), ("try_signal_sources", "deps/try_signal")]:
        section = main.split("set("+group+"\n")[1].split("\n)")[0]
        units.extend(f"lt/{where}/{s}" for s in re.findall(r"^\s*(\w+\.cpp)\s*$", section, re.M))
    units.append("lt/src/pe_crypto.cpp")
    bpl = root/"boost/libs/python/src"
    boosts = sorted(p.relative_to(root).as_posix() for d in (bpl, bpl/"converter", bpl/"object")
                    for p in d.glob("*.cpp"))
    recipe = (root/"lt/bindings/python/CMakeLists.txt").read_text(encoding="utf-8")
    binds = ["lt/bindings/python/"+s for s in re.findall(r"^\s*(src/\w+\.cpp)\s*$", recipe, re.M)]
    require((len(units), len(boosts), len(binds)) == (180, 27, 24), "source counts")
    # Start heavy units early. Preserve link order regardless of completion order.
    order = list(dict.fromkeys([binds[0], boosts[0], "lt/src/torrent.cpp", "lt/src/session_impl.cpp"]
                               + units + boosts + binds))
    require(len(order) == 231 and all((root/s).is_file() for s in order), "source list")
    return order, units, binds


def build(archives, tools, root, jobs, out):
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    require(1 <= jobs <= 8, "parallelism")
    # Copy to a private directory before verification. Do not execute package scripts.
    for name, pin in [("python.deb", HEADERS), ("zig.whl", TOOLCHAIN)]:
        local = root/name
        local.write_bytes((tools/name).read_bytes())
        require(digest(local) == pin, "build input digest")
    with zipfile.ZipFile(root/"zig.whl") as wheel:
        wheel.extractall(root)
    (root/"ziglang/zig").chmod(0o700)
    env = dict(PATH="/usr/bin:/bin", HOME=str(root), TMPDIR=str(root),
               ZIG_GLOBAL_CACHE_DIR=str(root/"zigcache"), ZIG_LOCAL_CACHE_DIR=str(root/"local"),
               SOURCE_DATE_EPOCH="1700000000", LC_ALL="C")
    subprocess.run(["/usr/bin/dpkg-deb", "--extract", root/"python.deb", root/"py"],
                   env=env, check=True)
    sources(archives, root)
    order, units, binds = inventory(root)
    base = ["ziglang/zig", "c++", "-target", "x86_64-linux-gnu.2.35", "-mcpu=baseline",
            "-O1", "-g0", "-fPIC", "-pthread"]
    opts = ["-std=c++17", "-DNDEBUG", "-DBOOST_ALL_NO_LIB", "-DBOOST_PYTHON_STATIC_LIB",
            "-DBOOST_DISABLE_CURRENT_LOCATION", "-DBOOST_ASIO_DISABLE_SOURCE_LOCATION",
            "-DBOOST_ASIO_DISABLE_BOOST_SOURCE_LOCATION", "-Iboost", "-Ilt/include",
            "-Ilt/deps/try_signal", "-Ipy/usr/include/python3.12", "-Ipy/usr/include",
            "-Wno-deprecated-declarations", "-ffile-prefix-map="+str(root)+"=/src"]
    lt = ["-DTORRENT_ABI_VERSION=2", "-DTORRENT_USE_RTC=0", "-DBOOST_ASIO_NO_DEPRECATED",
          "-DBOOST_SYSTEM_USE_UTF8"]
    core = ["-DTORRENT_BUILDING_LIBRARY", "-DBOOST_EXCEPTION_DISABLE", "-DBOOST_ASIO_HAS_STD_CHRONO",
            "-D_FILE_OFFSET_BITS=64", "-fvisibility=hidden", "-fvisibility-inlines-hidden"]

    def compile_unit(source):
        flags = lt+core if source in units else lt if source in binds else ["-DBOOST_PYTHON_SOURCE"]
        obj = source+".o"
        subprocess.run(base+opts+flags+["-c", source, "-o", obj], cwd=root, env=env, check=True)
        return obj

    with ThreadPoolExecutor(jobs) as pool:
        objects = list(pool.map(compile_unit, order))
    subprocess.run(base+["-s", "-shared", "-o", "libtorrent.so"]+objects, cwd=root, env=env, check=True)
    data = (root/"libtorrent.so").read_bytes()
    require(str(root).encode() not in data, "embedded path")
    result = sha256(data).hexdigest()
    print("Binding SHA256", result)
    require(result == MODULE, "module digest")
    with out.open("xb") as stream:
        stream.write(data)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        build(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(work).resolve(),
              int(sys.argv[3]), Path(sys.argv[4]).absolute())
