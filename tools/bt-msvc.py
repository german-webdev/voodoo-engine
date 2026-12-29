"""Build the pinned lab-only Windows extension from local archives. No install step."""
from hashlib import file_digest, sha256
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tarfile


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def unpack(archive, expected, prefix, destination, boost=False):
    # The caller owns a fresh private build tree. Never extract links or modes.
    destination.mkdir(parents=True, exist_ok=True)
    require(not any(destination.iterdir()), "nonempty source directory")
    total = 0
    with archive.open("rb") as stream:
        require(file_digest(stream, "sha256").hexdigest() == expected, "source digest")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r|*") as data:
            for record in data:
                if record.isdir():
                    continue
                require(record.isreg() and record.name.startswith(prefix+"/"), "source type")
                name = record.name[len(prefix)+1:]
                require(":" not in name and "\\" not in name and
                        not any(p in ("", ".", "..") for p in name.split("/")), "source path")
                if boost and not name.startswith(("boost/", "libs/python/src/",
                                                  "libs/python/build/", "LICENSE_1_0.txt")):
                    continue
                path = destination/name
                total += record.size
                require(total <= 400 << 20 and path.resolve().is_relative_to(destination),
                        "source bounds")
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as out:
                    out.write(data.extractfile(record).read())


def build(archives, cmake, root):
    require(sys.platform == "win32" and sys.version_info[:3] == (3, 13, 11)
            and sys.maxsize == (1 << 63)-1, "CPython 3.13.11 x64 required")
    require(cmake.is_file() and cmake.name.lower() == "cmake.exe", "CMake executable")
    require(subprocess.check_output([cmake, "--version"], text=True).splitlines()[0] ==
            "cmake version 3.20.21032501-MSVC_2", "CMake version")
    headers = Path(sysconfig.get_path("include"))
    inventory = b"".join(p.relative_to(headers).as_posix().encode()+b"\x00"+
                         sha256(p.read_bytes()).digest()
                         for p in sorted(headers.rglob("*.h"), key=Path.as_posix))
    require(sha256(inventory).hexdigest() ==
            "8093294e46d7e324b666def1c490df925ba4e83e8cd421e4dc3bc8a41d44d5e6", "headers")
    require(digest(Path(sys.base_prefix)/"libs/python313.lib") ==
            "31a751e30826f9ef697b3ea8017206a113deb21b49ac8d29f49f06a89f2901e6", "import library")
    require(not any(c.isspace() or c in '="' for c in str(root)), "unsupported build path")
    root.mkdir()
    unpack(archives/"libtorrent.tar.gz",
           "8be5ddd1c442a9e6658084fdd8dc8133a87a102d47e408a02200b2db7a88aa2c",
           "libtorrent-87b77c039e98200e0e7625ddc5bdc55b44c7f2c1", root/"lt")
    unpack(archives/"try_signal.tar.gz",
           "6f111b0d77429a8051be4faed06cf23fb03cf6ee233967c84fdd9d8d3b42ba8e",
           "try_signal-105cce59972f925a33aa6b1c3109e4cd3caf583d", root/"lt/deps/try_signal")
    unpack(archives/"boost.tar.bz2",
           "af57be25cb4c4f4b413ed692fe378affb4352ea50fbe294a11ef548f4d527d89",
           "boost_1_87_0", root/"boost", boost=True)
    (root/"bpl").mkdir()
    (root/"bpl/CMakeLists.txt").write_text("""cmake_minimum_required(VERSION 3.20)
project(ve31Python LANGUAGES CXX)
find_package(Python3 3.13 EXACT REQUIRED COMPONENTS Interpreter Development)
set(b "${CMAKE_CURRENT_SOURCE_DIR}/../boost")
file(GLOB sources CONFIGURE_DEPENDS "${b}/libs/python/src/*.cpp" "${b}/libs/python/src/converter/*.cpp" "${b}/libs/python/src/object/*.cpp")
list(LENGTH sources n)
if(NOT n EQUAL 27)
    message(FATAL_ERROR "Unexpected Boost.Python source count ${n}")
endif()
add_library(boost_python313 STATIC ${sources})
target_include_directories(boost_python313 PRIVATE "${b}" ${Python3_INCLUDE_DIRS})
target_compile_features(boost_python313 PRIVATE cxx_std_17)
target_compile_definitions(boost_python313 PRIVATE BOOST_PYTHON_STATIC_LIB BOOST_PYTHON_SOURCE BOOST_ALL_NO_LIB WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
target_compile_options(boost_python313 PRIVATE /bigobj /Brepro /utf-8 /MP2)
set_target_properties(boost_python313 PROPERTIES STATIC_LIBRARY_OPTIONS "/Brepro")
""", encoding="ascii")
    env = dict(os.environ, PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
    for key in ("CL", "_CL_", "LINK", "_LINK_", "CMAKE_TOOLCHAIN_FILE", "PYTHONPATH", "PYTHONHOME"):
        env.pop(key, None)

    # Normalize internal names as well as linker timestamps. Keep the
    # native path in CL so CMake does not reinterpret backslash escapes.
    env["CL"] = f"/experimental:deterministic /pathmap:{root}=C:\\ve-source"

    def compile_target(source, out, target, *options):
        dest = root/out
        subprocess.run([cmake, "-S", root/source, "-B", dest, "-G", "Visual Studio 16 2019",
                        "-A", "x64", "-T", "host=x64", "-DCMAKE_SYSTEM_VERSION=10.0.19041.0",
                        "-DPython3_EXECUTABLE="+sys.executable, "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF",
                        "-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF", *options], env=env, check=True)
        compiler, = dest.glob("CMakeFiles/*/CMakeCXXCompiler.cmake")
        require('set(CMAKE_CXX_COMPILER_VERSION "19.29.30159.0")' in compiler.read_text(),
                "MSVC version")
        subprocess.run([cmake, "--build", dest, "--config", "Release", "--parallel", "1",
                        "--target", target], env=env, check=True)

    compile_target("bpl", "bp", "boost_python313")
    library = root/"bp/Release/boost_python313.lib"
    flags = ("/DWIN32 /D_WINDOWS /EHsc /MP2 /Brepro /utf-8 /DBOOST_ALL_NO_LIB "
             "/DBOOST_PYTHON_STATIC_LIB /DBOOST_DISABLE_CURRENT_LOCATION "
             "/DBOOST_ASIO_DISABLE_SOURCE_LOCATION /DBOOST_ASIO_DISABLE_BOOST_SOURCE_LOCATION")
    compile_target("lt", "binding", "python-libtorrent",
                   "-DBUILD_SHARED_LIBS=OFF", "-Dstatic_runtime=OFF", "-Dpython-bindings=ON",
                   "-Dpython-egg-info=OFF", "-Dwebtorrent=OFF", "-Ddeprecated-functions=ON",
                   "-Dbuild_tests=OFF", "-Dbuild_tools=OFF", "-Dbuild_examples=OFF",
                   "-DCMAKE_DISABLE_FIND_PACKAGE_OpenSSL=ON", "-DCMAKE_DISABLE_FIND_PACKAGE_GnuTLS=ON",
                   "-DCMAKE_DISABLE_FIND_PACKAGE_LibGcrypt=ON", "-DBoost_NO_BOOST_CMAKE=ON",
                   "-DBoost_NO_SYSTEM_PATHS=ON", f"-DBoost_INCLUDE_DIR={root}/boost",
                   f"-DBoost_PYTHON313_LIBRARY_RELEASE={library}",
                   f"-DBoost_PYTHON313_LIBRARY_DEBUG={library}", "-DCMAKE_CXX_FLAGS="+flags,
                   "-DCMAKE_MODULE_LINKER_FLAGS=/Brepro /INCREMENTAL:NO", "-DCMAKE_STATIC_LINKER_FLAGS=/Brepro")
    module = root/"binding/bindings/python/Release/libtorrent.cp313-win_amd64.pyd"
    result = digest(module)
    print("Binding SHA256", result)
    require(result == "41af8a1b7ae612d1ba04fd3ac8be57371e9f68e996d9991a41792e235ee10faf", "binding digest")


if __name__ == "__main__":
    build(*(Path(arg).resolve() for arg in sys.argv[1:]))
