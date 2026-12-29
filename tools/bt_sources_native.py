"""Validate and stage pinned source archives in a fresh private build tree."""
from hashlib import sha256
import tarfile


def checksum(stream):
    digest = sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return checksum(stream)


def unpack(archive, expected, prefix, destination, boost=False):
    # The caller owns a fresh private build tree. Never extract links or modes.
    destination.mkdir(parents=True, exist_ok=True)
    require(not any(destination.iterdir()), "nonempty source directory")
    total = 0
    with archive.open("rb") as stream:
        require(checksum(stream) == expected, "source digest")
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


def sources(archives, root):
    unpack(archives/"libtorrent.tar.gz",
           "8be5ddd1c442a9e6658084fdd8dc8133a87a102d47e408a02200b2db7a88aa2c",
           "libtorrent-87b77c039e98200e0e7625ddc5bdc55b44c7f2c1", root/"lt")
    unpack(archives/"try_signal.tar.gz",
           "6f111b0d77429a8051be4faed06cf23fb03cf6ee233967c84fdd9d8d3b42ba8e",
           "try_signal-105cce59972f925a33aa6b1c3109e4cd3caf583d", root/"lt/deps/try_signal")
    unpack(archives/"boost.tar.bz2",
           "af57be25cb4c4f4b413ed692fe378affb4352ea50fbe294a11ef548f4d527d89",
           "boost_1_87_0", root/"boost", boost=True)
