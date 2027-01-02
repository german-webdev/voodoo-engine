"""Linux staging handles for one disposable worker. Never consume resume paths."""
import os
from pathlib import Path
import stat

from bt_strict import check, component


DIRECTORY = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
DESCRIPTORS = Path("/proc/self/fd")
MAX_PINS = 512


class PinnedFiles:
    def __init__(self, root, layout, lease, *, fresh=False):
        self.handles = []
        self.edges = []
        self.paths = []
        try:
            self.prepare(root, layout, lease, fresh)
        except BaseException:
            self.close()
            raise

    def hold(self, fd):
        self.handles.append(fd)
        return fd

    def close(self):
        while self.handles:
            os.close(self.handles.pop())

    def prepare(self, root, layout, lease, fresh):
        check(root.anchor == "/" and ".." not in root.parts and
              type(lease) is list and len(lease) == 2 and
              all(type(n) is int and n >= 0 for n in lease), "storage grant")
        check(0 < len(layout.files) <= MAX_PINS, "file budget")
        prefixes = set()
        for file in layout.files:
            check(bool(file.path), "empty path")
            for name in file.path:
                component(name.encode("ascii"))
            prefixes.update(tuple(file.path[:i]) for i in range(1, len(file.path)))
            check(len(prefixes)+len(layout.files)+len(root.parts) <= MAX_PINS, "descriptor budget")

        parent = self.hold(os.open("/", DIRECTORY))
        for name in root.parts[1:]:
            fd = self.hold(os.open(name, DIRECTORY, dir_fd=parent))
            self.edges.append((parent, name, fd, None))
            parent = fd
        meta = os.fstat(parent)
        check([meta.st_dev, meta.st_ino] == lease, "lease changed")
        dirs = {(): parent}
        for path in sorted(prefixes):
            parent, name = dirs[path[:-1]], path[-1]
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            fd = self.hold(os.open(name, DIRECTORY, dir_fd=parent))
            check(os.fstat(fd).st_dev == meta.st_dev, "nested volume")
            self.edges.append((parent, name, fd, None))
            dirs[path] = fd
        for file in layout.files:
            parent, name = dirs[tuple(file.path[:-1])], file.path[-1]
            try:
                fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
                             0o600, dir_fd=parent)
            except FileExistsError:
                check(not fresh, "upload requires fresh staging")
                # Inspect without opening a device or waiting on a pipe.
                fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            info = os.fstat(self.hold(fd))
            check(stat.S_ISREG(info.st_mode) and info.st_dev == meta.st_dev and
                  info.st_nlink == 1 and info.st_size <= file.size, "invalid staged file")
            self.edges.append((parent, name, fd, file.size))
            path = DESCRIPTORS / str(fd)
            check(os.path.samestat(info, path.stat()), "descriptor alias")
            self.paths.append(path)
        self.verify()
        # With multiple files a skipped neighbour can hold bytes of a wanted v1
        # piece. Both native storage backends use an existing nonempty file
        # instead of a separate part file. A sparse byte grants no hash credit.
        if len(layout.files) > 1:
            for path, file in zip(self.paths, layout.files):
                if file.size and path.stat().st_size == 0:
                    with path.open("r+b") as output:
                        output.truncate(1)

    def verify(self):
        for parent, name, fd, limit in self.edges:
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            check(os.path.samestat(current, os.fstat(fd)), "staging name changed")
            if limit is not None:
                check(current.st_nlink == 1 and current.st_size <= limit, "staging file changed")

    def configure(self, params, indices):
        self.verify()
        # The fallback directory cannot accept a native .<hash>.parts file.
        # Only non-padding indices get paths, never names from a resume blob.
        params.save_path = str(DESCRIPTORS)
        names = {i: str(path) for i, path in zip(indices, self.paths, strict=True)}
        params.renamed_files = names
        check(params.renamed_files == names, "native mapping rejected")
        return names
