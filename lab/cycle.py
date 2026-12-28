"""Black-box process tests. A fence only signals readiness. The parent kills the child."""
import argparse
import contextlib
import concurrent.futures
import pathlib
import subprocess
import tempfile
import threading
import time
from verify import check_file

POINTS = ("BeforeWrite ShortWrite AfterWrite BeforeSync AfterSync BeforeCheckpoint "
          "AfterCheckpoint BeforeIntent AfterIntent BeforeRename AfterRename "
          "BeforeDirectorySync AfterDirectorySync BeforePublished AfterPublished").split()


def call(exe, root, command, kind, point="-"):
    with subprocess.Popen([exe, root, command, kind, point], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as proc:
        timer = threading.Timer(45, proc.kill)
        timer.start()
        output = []
        try:
            for line in proc.stdout:
                if line.strip() == "FENCE " + point:
                    proc.kill()
                    proc.wait()
                    if proc.returncode == 0:
                        raise ValueError("unsuccessful kill")
                    return output
                output.append(line.strip())
            if proc.wait() or point != "-":
                raise RuntimeError((command, kind, point, output, proc.stderr.read()))
            return output
        finally:
            timer.cancel()


def verify_payload(path, kind, size):
    if kind != "tree":
        check_file(path, size)
        return
    if {p.name for p in path.iterdir()} != {"a.bin", "b.bin", "c.bin"}:
        raise ValueError("partial or extra files")
    for name, pos, n in [("a.bin", 0, 196608), ("b.bin", 196608, 131072), ("c.bin", 327680, 196608)]:
        check_file(path / name, n, pos)


@contextlib.contextmanager
def temporary_root():
    directory = tempfile.TemporaryDirectory()
    try:
        yield directory.name
    finally:
        # Windows can retain a just-closed file briefly. Retry only teardown
        # of this private fixture. All engine and oracle failures propagate.
        for retry in range(6):
            try:
                directory.cleanup()
                break
            except OSError as error:
                if getattr(error, "winerror", None) not in (32, 145) or retry == 5:
                    raise
                time.sleep(0.02 * (2 ** retry))


def one(exe, kind, point):
    size, pause = {"file": (25165824, 5242880), "tree": (524288, 262144), "small": (4097, 0)}[kind]
    tree = kind == "tree"
    with temporary_root() as work:
        root = pathlib.Path(work).resolve()
        out = root / "out-0"
        old = out / ("ve-set" if tree else "sample.bin")
        target = out / ("ve-set (1)" if tree else "sample (1).bin")
        if point in ("AfterCommit", "AfterStageSync"):
            call(exe, root, "start", kind, point)
            pause = 0
        else:
            call(exe, root, "start", kind)
        if tree:
            old.mkdir()
            marker = old / "original"
        else:
            marker = old
        marker.write_bytes(b"untouched")
        if call(exe, root, "open", kind) != [f"STATE Paused {pause}"]:
            raise ValueError("unclean pause")
        if point not in ("-", "AfterCommit", "AfterStageSync"):
            call(exe, root, "resume", kind, point)
            call(exe, root, "open", kind, "Recovery")
            state, = call(exe, root, "open", kind)
            if point in POINTS[:6]:
                expected = pause
            elif point == "AfterCheckpoint":
                expected = min(pause + 262144, size)
            else:
                expected = size
            phase = "Completed" if POINTS.index(point) >= POINTS.index("AfterRename") else "Paused"
            if state != f"STATE {phase} {expected}":
                raise ValueError((point, state, expected))
            if target.exists():
                verify_payload(target, kind, size)
            elif not tree:
                stage, = out.glob(".ve-*/payload")
                # Only compare the committed prefix, even if a write reached disk.
                from verify import blocks
                with stage.open("rb") as f:
                    for part in blocks(expected):
                        if f.read(len(part)) != part:
                            raise ValueError("D exceeds verified data")
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            future = pool.submit(call, exe, root, "resume", kind)
            while not future.done():
                if target.exists():
                    verify_payload(target, kind, size)
                    break
                time.sleep(0.001)
            future.result()
        if call(exe, root, "open", kind) != [f"STATE Completed {size}"]:
            raise ValueError("not completed")
        call(exe, root, "resume", kind)
        verify_payload(target, kind, size)
        if marker.read_bytes() != b"untouched" or {p for p in out.iterdir() if not p.name.startswith(".ve-")} != {target, old}:
            raise ValueError("collision or duplicate")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("executable", type=pathlib.Path)
    parser.add_argument("--crash", action="store_true")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--kinds", nargs="+", default=["small", "file", "tree"])
    parser.add_argument("--points", nargs="+")
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=1)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("rounds must be positive")
    for variant in args.kinds:
        for boundary in args.points or (["-", "AfterCommit", "AfterStageSync"] + POINTS if args.crash else ["-"]):
            if variant == "small" and boundary in ("AfterCommit", "AfterStageSync"):
                continue
            with concurrent.futures.ThreadPoolExecutor(args.jobs) as workers:
                attempts = [workers.submit(one, args.executable.resolve(), variant, boundary)
                            for _ in range(args.rounds)]
                for attempt in attempts:
                    attempt.result()
            print("PASS", variant, boundary, args.rounds, flush=True)
