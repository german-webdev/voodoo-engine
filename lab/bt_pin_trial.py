"""Interpose only scheduling barriers on a disconnected Linux transfer."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bt_worker
from bt_isolated import guard
from bt_screen import process
from bt_verify import decode, expected, require


def wait(condition):
    end = monotonic()+12
    while not condition():
        require(monotonic() < end, "staging barrier timeout")
        sleep(.02)


def worker():
    start, reply = bt_worker.Discovery.start, bt_worker.reply
    ready = Path("ready")

    def before_resume(source, *args, **kwargs):
        peer = start(source, *args, **kwargs)
        if not ready.exists():
            ready.touch(exist_ok=False)
            wait(Path("moved").exists)
        return peer

    def before_poll(**fields):
        if ready.exists() and not fields:
            wait(Path("restored").exists)
        reply(**fields)

    bt_worker.Discovery.start = before_resume
    bt_worker.reply = before_poll
    bt_worker.main()


def redirect(wd, files, mode):
    root, outside = wd/"payload", wd/"outside"
    trap = outside/"ve-set"
    trap.mkdir(parents=True)
    for name in files:
        (trap/name.decode()).write_bytes(b"sentinel")
    wait((wd/"ready").exists)
    relative = {"root": Path("."), "parent": Path("ve-set"),
                "leaf": Path("ve-set/b.bin"), "hard": Path("ve-set/b.bin")}[mode]
    target = root/relative
    held = target.with_name("original")
    target.rename(held)
    if mode == "hard":
        target.hardlink_to(outside/relative)
    else:
        target.symlink_to(outside/relative)
    (wd/"moved").touch(exist_ok=False)
    # Require the selected bytes at the original inode while the name still
    # points outside. The next owner poll runs after the transient swap.
    selected = held/Path("ve-set/b.bin").relative_to(relative)
    wait(lambda: selected.read_bytes() == files[b"b.bin"])
    target.unlink()
    held.rename(target)
    (wd/"restored").touch(exist_ok=False)


def suite(command, inputs, seed, check_subset):
    guard()
    files = expected(inputs, "ve-set")
    for kind in ("v1", "v2", "hybrid"):
        raw = (inputs/f"ve-set-{kind}-open.torrent").read_bytes()
        top = decode(raw)
        for mode in ("root", "parent", "leaf", "hard"):
            with tempfile.TemporaryDirectory() as work, ThreadPoolExecutor(1) as pool:
                wd = Path(work)
                (wd/"payload").mkdir()
                (wd/"input").write_bytes(raw)
                requested = set()

                def server(*args):
                    seed(*args, fault="", requested=requested)

                trial = [*command[:2], str(Path(__file__).resolve()), command[3]]
                moved = pool.submit(redirect, wd, files, mode)
                answer, events = process(trial, wd, top, files, True, server=server, timeout=60)
                moved.result()
                require("block" in events and answer == [
                    "admitted", sha256(raw).hexdigest(), "subset",
                    sha256(files[b"b.bin"]).hexdigest(), "staged"], "staging result")
                check_subset(top[b"info"], files, requested, False)
                require(expected(wd, "ve-set") == files, "staging bytes")
                outside = wd/"outside"
                require({p.relative_to(outside).as_posix(): p.read_bytes()
                         for p in outside.rglob("*") if p.is_file()} ==
                        {"ve-set/"+name.decode(): b"sentinel" for name in files}, "outside write")
            print("Storage lab", kind, mode, "passed", flush=True)


if __name__ == "__main__":
    worker()
