"""BT-09. Corrupt an actual partial result between separately observed owner lifetimes."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import tempfile

from bt_isolated import guard
from bt_network import observe
from bt_outage import PREFIX, fixture, serve_prefix
from bt_policy import tracker
from bt_routes import Listener, bind
from bt_verify import B, P, expected, require
from bt_wire import HOST, bencode

TOTAL = 64 << 20


class Referred(Listener):
    def __init__(self, sock, ports, events, first):
        super().__init__(sock, ports, HOST)
        self.events = events
        self.required = (19082, b"started", 0) if first else "peer supplied"

    def accept(self):
        conn, peer = super().accept()
        if not self.events or self.events[-1] != self.required:
            conn.close()
            raise ValueError("contact without referral")
        return conn, peer


def phase(cmd, wd, variant, top, topic, files, seed, served, bad=None):
    guard()
    first = bad is None
    ports, events, requests, wire = set(), [], set(), []
    referral = []
    done = Future()
    allowed = {("TCP", "connect", HOST, p) for p in (19082, 19203)}
    with ExitStack() as stack, ThreadPoolExecutor(2) as pool:
        http = Listener(bind(stack, HOST, 19082), ports, HOST)
        peer = Referred(bind(stack, HOST, 19203), ports, events, first)
        # On restart, withhold the seed for the first two tracker replies.
        announce = pool.submit(tracker, http, done, topic, 19082, 19203, events,
                               defer=0 if first else 2, referral=referral)
        if first:
            transfer = pool.submit(serve_prefix, peer, topic, files[b"ve-large.bin"], wd, done, served)
            mode = "--cut-collision" if variant == "collision" else "--cut"
        else:
            transfer = pool.submit(seed, peer, done, top, files, wire, wd, "recheck", requests)
            mode = "--restore-"+("missing" if variant == "collision" else variant)
        try:
            answer = observe([*cmd, mode], wd, allowed, ports, by_worker=[(allowed, ports)],
                             not_before=(19203, referral))
        finally:
            done.set_result(True)
            announce.result()
            transfer.result()
    transcript = [(19082, b"started", 0)]
    if not first:
        transcript.extend([(19082, b"refresh", 0)]*2+["peer supplied"])
    transcript.append((19082, b"stopped", 0))
    require(events == transcript, "restart tracker transcript")
    if first:
        require(answer == ["cut", str(PREFIX)] and len(served)*P == PREFIX, "cut barrier")
    else:
        missing = (set(range(TOTAL//P))-served) | {bad}
        require(answer == ["restored", str(TOTAL), str(1 << 20), "64"]
                and requests == missing and wire.count("block")*B == len(missing)*P,
                "unexpected recovery credit")


def trial(cmd, inputs, seed, kind, variant):
    guard()
    name = "ve-large.bin"
    top, topic = fixture(inputs, name, kind, 19082)
    files = expected(inputs, name)
    data = files[name.encode()]
    served = set()
    with tempfile.TemporaryDirectory() as work:
        wd = Path(work)
        (wd/"input").write_bytes(bencode(top))
        (wd/"payload").mkdir()
        (wd/"expanded").touch()
        trap = wd/"trap"
        trap.mkdir()
        (trap/"sentinel").write_bytes(b"untouched")
        state = wd/"disposition"
        if variant == "collision":
            state.write_bytes(b"older")
        phase(cmd, wd, variant, top, topic, files, seed, served)
        require(state.read_bytes() == (b"older" if variant == "collision" else b"needs-recheck"),
                "owner checkpoint")
        if variant != "collision":
            state.unlink()
        payload = wd/"payload"/name
        partial = payload.read_bytes()
        require(all(partial[i*P:(i+1)*P] == data[i*P:(i+1)*P] for i in served),
                "partial payload")
        bad = sorted(served)[len(served)//2]
        stamp = payload.stat()
        offset = bad*P+P//2
        with payload.open("r+b") as output:
            output.seek(offset)
            output.write(bytes([data[offset] ^ 1]))
            output.flush()
            os.fsync(output.fileno())
        os.utime(payload, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        require(payload.stat().st_mtime_ns == stamp.st_mtime_ns
                and payload.read_bytes()[offset] != data[offset], "corruption setup")
        phase(cmd, wd, variant, top, topic, files, seed, served, bad)
        require(payload.read_bytes() == data and list(trap.iterdir()) == [trap/"sentinel"]
                and (trap/"sentinel").read_bytes() == b"untouched", "restart result")
        if variant == "collision":
            require(state.read_bytes() == b"older", "checkpoint replaced")
    print("Recovery lab", kind, variant, "passed", flush=True)


def suite(cmd, inputs, seed):
    for kind in ("v1", "v2", "hybrid"):
        for variant in ("missing", "build", "path", "collision"):
            trial(cmd, inputs, seed, kind, variant)
