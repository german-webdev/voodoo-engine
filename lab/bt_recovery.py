"""BT-09. Corrupt an actual partial result between separately observed owner lifetimes."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
from struct import unpack
import tempfile
from time import monotonic, sleep

from bt_isolated import guard
from bt_network import observe
from bt_outage import PREFIX, fixture, serve_prefix
from bt_policy import hello, tracker
from bt_routes import Listener, bind
from bt_verify import B, P, expected, require
from bt_wire import HOST, bencode, send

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


def check_lease(root, held):
    if os.name == "nt":
        # The CRT maps both sharing conflicts and access denial to EACCES
        # without the original Win32 error. Request all three sharing modes.
        import _winapi as api
        lock = str(root/".#ve31-lock")
        try:
            handle = api.CreateFile(lock, api.GENERIC_READ, 7, 0, api.OPEN_EXISTING, 0, 0)
        except PermissionError as error:
            require(held and error.winerror == 32, "missing sharing violation")
        except FileNotFoundError:
            require(not held, "missing lease file")
        else:
            api.CloseHandle(handle)
            raise ValueError("unlocked lease file")
    else:
        import fcntl
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(not held, "missing directory lease")
        except BlockingIOError:
            require(held, "stale directory lease")
        finally:
            os.close(fd)


def stream_until_close(listener, topic, data, wd):
    from bt_admission import frames
    offsets = set()
    with hello(listener, topic, False) as sock:
        check_lease(wd/"payload", True)
        send(sock, b"\5"+b"\xff"*32)
        send(sock, b"\1")
        try:
            for message in frames(sock, []):
                require(message[:1] not in (b"\1", b"\7"), "unexpected upload")
                if message[:1] != b"\6":
                    continue
                i, start, n = unpack("!III", message[1:])
                offset = i*P+start
                require(offset not in offsets and offset < TOTAL and start < P
                        and start%B == 0 and n == B, "drain request")
                send(sock, b"\7"+message[1:9]+data[offset:offset+n])
                offsets.add(offset)
                if len(offsets) % 8 == 0:
                    sleep(.002)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # A reset is permitted only during deliberate mid-stream teardown.
            require((wd/"draining").exists(), "unexpected reset")
    require((wd/"draining").exists() and PREFIX <= len(offsets)*B < TOTAL, "inactive drain")
    return offsets


def witness(listener, topic, data, wd, done, invalid):
    sent = stream_until_close(listener, topic, data, wd)
    deadline = monotonic()+15
    while not (wd/"retired").exists():
        require(not done.done() and monotonic() < deadline, "missing drain marker")
        sleep(.005)
    root = wd/"payload"
    check_lease(root, invalid)
    pieces = set(map(int, (wd/"discarded").read_text(encoding="ascii").split()))
    path = root/"ve-large.bin"
    stamp = path.stat()
    content = path.read_bytes()
    allowed = {path}
    if os.name == "nt" and invalid:
        allowed.add(root/".#ve31-lock")
    require(0 < len(content) <= TOTAL and set(root.iterdir()) <= allowed, "drain content")
    for i in pieces:
        require(0 <= i < TOTAL//P and all(i*P+j in sent for j in range(0, P, B))
                and content[i*P:(i+1)*P] == data[i*P:(i+1)*P], "invalid piece credit")
    sleep(1)
    check_lease(root, invalid)
    require(path.read_bytes() == content and path.stat().st_mtime_ns == stamp.st_mtime_ns,
            "late write")
    (wd/"witnessed").touch(exist_ok=False)
    return len(pieces)*P, sha256(content).digest()


def drain(cmd, inputs, kind, invalid):
    guard()
    name = "ve-large.bin"
    top, topic = fixture(inputs, name, kind, 19082)
    data = expected(inputs, name)[name.encode()]
    ports, events, done = set(), [], Future()
    allowed = {("TCP", "connect", HOST, p) for p in (19082, 19203)}
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(2) as pool:
        wd = Path(work)
        (wd/"payload").mkdir()
        (wd/"input").write_bytes(bencode(top))
        if invalid:
            (wd/"invalid").touch()
        mode = "--drain-invalid" if invalid else "--drain"
        http = Listener(bind(stack, HOST, 19082), ports, HOST)
        peer = Referred(bind(stack, HOST, 19203), ports, events, True)
        announce = pool.submit(tracker, http, done, topic, 19082, 19203, events)
        check = pool.submit(witness, peer, topic, data, wd, done, invalid)
        try:
            worker = str(Path(__file__).with_name("bt_drain.py"))
            answer = observe([*cmd[:2], worker, cmd[3], mode], wd, allowed, ports,
                             by_worker=[(allowed, ports)])
        finally:
            done.set_result(True)
            announce.result()
            discarded, digest = check.result()
        require(events == [(19082, b"started", 0), (19082, b"stopped", 0)], "drain tracker")
        require(len(answer) == 2 and answer[0] == "drain" and
                PREFIX <= int(answer[1]) <= discarded < TOTAL, "missing progress without alerts")
        check_lease(wd/"payload", False)
        require(sha256((wd/"payload"/name).read_bytes()).digest() == digest, "late owner write")
    print("Drain lab", kind, "invalid" if invalid else "clean", "passed", flush=True)


def drains(cmd, inputs):
    for kind in ("v1", "v2", "hybrid"):
        for invalid in (False, True):
            drain(cmd, inputs, kind, invalid)


def suite(cmd, inputs, seed):
    for kind in ("v1", "v2", "hybrid"):
        for variant in ("missing", "build", "path", "collision"):
            trial(cmd, inputs, seed, kind, variant)
