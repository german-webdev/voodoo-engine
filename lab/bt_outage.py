"""Long BT-08 trial with a real second transfer in the disconnected interval."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
import errno
from hashlib import sha1, sha256
import os
from pathlib import Path
from select import select
from shutil import disk_usage
from struct import pack, unpack
import tempfile
from time import monotonic, sleep

from bt_isolated import guard
from bt_network import observe
from bt_policy import hello, tracker
from bt_routes import Listener, bind
from bt_verify import B, P, decode, expected, require
from bt_wire import HOST, bencode, send
from verify import blocks

PREFIX = 8 << 20


def fixture(inputs, name, kind, port):
    top = decode((inputs/f"{name}-{kind}-open.torrent").read_bytes())
    info = bencode(top[b"info"])
    top[b"announce"] = f"http://{HOST}:{port}/announce".encode()
    top[b"announce-list"] = [[top[b"announce"]]]
    return top, (sha256(info) if kind == "v2" else sha1(info)).digest()[:20]


class Witness(Listener):
    def __init__(self, stack, port, wd, roles, role, events, timer=None):
        super().__init__(bind(stack, HOST, port), roles[role][1], HOST)
        self.wd, self.roles, self.role = wd, roles, role
        self.events, self.port, self.timer = events, port, timer
        self.sharing = False

    def accept(self):
        conn, peer = self.sock.accept()
        try:
            require(peer[0] == HOST, "unexpected origin")
            if self.role == 1:
                require((self.wd/"released").exists() and not (self.wd/"finished").exists(),
                        "second task outside slot")
                role = 1
            elif self.timer is not None and (self.wd/"paused").exists():
                # This timestamp never crosses the supervisor boundary.
                elapsed = monotonic()-self.timer["ready"]
                # The final stopped announce follows the transfer and disk recheck.
                require(elapsed >= 0 and (self.port in self.timer or elapsed < 5),
                        "unexpected retry after release")
                self.timer.setdefault(self.port, elapsed)
                role = 2
            elif (self.wd/"resume").exists():
                role = 2
            else:
                require(not (self.wd/"paused").exists(), "activity after pause")
                role = 0
            if self.port in (19203, 19204):
                require(len(self.events) == 2*role+1 and self.events[-1] ==
                        (19082+int(role == 1), b"started", B if self.sharing and role == 2 else 0),
                        "peer before tracker")
            self.roles[role][1].add(peer[1])
            return conn, peer
        except Exception:
            conn.close()
            raise


def connected(sock):
    # Drain queued requests before looking for FIN. A reset also fails the trial.
    for _ in range(32):
        if not select([sock], [], [], 0)[0]:
            return
        require(sock.recv(65536), "peer already closed")
    raise ValueError("unbounded pending requests")


def scratch_volume(path, wd):
    # Only a newly provisioned, small, dedicated mount may be exhausted.
    require(path.is_absolute() and path.name == "ve-scratch" and path.parent.is_mount()
            and path.resolve(strict=True) == path and path.is_dir() and not any(path.iterdir())
            and path.stat().st_dev == path.parent.stat().st_dev != wd.stat().st_dev
            and path.stat().st_dev != Path(wd.anchor).stat().st_dev, "scratch isolation")
    capacity = disk_usage(path)
    require(96 << 20 <= capacity.free <= capacity.total <= 160 << 20, "scratch capacity")


def fill(stream):
    remaining = 160 << 20
    for size in (1 << 20, 4096):
        block = b"x"*size
        while True:
            require(remaining >= size, "scratch write limit")
            try:
                # A partially successful write can precede ENOSPC.
                n = stream.write(block)
                require(0 < n <= size, "invalid scratch write")
                remaining -= n
            except OSError as error:
                if error.errno != errno.ENOSPC:
                    raise
                break


def exhaust(filler, wd):
    guard()
    usage = disk_usage(filler.parent)
    require(usage.total <= 160 << 20 and filler.parent.stat().st_dev != wd.stat().st_dev
            and usage.free >= 8 << 20, "scratch volume changed")
    with filler.open("xb", buffering=0) as stream:
        fill(stream)
        os.fsync(stream.fileno())
    require(disk_usage(filler.parent).free < B, "disk pressure not reached")


def exchange_block(sock, data, events, messages, *, resumed):
    """Require one upload before advertising any further pieces."""
    offsets = set()
    offered = unchoked = requested = False
    # The returning peer has none of the first 32 verified pieces.
    send(sock, b"\5"+(bytes(32) if resumed else b"\x80"+bytes(31)))
    send(sock, b"\1")
    send(sock, b"\2")
    for msg in messages:
        if msg[:1] == b"\6":
            i, start, n = unpack("!III", msg[1:])
            require(not resumed and i == 0 and start < P and start%B == 0 and n == B
                    and start not in offsets, "unexpected initial block")
            offsets.add(start)
            send(sock, b"\7"+msg[1:9]+data[start:start+n])
            events.append("block")
        elif msg == b"\1":
            unchoked = True
        elif msg == b"\4"+bytes(4) or (resumed and msg == b"\5"+b"\xff"*4+bytes(28)):
            offered = True
        elif msg[:1] == b"\7":
            require(requested and msg == b"\7"+bytes(8)+data[:B] and
                    len(offsets) == (0 if resumed else P//B), "unverified upload")
            return
        if offered and unchoked and not requested:
            send(sock, b"\6"+pack("!III", 0, 0, B))
            requested = True
    raise ValueError("missing upload")


def share_return(listener, topic, data, wd, events, requested):
    from bt_admission import frames
    sent = set()
    for final in (False, True):
        with hello(listener, topic, False) as sock:
            messages = frames(sock, events)
            if final:
                send(sock, b"\5"+bytes(31)+b"\1")
                send(sock, b"\1")
                send(sock, b"\2")
            else:
                exchange_block(sock, data, events, messages, resumed=True)
                for i in range(PREFIX//P, 256):
                    send(sock, b"\4"+pack("!I", i))
            challenged = False
            for msg in messages:
                require(msg[:1] != b"\7" and (not final or msg != b"\1"), "late upload")
                if not final and msg[:1] == b"\4":
                    require(unpack("!I", msg[1:])[0] < PREFIX//P, "redundant availability")
                if msg[:1] != b"\6":
                    continue
                i, start, n = unpack("!III", msg[1:])
                offset = i*P+start
                require(PREFIX//P <= i < 256 and (i == 255) == final and n == B and start < P
                        and start%B == 0 and offset not in sent, "reservation or duplicate")
                sent.add(offset)
                requested.add(i)
                send(sock, b"\7"+msg[1:9]+data[offset:offset+n])
                events.append("block")
                if final and len(sent)*B == len(data)-PREFIX:
                    deadline = monotonic()+6
                    while not (wd/"verified").exists():
                        require(monotonic() < deadline, "missing final verification")
                        sleep(.005)
                    send(sock, b"\6"+pack("!III", 0, 0, B))
                    challenged = True
            require(challenged == final and len(sent)*B == len(data)-PREFIX-(0 if final else P),
                    "missing cutoff")


def serve_prefix(listener, topic, data, wd, done, served, *, sharing=False):
    from bt_admission import frames
    offsets = set()
    with hello(listener, topic, False) as sock:
        events = []
        messages = frames(sock, events)
        if sharing:
            exchange_block(sock, data, events, messages, resumed=False)
            offsets.update(range(0, P, B))
            served.add(0)
            for i in range(1, PREFIX//P):
                send(sock, b"\4"+pack("!I", i))
        else:
            send(sock, b"\5"+b"\xff"*32)
            send(sock, b"\1")
        for message in messages:
            require(message[:1] != b"\7" and (sharing or message != b"\1"), "unexpected upload")
            if message[:1] != b"\6":
                continue
            index, start, n = unpack("!III", message[1:])
            offset = index*P+start
            require(offset not in offsets and offset < len(data) and start < P and start%B == 0
                    and n == B, "piece request")
            # Let the native picker choose any 32 pieces. Withhold later requests.
            if index not in served and len(served) == PREFIX//P:
                continue
            served.add(index)
            last_send = monotonic()
            send(sock, b"\7"+message[1:9]+data[offset:offset+n])
            offsets.add(offset)
            if len(offsets)*B == PREFIX:
                break
        require(len(offsets)*B == PREFIX, "incomplete prefix")
        deadline = monotonic()+6
        while not (wd/"prefix").exists():
            require(not done.done() and monotonic() < deadline, "missing prefix confirmation")
            sleep(.005)
        connected(sock)
    (wd/"confirmed").touch(exist_ok=False)
    return last_send


def interrupt(listener, topic, data, wd, done, served, case, payload):
    last_send = serve_prefix(listener, topic, data, wd, done, served, sharing=listener.sharing)
    start = monotonic()
    if case == "Timer":
        listener.timer["ready"] = start+120
    stalled = released = imposed = None
    filler = payload.parent/"filler"
    retries = []
    while not done.done() and monotonic()-start < 120:
        if stalled is None and (wd/"stalled").exists():
            stalled = monotonic()
            require(stalled-last_send >= 30 and stalled-start < 31, "stall timing")
        if case in ("Pause", "Disk") and imposed is None and monotonic()-start >= 40:
            require(stalled is not None and not (wd/"paused").exists(), "premature pause")
            imposed = monotonic()
            if case == "Disk":
                exhaust(filler, wd)
            else:
                (wd/"pause").touch(exist_ok=False)
        if released is None and (wd/"released").exists():
            released = monotonic()-start
            require((wd/"paused").exists(), "missing pause barrier")
            on_disk = (payload/"ve-large.bin").read_bytes()
            require(all(on_disk[i*P:(i+1)*P] == data[i*P:(i+1)*P] for i in served),
                    "lost verified pieces")
        listener.sock.settimeout(.05)
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            continue
        conn.close()
        retries.append(monotonic()-start)
    require(stalled is not None and released is not None, "missing release")
    if case in ("Outage", "Timer", "Share"):
        require(60 <= released < 61, "release timing")
    else:
        require(imposed is not None and 40 <= released < 43, "intervention timing")
    require((wd/"finished").exists(), "missing second transfer")
    require(not done.done(), "premature exit")
    if case in ("Pause", "Disk"):
        (wd/"available").touch(exist_ok=False)
        # Keep the seed available across the paused interval. Do not infer
        # resumption from a timeout or from seeing an approved referral.
        require(not select([listener.sock], [], [], 2)[0] and not done.done(), "early resume")
        if case == "Disk":
            require(disk_usage(payload).free < B, "pressure lost")
            filler.unlink()
            require(disk_usage(payload).free >= 64 << 20, "credit not restored")
    if case != "Timer":
        (wd/"resume").touch(exist_ok=False)
    if case in ("Outage", "Share"):
        (wd/"available").touch(exist_ok=False)
    return verify_retries(retries)


def verify_retries(retries):
    require(len(retries) == 4 and all(offset-.1 <= actual < offset+2 for offset, actual in
                                     zip((2, 6, 14, 30), retries)), f"retry schedule {retries}")
    for delay, before, actual in zip((2, 4, 8, 16), [0, *retries[:-1]], retries):
        require(actual-before >= delay-.1, "short retry interval")
    return len(retries)


def trial(cmd, inputs, seed, kind, case="Outage"):
    require(case in ("Outage", "Pause", "Disk", "Timer", "Share"), "unknown outage case")
    guard()
    name, other = "ve-large.bin", "ve-policy.bin"
    large = expected(inputs, name)
    small = {other.encode(): b"".join(blocks(3*P))}
    main, topic = fixture(inputs, name, kind, 19082)
    queued, second = fixture(inputs, other, kind, 19083)
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(4) as pool:
        wd = Path(work)
        for key, top in (("input", main), ("second", queued)):
            (wd/key).write_bytes(bencode(top))
        root, options = wd, ["--outage"]
        timer = None
        if case == "Timer":
            timer = {}
            options = ["--outage-timer"]
            cmd = [*cmd[:2], str(Path(__file__).with_name("bt_retry_gap.py")), cmd[3]]
        elif case == "Disk":
            volume = Path(os.environ["VE_BT_SCRATCH"])
            scratch_volume(volume, wd)
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=volume)))
            options = ["--outage-disk", str(root/"payload")]
        elif case == "Share":
            options = ["--outage-share"]
        elif case == "Pause":
            options = ["--outage-pause"]
        (root/"payload").mkdir()
        (wd/"other").mkdir()
        (wd/"expanded").touch()
        roles = [({("TCP", "connect", HOST, p) for p in pair}, set())
                 for pair in ((19082, 19203), (19083, 19204), (19082, 19203))]
        allowed = set().union(*(dest for dest, _ in roles))
        done, events, jobs = Future(), [], []
        served, requested, resumed, transferred = set(), set(), [], []
        listener = Witness(stack, 19203, wd, roles, 0, events, timer)
        listener.sharing = case in ("Share", "Disk")

        def outage():
            retries = interrupt(listener, topic, large[name.encode()], wd, done, served, case, root/"payload")
            if listener.sharing:
                share_return(listener, topic, large[name.encode()], wd, resumed, requested)
            else:
                seed(listener, done, main, large, resumed, wd, "recheck", requested)
            return retries
        recovery = pool.submit(outage)
        try:
            for role, key in enumerate((topic, second)):
                port = 19082+role
                http = Witness(stack, port, wd, roles, role, events, timer)
                jobs.append(pool.submit(tracker, http, done, key, port, 19203+role, events))
            jobs.append(pool.submit(seed, Witness(stack, 19204, wd, roles, 1, events), done,
                                    queued, small, transferred, wd, None, set()))
            answer = observe([*cmd, *options], wd, allowed, set(), 200, workers=3, by_worker=roles)
        finally:
            done.set_result(True)
            for job in jobs:
                job.result()
            retries = recovery.result()
        sent = B if listener.sharing else 0
        require(events == [(19082, b"started", 0), (19082, b"stopped", sent),
                           (19083, b"started", 0), (19083, b"stopped", 0),
                           (19082, b"started", sent), (19082, b"stopped", 2*sent)], "slot announce order")
        require(len(served) == PREFIX//P and requested == set(range((64 << 20)//P))-served
                and resumed.count("block")*B == (64 << 20)-PREFIX
                and transferred.count("block")*B == 3*P, "recovery requests")
        require((root/"payload"/name).read_bytes() == large[name.encode()] and
                (wd/"other"/other).read_bytes() == small[other.encode()], "outage payloads")
        require(len(answer) == 8 and answer[0] == "outage" and all(v.isdecimal() for v in answer[1:]),
                "missing outage timings")
        stall, waiting, drain, grant, discovery, piece, total = map(int, answer[1:])
        if timer is not None:
            gap = int((wd/"retry-gap").read_text(encoding="ascii"))
            require(gap >= 2_500_000_000, "missing delayed eviction")
            require(not (wd/"available").exists() and not (wd/"resume").exists()
                    and timer[19082] <= timer[19203], "timer received a wakeup")
            print("Timer return", kind, "ms", int(timer[19082]*1000), int(timer[19203]*1000), flush=True)
        automatic = case in ("Outage", "Timer", "Share")
        lower, upper = (60000, 61000) if automatic else (40000, 43000)
        require(29000 <= stall < 31000 and lower <= waiting <= waiting+drain < upper
                and total >= (120000 if automatic else 122000), "outage thresholds")
        print(case, "lab", kind, "ms", stall, waiting, drain, grant, discovery, piece,
              total, "retries", retries, "passed", flush=True)


def suite(cmd, inputs, seed):
    for kind in ("v1", "v2", "hybrid"):
        if os.environ.get("VE_BT_SCRATCH"):
            trial(cmd, inputs, seed, kind, "Disk")
        trial(cmd, inputs, seed, kind)
        trial(cmd, inputs, seed, kind, "Pause")
        trial(cmd, inputs, seed, kind, "Timer")
        trial(cmd, inputs, seed, kind, "Share")
