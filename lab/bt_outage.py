"""Long BT-08 trial with a real second transfer in the disconnected interval."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha1, sha256
from pathlib import Path
from select import select
from struct import unpack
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
    def __init__(self, stack, port, wd, roles, role, events):
        super().__init__(bind(stack, HOST, port), roles[role][1], HOST)
        self.wd, self.roles, self.role = wd, roles, role
        self.events, self.port = events, port

    def accept(self):
        conn, peer = self.sock.accept()
        try:
            require(peer[0] == HOST, "unexpected origin")
            if self.role == 1:
                require((self.wd/"released").exists() and not (self.wd/"finished").exists(),
                        "second task outside slot")
                role = 1
            elif (self.wd/"available").exists():
                role = 2
            else:
                require(not (self.wd/"released").exists(), "activity after release")
                role = 0
            if self.port in (19203, 19204):
                require(len(self.events) == 2*role+1 and self.events[-1] ==
                        (19082+int(role == 1), b"started", 0), "peer before tracker")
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


def interrupt(listener, topic, data, wd, done, served):
    from bt_admission import frames
    offsets = set()
    with hello(listener, topic, False) as sock:
        send(sock, b"\5"+b"\xff"*32)
        send(sock, b"\1")
        for message in frames(sock, []):
            require(message[:1] not in (b"\1", b"\7"), "unexpected upload")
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
    start = monotonic()
    stalled = released = None
    retries = []
    while not done.done() and monotonic()-start < 120:
        if stalled is None and (wd/"stalled").exists():
            stalled = monotonic()
            require(stalled-last_send >= 30 and stalled-start < 31, "stall timing")
        if released is None and (wd/"released").exists():
            released = monotonic()-start
            on_disk = (wd/"payload"/"ve-large.bin").read_bytes()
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
    require(60 <= released < 61, "release timing")
    require((wd/"finished").exists(), "missing second transfer")
    require(not done.done(), "premature exit")
    (wd/"available").touch(exist_ok=False)
    require(len(retries) == 4 and all(offset-.1 <= actual < offset+2 for offset, actual in
                                     zip((2, 6, 14, 30), retries)), f"retry schedule {retries}")
    return len(retries)


def trial(cmd, inputs, seed, kind):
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
        for sub in ("payload", "other"):
            (wd/sub).mkdir()
        (wd/"expanded").touch()
        roles = [({("TCP", "connect", HOST, p) for p in pair}, set())
                 for pair in ((19082, 19203), (19083, 19204), (19082, 19203))]
        allowed = set().union(*(dest for dest, _ in roles))
        done, events, jobs = Future(), [], []
        served, requested, resumed, transferred = set(), set(), [], []
        listener = Witness(stack, 19203, wd, roles, 0, events)
        def outage():
            retries = interrupt(listener, topic, large[name.encode()], wd, done, served)
            seed(listener, done, main, large, resumed, wd, "recheck", requested)
            return retries
        recovery = pool.submit(outage)
        try:
            for role, key in enumerate((topic, second)):
                port = 19082+role
                http = Witness(stack, port, wd, roles, role, events)
                jobs.append(pool.submit(tracker, http, done, key, port, 19203+role, events))
            jobs.append(pool.submit(seed, Witness(stack, 19204, wd, roles, 1, events), done,
                                    queued, small, transferred, wd, None, set()))
            answer = observe([*cmd, "--outage"], wd, allowed, set(), 200, workers=3, by_worker=roles)
        finally:
            done.set_result(True)
            for job in jobs:
                job.result()
            retries = recovery.result()
        require(events == [(port, event, 0) for port in (19082, 19083, 19082)
                           for event in (b"started", b"stopped")], "slot announce order")
        require(len(served) == PREFIX//P and requested == set(range((64 << 20)//P))-served
                and resumed.count("block")*B == (64 << 20)-PREFIX
                and transferred.count("block")*B == 3*P, "recovery requests")
        require((wd/"payload"/name).read_bytes() == large[name.encode()] and
                (wd/"other"/other).read_bytes() == small[other.encode()], "outage payloads")
        require(len(answer) == 8 and answer[0] == "outage" and all(v.isdecimal() for v in answer[1:]),
                "missing outage timings")
        stall, waiting, drain, grant, discovery, piece, total = map(int, answer[1:])
        require(29000 <= stall < 31000 and 60000 <= waiting < 61000 and
                waiting+drain < 61000 and total >= 120000, "outage thresholds")
        print("Outage lab", kind, "ms", stall, waiting, drain, grant, discovery, piece,
              total, "retries", retries, "passed", flush=True)


def suite(cmd, inputs, seed):
    for kind in ("v1", "v2", "hybrid"):
        trial(cmd, inputs, seed, kind)
