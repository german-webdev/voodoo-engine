"""Isolated B-A peer, link model and supervisor. No arbitrary endpoints."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
from queue import Queue
from socket import IPPROTO_TCP, TCP_NODELAY
from struct import unpack
import tempfile
from time import monotonic_ns, sleep
from urllib.parse import quote_from_bytes

from bt_isolated import guard
from bt_network import observe
from bt_outage import PREFIX, connected, fixture, verify_retries
from bt_perf_watch import sample
from bt_policy import tracker
from bt_routes import Listener, bind
from bt_verify import B, P, expected, magnets, require, verify
from bt_wire import HEADER, HOST, bencode, send, take

NAME = "ve-large.bin"
TOTAL = 64 << 20
RTT = 20_000_000
NS = 1_000_000_000
# 50 Mbit/s = 160 ns per byte. Include TCP application framing.
BYTE = 160
KINDS = ("v1", "v2", "hybrid")
MODES = ("torrent", "magnet", "return")


def until(due):
    while (left := due-monotonic_ns()) > 0:
        sleep(left/NS)


class Link:
    """One bounded FIFO per TCP stream. Overlap latency for pipelined requests."""
    def __init__(self, sock, times, sent):
        self.sock, self.times, self.sent = sock, times, sent
        self.queue = Queue(512)

    def __enter__(self):
        self.sock.setsockopt(IPPROTO_TCP, TCP_NODELAY, 1)
        self.pool = ThreadPoolExecutor(1)
        self.writer = self.pool.submit(self.write)
        return self

    def __exit__(self, *_):
        try:
            self.queue.put(None, timeout=2)
            self.writer.result()
        finally:
            self.sock.close()
            self.pool.shutdown()

    def settimeout(self, value):
        self.sock.settimeout(value)

    def recv(self, size):
        return self.sock.recv(size)

    def sendall(self, data):
        if self.writer.done():
            self.writer.result()
        self.queue.put((monotonic_ns(), data), timeout=2)

    def write(self):
        previous = 0
        while (item := self.queue.get()) is not None:
            now, packet = item
            due = max(now+RTT, previous) + len(packet)*BYTE
            until(due)
            block = packet[4:5] == b"\7" and not packet.startswith(HEADER)
            if block:
                i, start = unpack("!II", packet[5:13])
                offset = i*P+start
                require(len(packet) == B+13 and i < TOTAL//P and start < P and start%B == 0
                        and offset not in self.sent, "duplicate or invalid block")
                self.times.setdefault("payload", monotonic_ns())
                if "available" in self.times:
                    self.times.setdefault("resumed", monotonic_ns())
                self.sent.add(offset)
                marker = "piece_back" if "available" in self.times else "piece"
                if marker not in self.times and all(i*P+j in self.sent for j in range(0, P, B)):
                    self.times[marker] = monotonic_ns()
            self.sock.sendall(packet)
            previous = monotonic_ns()
            if block:
                self.times["last"] = previous


class Witness(Listener):
    def __init__(self, stack, port, times, roles, events, sent=None):
        super().__init__(bind(stack, HOST, port), roles[0][1], HOST)
        self.times, self.roles, self.events, self.sent = times, roles, events, sent

    def accept(self):
        conn, peer = self.sock.accept()
        try:
            role = int("available" in self.times)
            self.roles[role][1].add(peer[1])
            require(peer[0] == HOST, "origin")
            if self.sent is None:
                self.times.setdefault("reannounce" if role else "announce", monotonic_ns())
                return conn, peer
            require(self.events and self.events[-1] == (19082, b"started", 0), "unannounced peer")
            self.times.setdefault("reconnect" if role else "connect", monotonic_ns())
            return Link(conn, self.times, self.sent), peer
        except Exception:
            conn.close()
            raise


def drop(listener, wd, done, topic, data):
    from bt_admission import frames
    from bt_wire import SEED
    listener.sock.settimeout(12)
    sock, _ = listener.accept()
    with sock:
        sock.settimeout(12)
        header = take(sock, 68)
        require(header[:20] == HEADER and header[28:48] == topic, "prefix topic")
        sock.sendall(HEADER+bytes(8)+topic+SEED)
        send(sock, b"\5"+b"\xff"*4+bytes(28))
        send(sock, b"\1")
        count = 0
        for message in frames(sock, []):
            require(message[:1] != b"\7", "unexpected upload")
            if message[:1] == b"\6":
                i, start, n = unpack("!III", message[1:])
                offset = i*P+start
                require(offset < PREFIX and n == B, "prefix")
                send(sock, b"\7"+message[1:9]+data[offset:offset+n])
                count += n
                if count == PREFIX:
                    break
        deadline = monotonic_ns()+8*NS
        while not (wd/"prefix").exists():
            require(not done.done() and monotonic_ns() < deadline, "missing prefix")
            sleep(.002)
        require(len(listener.sent)*B == PREFIX, "incomplete prefix")
        connected(sock.sock)
    start = monotonic_ns()
    listener.sock.settimeout(.05)
    retries = []
    while monotonic_ns()-start < 120*NS:
        require(not done.done(), "outage exit")
        try:
            conn, peer = listener.sock.accept()
        except TimeoutError:
            continue
        with conn:
            require(peer[0] == HOST and not (wd/"released").exists(), "unexpected retry")
            listener.roles[0][1].add(peer[1])
            retries.append((monotonic_ns()-start)/NS)
    verify_retries(retries)
    require((wd/"released").exists() and 120*NS <= monotonic_ns()-start < 121*NS, "return window")
    listener.times["available"] = monotonic_ns()
    (wd/"available").touch(exist_ok=False)


def trial(cmd, inputs, seed, kind, mode):
    guard()
    require(kind in KINDS and mode in MODES, "scenario")
    files = expected(inputs, NAME)
    data = files[NAME.encode()]
    base = inputs/f"{NAME}-{kind}-open.torrent"
    magnets(inputs, base.stem, verify(base.read_bytes(), files, NAME, kind, False))
    digest = sha256(data).digest()
    top, topic = fixture(inputs, NAME, kind, 19082)
    raw = bencode(top)
    returning, magnet = mode == "return", mode == "magnet"
    if magnet:
        raw = base.with_suffix(".magnet").read_bytes()
        raw += b"&tr="+quote_from_bytes(top[b"announce"], safe="").encode()
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(3) as pool:
        wd = Path(work)
        (wd/"input").write_bytes(raw)
        (wd/"expanded").touch()
        root = wd/"payload"
        root.mkdir()
        times, events, wire, sent = {}, [], [], set()
        done = Future()
        allowed = {("TCP", "connect", HOST, p) for p in (19082, 19203)}
        roles = [(allowed, set()) for _ in range(1+returning)]
        peer = Witness(stack, 19203, times, roles, events, sent)
        http = Witness(stack, 19082, times, roles, events)

        def transfer():
            if returning:
                drop(peer, wd, done, topic, data)
            seed(peer, done, top, files, wire, wd, None, set())

        def verify_output():
            require(list(root.iterdir()) == [root/NAME], "unexpected tree")
            received = (root/NAME).read_bytes()
            require(received == data and sha256(received).digest() == digest, "payload mismatch")

        jobs = [pool.submit(tracker, http, done, topic, 19082, 19203, events),
                pool.submit(transfer)]
        watch = pool.submit(sample, wd, done, times, len(roles), verify_output)
        times["launch"] = monotonic_ns()
        try:
            option = "--perf-return" if returning else "--perf"
            answer = observe([*cmd, option], wd, allowed, set(), 360 if returning else 180,
                             workers=len(roles), by_worker=roles)
        finally:
            done.set_result(True)
            for job in jobs:
                job.result()
            cpu, rss, handles, observations = watch.result()
        require(events == [(19082, b"started", 0), (19082, b"stopped", 0)] *
                (1+magnet+returning), "announce sequence")
        require(("metadata" in wire) == magnet and ("proof" in wire) == (magnet and kind != "v1"),
                "metadata transcript")
        require(len(sent)*B == TOTAL and times["last"]-times["payload"] >= (TOTAL-B)*BYTE,
                "transfer accounting")
        require((root/NAME).read_bytes() == data, "late change")
        return report(times, answer, returning, cpu, rss, handles, observations)


def report(times, answer, returning, cpu, rss, handles, observations):
    result = dict(cpu_us=cpu, rss=rss, handles=handles, observations=observations)
    for i in range(1+returning):
        require(answer[0] == "phase" and all(v.isdecimal() for v in answer[1:11]), "missing phase")
        start, ready, selected, grant, discovery, first, prefix, stall, end, stop = map(int, answer[1:11])
        answer = answer[11:]
        require(i == 0 or start >= 120_000_000, "epoch time")
        require(0 < ready <= selected <= grant <= discovery <= first <= end <= stop, "phase order")
        if returning and i == 0:
            require(first <= prefix and 29_000_000 <= stall-prefix < 31_000_000 and
                    60_000_000 <= end-prefix <= stop-prefix < 61_000_000, "stall and release")
            result.update(stall_us=stall-prefix, wait_us=end-prefix, drain_us=stop-end)
        else:
            require(not (prefix or stall), "unexpected stall")
        key = "return_" if i else ""
        for name, value in (("ready", ready), ("select", selected-ready), ("grant", grant-selected),
                            ("discover", discovery-grant), ("verified", first), ("end", end),
                            ("shutdown", stop)):
            result[key+name+"_us"] = value
    require(len(answer) == 4 and answer[0] == "poll", "missing poll data")
    result["polls"], result["missed"], result["late_us"] = map(int, answer[1:])
    order = ["launch", "ready", "add", "announce", "connect", "payload", "piece", "first"]
    if returning:
        order += ["available", "reannounce", "reconnect", "resumed", "piece_back", "again"]
    order += ["last", "finished", "checked"]
    stamps = [times[k] for k in order]
    require(stamps == sorted(stamps), "observer order")
    result["launch_us"] = (times["ready"]-times["launch"])//1000
    for label in order[3:]:
        result["wire_"+label+"_us"] = (times[label]-times["add"]+999)//1000
    base, event = ("available", "again") if returning else ("add", "first")
    result["first_us"] = (times[event]-times[base]+999)//1000
    require(result["first_us"] >= result[key+"verified_us"] and
            result["wire_checked_us"] <= (360 if returning else 180)*1_000_000, "trial deadline")
    return result


def schedule(batch):
    if batch == "long":
        return [("cycles", 1)]
    if batch == "probe":
        return [(mode, 0) for mode in MODES]
    if batch == "base":
        return [(mode, n) for n in range(-1, 21) for mode in MODES[:2][::1 if n%2 else -1]]
    require(batch in ("early", "late"), "unknown batch")
    first = 1 if batch == "early" else 11
    return [("return", n) for n in (-1, 0, *range(first, first+10))]


def summarize(records, mode):
    require(mode in MODES and [n for n, _ in records] == list(range(1, 21)), "incomplete series")
    values = sorted(r["first_us"] for _, r in records)
    require(all(type(v) is int and v > 0 for v in values), "invalid observation")
    limit = {"torrent": 10, "magnet": 20, "return": 15}[mode]*1_000_000
    return dict(p95_us=values[18], worst_us=values[-1], within_limit=values[18] <= limit)


def batch_run(wheel, owner, kind, batch):
    from bt_admission import seed
    from bt_generate import build, generate
    from bt_isolated import DESTINATIONS, run
    from bt_verify import inventory
    from bt_worker import linux312_pin, windows_pin
    from verify import blocks
    guard()
    plan = schedule(batch)
    require(kind in KINDS, "unknown format")
    windows = sys.platform == "win32"
    module, = (wheel.resolve()/"libtorrent").glob("*.pyd" if windows else "*.so")
    pin = windows_pin("libtorrent.pyd") if windows else linux312_pin("libtorrent.so")
    require(module.name in ("libtorrent.so", "libtorrent.pyd") and
            sha256(module.read_bytes()).hexdigest() == pin, "source build required")
    command = [str(owner.resolve()), sys.executable,
               str(Path(__file__).resolve().with_name("bt_perf_worker.py")), str(module)]
    print("B-A owner", sha256(owner.read_bytes()).hexdigest(), "module", pin, flush=True)
    with tempfile.TemporaryDirectory() as work:
        inputs = Path(work)/"inputs"
        build(inputs)
        inventory(inputs, full=False)
        for scenario in DESTINATIONS:
            run(inputs, scenario)
        generate(inputs, NAME, {NAME: b"".join(blocks(TOTAL))}, (kind,))
        for mode, index in plan:
            label = f"{kind} {batch} {mode} {index}"
            print("B-A start", label, flush=True)
            if batch == "long":
                from bt_cycles import cycles
                result = cycles(command, inputs, seed, kind)
            else:
                result = trial(command, inputs, seed, kind, mode)
            print("B-A sample", label, json.dumps(result, sort_keys=True, separators=(",", ":")),
                  flush=True)
    guard()
    print("B-A complete", kind, batch, len(plan), flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 5, "expected binding root, owner, format and batch")
    batch_run(Path(sys.argv[1]), Path(sys.argv[2]), *sys.argv[3:])
