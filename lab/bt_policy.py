"""Independent synthetic peers for upload cutoff, PEX and private tracker rotation."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from hashlib import sha1, sha256
from pathlib import Path
from struct import pack, unpack
import tempfile
from time import monotonic, sleep, time_ns
from urllib.parse import unquote_to_bytes

from bt_generate import generate
from bt_isolated import guard
from bt_network import observe
from bt_routes import Listener, bind
from bt_verify import B, P, decode, require
from bt_wire import EXT, HEADER, HOST, SEED, bencode, compact, send, take
from verify import blocks


def tracker(listener, done, topic, port, peer, events, empty=False, *, defer=0, referral=None):
    refreshes = 0
    earliest = 0
    while not done.done():
        try:
            sock, _ = listener.accept()
        except TimeoutError:
            continue
        with sock, sock.makefile("rb") as stream:
            sock.settimeout(4)
            line = stream.readline(2048)
            require(line.startswith(b"GET /announce?") and line.endswith(b" HTTP/1.0\r\n"),
                    "announce path")
            fields = dict(p.split(b"=", 1) for p in line.split(b"?")[1].split()[0].split(b"&"))
            require(unquote_to_bytes(fields[b"info_hash"]) == topic and
                    len(unquote_to_bytes(fields[b"peer_id"])) == 20, "announce identity")
            require(stream.readline(128).startswith(b"Host: ") and stream.readline(4) == b"\r\n",
                    "announce headers")
            event = fields.get(b"event", b"refresh")
            events.append((port, event, int(fields[b"uploaded"])))
            peers = compact(peer)
            if empty and event == b"started":
                peers = b""
            if port == 19080 and event == b"refresh":
                refreshes += 1
                if not empty or refreshes == 3:
                    sock.sendall(b"HTTP/1.0 503 Unavailable\r\n\r\n")
                    continue
                if refreshes == 2:
                    peers = []
            interval = 1 if port == 19080 else 60
            if defer:
                if event == b"started":
                    require(monotonic() >= earliest, "early restart")
                    refreshes = 0
                    peers, interval = b"", 1
                elif event == b"refresh":
                    require(monotonic() >= earliest, "early refresh")
                    refreshes += 1
                    if refreshes == 1:
                        peers, interval = [], defer
                    else:
                        events.append("peer supplied")
                else:
                    require(event == b"stopped", "unexpected event")
                earliest = monotonic()+(1 if event == b"stopped" else interval)
            body = bencode({b"interval": interval, b"peers": peers})
            if not defer and port == 19082 and peer == 19204 and event == b"started":
                events.append("P2 referral")
            reply = b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)+body
            if referral is not None and peers and event != b"stopped":
                referral.append(time_ns())
            sock.sendall(reply)


@contextmanager
def hello(listener, topic, extensions, *, earliest=None):
    listener.sock.settimeout(10)
    sock, _ = listener.accept()
    with sock:
        require(earliest is None or monotonic() >= earliest, "resume before pause")
        sock.settimeout(15)
        handshake = take(sock, 68)
        require(handshake[:20] == HEADER and handshake[28:48] == topic, "topic")
        sock.sendall(HEADER+(EXT if extensions else bytes(8))+topic+SEED)
        yield sock


def referral(listener, topic, private, events, trap):
    from bt_admission import frames
    with hello(listener, topic, True) as sock:
        if private:
            send(sock, b"\5\x80")
        send(sock, b"\x14\0"+bencode({b"m": {b"ut_pex": 7}}))
        seen = []
        for message in frames(sock, seen, reset_after="extensions"):
            if message.startswith(b"\x14\0"):
                require(not seen, "duplicate exchange")
                mapping = decode(message[2:])[b"m"]
                require((b"ut_pex" not in mapping) if private else mapping == {b"ut_pex": 9},
                        "PEX consent")
                seen.append("extensions")
                packet = {b"added": compact(19200 if private else 19204), b"added.f": b"\2"}
                if not private:
                    events.append("P2 referral")
                if not private or trap:
                    send(sock, b"\x14\x09"+bencode(packet))
            else:
                require(private and not message.startswith((b"\x14\7", b"\6")), "peer disclosure")
        require(seen, "no extension handshake")
        events.append("closed")


def transfer(sock, data, final, verified, *, pause=False, resumed=False):
    from bt_admission import frames
    send(sock, b"\5"+(b"\x20" if final else b"\xa0"))
    send(sock, b"\1")
    send(sock, b"\2")
    offered = unchoked = False
    began = None
    received, supplied, events = set(), set(), []

    def answer(request):
        index, start, n = unpack("!III", request[1:])
        offset = index*P+start
        require(offset not in supplied, "duplicate block")
        send(sock, b"\7"+request[1:9]+data[offset:offset+n])
        supplied.add(offset)
        events.append("block")

    for message in frames(sock, events):
        if message[:1] == b"\6":
            i, start, n = unpack("!III", message[1:])
            require(i in ((2,) if final else (0, 1)) and n == B and start < P and start%B == 0,
                    "piece reservation")
            require(i != 1 or len(received) == P//B, "unannounced piece")
            answer(message)
            if final and len(supplied) == P//B:
                deadline = monotonic()+6
                while not verified.exists():
                    require(monotonic() < deadline, "missing verification")
                    sleep(.005)
                send(sock, b"\6"+pack("!III", 0, 0, B))
        elif message == b"\1":
            require(not final, "late unchoke")
            unchoked = True
        elif message == b"\4"+bytes(4) or (resumed and message == b"\5\x80"):
            offered = True
        elif message[:1] == b"\7":
            index, start = unpack("!II", message[1:9])
            require(not final and began is not None and index == 0 and start not in received and
                    start < P and start%B == 0 and data[start:start+B] == message[9:], "upload")
            received.add(start)
            if len(received) == P//B:
                require(monotonic()-began >= 3.4, "rate exceeded")
                if pause:
                    (verified.parent/"pause-upload").touch(exist_ok=False)
                else:
                    send(sock, b"\4"+pack("!I", 1))
        if offered and unchoked and began is None:
            began = monotonic()
            for offset in range(0, P, B):
                send(sock, b"\6"+pack("!III", 0, offset, B))
    if resumed:
        require(supplied == set(range(P, 2*P, B)), "resume discarded verified piece")
    require(len(supplied) == (1 if final or pause or resumed else 2)*P//B and
            len(received) == (0 if final else P//B), f"peer transfer {final} {len(supplied)} {len(received)}")


def upload(listener, topic, data, verified, pause=False):
    earliest = None
    if pause:
        with hello(listener, topic, False) as sock:
            transfer(sock, data, False, verified, pause=True)
        earliest = monotonic()+1
    with hello(listener, topic, False, earliest=earliest) as sock:
        transfer(sock, data, False, verified, resumed=pause)
    with hello(listener, topic, False) as sock:
        transfer(sock, data, True, verified)


class SecondPeer(Listener):
    def __init__(self, sock, ports, events):
        super().__init__(sock, ports, HOST)
        self.events = events

    def accept(self):
        pair = super().accept()
        self.events.append("P2 accepted")
        return pair


def trial(cmd, inputs, seed, name, data, kind, scenario):
    guard()
    trap = scenario == "private-trap"
    private = scenario == "private-pair" or trap
    pause = scenario == "upload-pause"
    sharing = scenario == "upload" or pause
    path = name+"-"+kind+("-private" if private else "-open")+".torrent"
    top = decode((inputs/path).read_bytes())
    info = bencode(top[b"info"])
    topic = (sha256(info) if kind == "v2" else sha1(info)).digest()[:20]
    urls = [f"http://{HOST}:{p}/announce".encode() for p in
            ((19080, 19082, 19081) if private else (19082,))]
    top[b"announce-list"] = [[url] for url in urls]
    top[b"announce"] = urls[0]
    raw = bencode(top)
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(4) as pool:
        wd = Path(work)
        (wd/"input").write_bytes(raw)
        (wd/"payload").mkdir()
        done, ports, events, jobs, allowed = Future(), set(), [], [], set()

        def listen(port):
            allowed.add(("TCP", "connect", HOST, port))
            if port == 19204:
                return SecondPeer(bind(stack, HOST, port), ports, events)
            return Listener(bind(stack, HOST, port), ports, HOST)

        try:
            if private:
                jobs.append(pool.submit(tracker, listen(19080), done, topic, 19080, 19203, events, not trap))
            jobs.append(pool.submit(tracker, listen(19082), done, topic, 19082,
                                    19204 if private else 19203, events))
            if sharing:
                jobs.append(pool.submit(upload, listen(19203), topic, data, wd/"verified", pause))
            else:
                jobs.append(pool.submit(referral, listen(19203), topic, private, events, trap))
                jobs.append(pool.submit(seed, listen(19204), done, top, {name.encode(): data},
                                        [], wd, None, set()))
            answer = observe([*cmd, "--private-pair" if private else "--"+scenario], wd, allowed, ports, 30)
        finally:
            done.set_result(True)
            for job in jobs:
                job.result()
        expected = ["admitted", sha256(raw).hexdigest()]
        if pause:
            expected += ["resumed", str(P)]
        if sharing:
            expected += ["uploaded", str(2*P if pause else P)]
        require(answer == [*expected, "staged"] and (wd/"payload"/name).read_bytes() == data,
                "policy result")
        sequence = [(19082, b"started", 0), (19082, b"stopped", P if sharing else 0)]
        if pause:
            sequence += [(19082, b"started", P), (19082, b"stopped", 2*P)]
        if not sharing:
            require(events.count("P2 accepted") == events.count("P2 referral") == 1 and
                    events.index("P2 accepted") > events.index("P2 referral"), "unapproved P2")
            events.remove("P2 accepted")
            events.remove("P2 referral")
        if private:
            require(events.index("closed") < events.index(sequence[0]), "late P1 disconnect")
            if not trap:
                require(events[:4] == [(19080, b"started", 0)]+[(19080, b"refresh", 0)]*3,
                        "early private switch")
            events.remove("closed")
            expected = [b"started"]+[b"refresh"]*(1 if trap else 3)+[b"stopped"]
            sequence = [(19080, event, 0) for event in expected]+sequence
        elif not sharing:
            sequence.insert(1, "closed")
        require(events == sequence, "announce order")
        print("Policy lab", kind, scenario, "passed", flush=True)


def wait_trial(cmd, inputs, seed, name, data, kind):
    guard()
    top = decode((inputs/(name+"-"+kind+"-open.torrent")).read_bytes())
    info = bencode(top[b"info"])
    topic = (sha256(info) if kind == "v2" else sha1(info)).digest()[:20]
    url = f"http://{HOST}:19082/announce".encode()
    top[b"announce-list"] = [[url]]
    top[b"announce"] = url
    raw = bencode(top)
    pause = kind == "v2"
    delay = 31 if kind == "v1" else 1
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(2) as pool:
        wd = Path(work)
        (wd/"input").write_bytes(raw)
        (wd/"payload").mkdir()
        done, ports, events, blocks_seen = Future(), set(), [], []
        allowed = {("TCP", "connect", HOST, p) for p in (19082, 19204)}
        origin = Listener(bind(stack, HOST, 19082), ports, HOST)
        peer = SecondPeer(bind(stack, HOST, 19204), ports, events)
        jobs = [pool.submit(tracker, origin, done, topic, 19082, 19204, events, defer=delay),
                pool.submit(seed, peer, done, top, {name.encode(): data}, blocks_seen, wd, None, set())]
        try:
            answer = observe([*cmd, "--wait-pause" if pause else "--tracker"], wd, allowed, ports, 50)
        finally:
            done.set_result(True)
            for job in jobs:
                job.result()
        started, refresh, stopped = [(19082, e, 0) for e in (b"started", b"refresh", b"stopped")]
        require(events == ([started, stopped] if pause else []) +
                [started, refresh, refresh, "peer supplied", "P2 accepted", stopped], "waiting transcript")
        expected = ["admitted", sha256(raw).hexdigest()]
        if pause:
            expected.append("paused")
        if kind == "v1":
            require(len(answer) == 6 and answer[2] == "no-candidates" and
                    30000 <= int(answer[3]) < 31000, "missing or late stall")
            # This fresh fixture has no verified bytes before the first referral.
            expected += ["no-candidates", answer[3], "0"]
        require(answer == [*expected, "staged"] and "block" in blocks_seen and
                (wd/"payload"/name).read_bytes() == data, "waiting result")
        print("Tracker wait", kind, "passed", flush=True)


def suite(cmd, inputs, seed, *cases):
    guard()
    name = "ve-policy.bin"
    data = b"".join(blocks(3*P))
    kinds = ("v1", "v2", "hybrid")
    generate(inputs, name, {name: data}, kinds)
    for scenario in cases or ("upload", "upload-pause", "pex", "private-pair", "private-trap", "wait"):
        for kind in kinds:
            if scenario == "wait":
                wait_trial(cmd, inputs, seed, name, data, kind)
            else:
                trial(cmd, inputs, seed, name, data, kind, scenario)
