"""Independent witnesses for parallel public and private transfers."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha1, sha256
from pathlib import Path
from struct import unpack
import tempfile
from time import monotonic, sleep

from bt_generate import generate
from bt_isolated import guard
from bt_network import observe
from bt_policy import hello, tracker
from bt_routes import Listener, bind, node
from bt_verify import B, P, decode, require
from bt_wire import HOST, bencode, compact, send
from verify import blocks


def hold(listener, topic, data, wd):
    from bt_admission import frames
    with hello(listener, topic, True) as sock:
        send(sock, b"\5\xe0")
        send(sock, b"\x14\0"+bencode({b"m": {b"ut_pex": 7}}))
        seen, offsets = [], set()
        for packet in frames(sock, seen, reset_after="restricted"):
            if packet.startswith(b"\x14\0"):
                require(not seen and b"ut_pex" not in decode(packet[2:])[b"m"], "private PEX")
                seen.append("restricted")
                (wd/"connected").touch(exist_ok=False)
                deadline = monotonic()+15
                while not (wd/"release").exists():
                    require(monotonic() < deadline, "missing public transfer")
                    sleep(.02)
                send(sock, b"\x14\x09"+bencode({b"added": compact(19200), b"added.f": b"\2"}))
            else:
                require(not packet.startswith((b"\x14", b"\7", b"\6")), "private disclosure")
        require(seen, "missing extension handshake")
    with hello(listener, topic, True) as sock:
        send(sock, b"\5\xe0")
        send(sock, b"\1")
        for packet in frames(sock, seen):
            if packet.startswith(b"\x14\0"):
                require("reconnected" not in seen and b"ut_pex" not in decode(packet[2:])[b"m"],
                        "PEX after reconnect")
                seen.append("reconnected")
            elif packet.startswith(b"\6"):
                i, start, n = unpack("!III", packet[1:])
                offset = i*P+start
                require(seen and i < 3 and start < P and start%B == 0 and n == B and
                        offset not in offsets, "unexpected private block")
                send(sock, b"\7"+packet[1:9]+data[offset:offset+n])
                offsets.add(offset)
                seen.append("block")
            else:
                require(not packet.startswith((b"\x14", b"\7")), "private disclosure")
        require("reconnected" in seen and len(offsets)*B == len(data), "missing private data")


def concurrent(cmd, inputs, seed, kind):
    guard()
    name = "ve-policy.bin"
    data = b"".join(blocks(3*P))
    private = decode((inputs/f"{name}-{kind}-private.torrent").read_bytes())
    # Same name and length but different bytes in separate grants.
    other = data.translate(bytes(reversed(range(256))))
    with tempfile.TemporaryDirectory() as fixture:
        generate(Path(fixture), name, {name: other}, (kind,))
        public = decode((Path(fixture)/f"{name}-{kind}-open.torrent").read_bytes())
    def identity(top):
        info = bencode(top[b"info"])
        return (sha256(info) if kind == "v2" else sha1(info)).digest()[:20]
    require(identity(public) != identity(private), "identical topics")
    for top, port in ((private, 19083), (public, 19084)):
        top[b"announce"] = f"http://127.0.0.1:{port}/announce".encode()
        top[b"announce-list"] = [[top[b"announce"]], [b"http://127.0.0.1:19085/announce"]]
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(6) as pool:
        wd = Path(work)
        for key, top in (("input", private), ("second", public)):
            (wd/key).write_bytes(bencode(top))
        for sub in ("payload", "parallel"):
            (wd/sub).mkdir()
        (wd/"expanded").touch()
        done, events, timeline, calls, jobs = Future(), [], [], [], []
        restricted = {("TCP", "connect", HOST, p) for p in (19204, 19083)}
        opened = {("TCP", "connect", HOST, 19203)}
        private_ports, public_ports = set(), set()
        def listen(port):
            return Listener(bind(stack, HOST, port), public_ports if port == 19203 else private_ports, HOST)
        try:
            jobs.append(pool.submit(tracker, listen(19083), done, identity(private), 19083, 19204, calls))
            jobs.append(pool.submit(hold, listen(19204), identity(private), data, wd))
            for port in range(19100, 19103):
                opened.add(("UDP", "sendto", HOST, port))
                jobs.append(pool.submit(node, bind(stack, HOST, port, True), done, identity(public),
                                        port, timeline, b"verified"))
            jobs.append(pool.submit(seed, listen(19203), done, public, {name.encode(): other},
                                    events, wd, None, set()))
            answer = observe([*cmd, "--parallel"], wd, restricted | opened, set(), 45, workers=2,
                             by_worker=[(restricted, private_ports), (opened, public_ports)])
        finally:
            done.set_result(True)
            for job in jobs:
                job.result()
        require(answer == ["parallel", "verified"] and events.count("block")*B == len(data) and
                (wd/"payload"/name).read_bytes() == data and (wd/"parallel"/name).read_bytes() == other,
                "parallel payloads")
        require(calls == [(19083, b"started", 0), (19083, b"stopped", 0)], "private tracker")
        require(timeline == [(i, b"get_peers") for i in range(19100, 19103)]+
                [(19102, b"announce_peer")], "public discovery")
        print("Concurrent lab", kind, "passed", flush=True)


def suite(cmd, inputs, seed):
    guard()
    with tempfile.TemporaryDirectory() as work:
        wd = Path(work)
        path = wd/"input"
        raw = (inputs/"ve-set-hybrid-open.magnet").read_bytes()
        path.write_bytes(raw)
        start = monotonic()
        answer = observe([*cmd, "--silence"], wd, set(), set(), 150, workers=0)
        require(monotonic()-start >= 120 and answer == ["silent", "cancelled"] and
                list(wd.iterdir()) == [path] and path.read_bytes() == raw, "magnet silence")
        print("Consent lab 120 seconds passed", flush=True)
    for kind in ("v1", "v2", "hybrid"):
        concurrent(cmd, inputs, seed, kind)
