"""Independent loopback tracker, DHT and transfer witnesses. Isolated supervisor only."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha1, sha256
import os
from pathlib import Path
import socket
from struct import pack, unpack
import tempfile
from urllib.parse import quote_from_bytes, unquote_to_bytes

from bt_isolated import guard
from bt_network import observe
from bt_sources import tls_contexts
from bt_utp import origin, relay
from bt_verify import P, decode, expected, require
from bt_wire import HEADER, SEED, bencode, send, take


def bind(stack, host, port, udp=False):
    sock = stack.enter_context(socket.socket(socket.AF_INET6 if host == "::1" else socket.AF_INET,
                                            socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
    sock.settimeout(.1)
    if not udp:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    if not udp:
        sock.listen()
    return sock


class Listener:
    def __init__(self, sock, ports, host):
        self.sock, self.ports, self.host = sock, ports, host

    def accept(self):
        conn, peer = self.sock.accept()
        require(peer[0] == self.host, "unexpected origin")
        self.ports.add(peer[1])
        return conn, peer


def web(listener, done, host, topic, port, timeline, tls, expanded, probe=False, repair=False):
    while not done.done():
        try:
            sock, _ = listener.accept()
        except TimeoutError:
            continue
        with ExitStack() as stack:
            stack.enter_context(sock)
            sock.settimeout(4)
            if tls:
                sock = stack.enter_context(tls.wrap_socket(sock, server_side=True))
            stream = stack.enter_context(sock.makefile("rb"))
            line = stream.readline(2048)
            require(line.startswith(b"GET /announce?") and line.endswith(b" HTTP/1.0\r\n"),
                    "announce path")
            fields = dict(p.split(b"=", 1) for p in line.split(b"?")[1].split()[0].split(b"&"))
            require(unquote_to_bytes(fields[b"info_hash"]) == topic and
                    len(unquote_to_bytes(fields[b"peer_id"])) == 20, "announce identity")
            require(stream.readline(128).startswith(b"Host: ") and stream.readline(4) == b"\r\n",
                    "announce headers")
            timeline.append((port, fields[b"event"]))
            if port != 19082:
                sock.sendall(b"HTTP/1.0 503 Unavailable\r\n\r\n")
                continue
            if probe:
                with socket.create_connection((host, 19300), timeout=1) as incoming:
                    try:
                        incoming.sendall(b"\x13BitTorrent protocol"+bytes(8)+topic+b"i"*20)
                        require(not incoming.recv(1), "incoming handshake accepted")
                    except (ConnectionResetError, ConnectionAbortedError):
                        pass
                probe = False
            reply = {b"interval": 60}
            if expanded:
                reply[b"peers"] = [{b"ip": host.encode(), b"port": 19203}]
            elif host == "::1":
                reply[b"peers6"] = socket.inet_pton(socket.AF_INET6, host)+pack("!H", 19203)
            else:
                reply[b"peers"] = socket.inet_aton(host)+pack("!H", 19203)
            if repair:
                reply[b"peers"] += socket.inet_aton(host)+pack("!H", 19204)
            body = bencode(reply)
            sock.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)+body)


def udp_tracker(sock, done, host, topic, timeline):
    cookie = 0
    used = set()
    while not done.done():
        try:
            raw, address = sock.recvfrom(1024)
        except TimeoutError:
            continue
        key, op, transaction = unpack("!QII", raw[:16])
        require(transaction not in used and address[0] == host, "stale transaction")
        used.add(transaction)
        if op == 0:
            require(key == 0x41727101980 and len(raw) == 16, "connect packet")
            cookie += 1
            sock.sendto(b"short", address)
            sock.sendto(pack("!IIQ", 0, transaction ^ 1, cookie+1), address)
            sock.sendto(pack("!IIQ", 1, transaction, cookie+1), address)
            sock.sendto(pack("!IIQ", 0, transaction, cookie), address)
        else:
            require(op == 1 and key == cookie and len(raw) == 98 and raw[16:36] == topic,
                    "announce packet")
            if cookie == 1:
                sock.sendto(pack("!II", 3, transaction)+b"expired connection", address)
                timeline.append((19082, b"expired"))
                continue
            event, = unpack("!I", raw[80:84])
            timeline.append((19082, {2: b"started", 3: b"stopped"}[event]))
            peer = socket.inet_pton(sock.family, host)+pack("!H", 19203)
            sock.sendto(pack("!IIIII", 1, transaction, 60, 0, 1)+peer, address)


def node(sock, done, topic, port, timeline, token):
    while not done.done():
        try:
            data, address = sock.recvfrom(2048)
        except TimeoutError:
            continue
        q = decode(data)
        require(address[0] == "127.0.0.1" and q[b"y"] == b"q" and
                q[b"a"][b"info_hash"] == topic, "DHT identity")
        timeline.append((port, q[b"q"]))
        if token == "unavailable":
            continue
        body = {b"id": bytes([port-19099])*20}
        if q[b"q"] == b"announce_peer":
            require(port == 19102 and token == b"verified" and q[b"a"][b"token"] == token,
                    "unexpected announce")
        else:
            require(q[b"q"] == b"get_peers", "unexpected query")
            if port == 19102:
                body[b"values"] = [socket.inet_aton("127.0.0.1")+pack("!H", 19203)]
                if token is not None:
                    body[b"token"] = token
            else:
                body[b"nodes"] = bytes([port-19098])*20+socket.inet_aton("127.0.0.1")+pack("!H", port+1)
        sock.sendto(bencode({b"t": q[b"t"], b"y": b"r", b"r": body}), address)


def challenge(listener, done, top, files, events, wd, requested, seed):
    """Offer one piece, express interest, then request a verified block while choked."""
    from bt_admission import frames
    data = b"".join(files.values())
    topic = sha1(bencode(top[b"info"])).digest()
    while not done.done():
        try:
            sock, _ = listener.accept()
        except TimeoutError:
            continue
        with sock:
            sock.settimeout(8)
            hello = take(sock, 68)
            require(hello[:20] == HEADER and hello[28:48] == topic, "challenge topic")
            sock.sendall(HEADER+bytes(8)+topic+SEED)
            for msg in (b"\5\x80", b"\1", b"\2"):
                send(sock, msg)
            blocks = set()
            messages = frames(sock, events)
            for msg in messages:
                require(msg[:1] not in (b"\1", b"\7"), "unexpected upload permission")
                if msg[:1] == b"\6":
                    index, start, n = unpack("!III", msg[1:])
                    require(index == 0 and n == 16384 and start < P and start % n == 0, "challenge request")
                    requested.add(index)
                    send(sock, b"\7"+msg[1:9]+data[start:start+n])
                    blocks.add(start)
                    events.append("block")
                if msg == b"\4"+bytes(4):
                    require(len(blocks) == P//16384, "unverified challenge")
                    send(sock, b"\2")
                    send(sock, b"\6"+pack("!III", 0, 0, 16384))
                    events.append("challenge")
                    sock.settimeout(1)
                    try:
                        for extra in messages:
                            require(extra[:1] not in (b"\1", b"\7"), "payload leak")
                    except TimeoutError:
                        pass
                    break
        break
    require("challenge" in events, "absent upload challenge")
    seed(listener, done, top, files, events, wd, "", requested)


def trial(cmd, inspector, inputs, seed, check_subset, kind, scenario, host="127.0.0.1",
          private=False, magnet=False, token=b"verified", btmh=False):
    guard()
    resume = scenario == "recheck"
    fixture = "ve-large.bin" if resume else "ve-set"
    name = fixture+"-"+kind+("-private" if private else "-open")
    files = expected(inputs, fixture)
    top = decode((inputs/(name+".torrent")).read_bytes())
    info = bencode(top[b"info"])
    topic = (sha256(info) if kind == "v2" or btmh else sha1(info)).digest()[:20]
    dht = scenario == "dht"
    scheme = scenario if scenario in ("https", "udp") else "http"
    label = "[::1]" if host == "::1" else host
    url = f"{scheme}://{label}:19082/announce".encode()
    failed = [f"http://{label}:{i}/announce".encode() for i in (19080, 19081)]
    tiers = not (scenario == "fallback" or dht or private or magnet or scenario in ("utp", "mixed", "loss"))
    top[b"announce-list"] = [failed, [url]] if tiers else [[url], failed]
    top[b"announce"] = top[b"announce-list"][0][0]
    raw = bencode(top)
    digest = sha256(raw).hexdigest()
    mode = "--dht" if dht else "--tiers" if tiers else "--tracker"
    if scenario in ("utp", "mixed", "loss"):
        mode = "--utp" if scenario == "utp" else "--mixed"
    if scenario == "fallback":
        mode = "--fallback"
    if magnet:
        raw = (inputs/(name+("-btmh" if btmh else "")+".magnet")).read_bytes()
        if not dht:
            raw += b"&tr="+quote_from_bytes(url, safe="").encode()
        digest = sha256(bencode({k: v for k, v in top.items()
                                 if k in (b"info", b"piece layers")})).hexdigest()

    with tempfile.TemporaryDirectory() as work, ThreadPoolExecutor(5) as pool, ExitStack() as stack:
        wd = Path(work)
        (wd/"input").write_bytes(raw)
        output = wd/"payload"
        output.mkdir()
        if resume:
            payload = output/fixture
            payload.write_bytes(files[fixture.encode()][:8 << 20])
            stamp = payload.stat()
            with payload.open("r+b") as f:
                offset = 7*P+123
                f.seek(offset)
                changed = f.read(1)[0] ^ 1
                f.seek(offset)
                f.write(bytes([changed]))
            os.utime(payload, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            require(payload.stat().st_mtime_ns == stamp.st_mtime_ns, "timestamp changed")
        done = Future()
        ports, events, timeline, requested, jobs = set(), [], [], set(), []
        allowed = {("TCP", "connect", host, 19203)}
        def listen(port):
            return Listener(bind(stack, host, port), ports, host)

        try:
            if scenario == "fallback":
                jobs.append(pool.submit(node, bind(stack, host, 19100, True), done,
                                        topic, 19100, timeline, "unavailable"))
                allowed.add(("UDP", "sendto", host, 19100))
            if dht:
                for port in range(19100, 19103):
                    jobs.append(pool.submit(node, bind(stack, host, port, True), done,
                                            topic, port, timeline, token))
                    allowed.add(("UDP", "sendto", host, port))
            else:
                if tiers:
                    for port in (19080, 19081):
                        jobs.append(pool.submit(web, listen(port), done, host, topic, port,
                                                timeline, None, False))
                        allowed.add(("TCP", "connect", host, port))
                if scheme == "udp":
                    jobs.append(pool.submit(udp_tracker, bind(stack, host, 19082, True),
                                            done, host, topic, timeline))
                    allowed.add(("UDP", "connect", host, 19082))
                else:
                    tls = tls_contexts(inspector, wd, export=True)[0] if scheme == "https" else None
                    jobs.append(pool.submit(web, listen(19082), done, host, topic, 19082, timeline,
                                            tls, scenario == "expanded", scenario in ("utp", "mixed", "loss"),
                                            scenario == "repair"))
                    allowed.add(("TCP", "connect", host, 19082))
            if scenario in ("utp", "mixed", "loss"):
                if scenario != "mixed":
                    stack.enter_context(origin(cmd[-1], raw, inputs/"payload"))
                if scenario == "utp":
                    allowed.remove(("TCP", "connect", host, 19203))
                allowed.add(("UDP", "sendto", host, 19203))
                jobs.append(pool.submit(relay, bind(stack, host, 19203, True), done,
                                        events, wd, scenario))
            if scenario == "repair":
                allowed.add(("TCP", "connect", host, 19204))
                for port, fault in ((19203, "corrupt-peer"), (19204, "repair-peer")):
                    jobs.append(pool.submit(seed, listen(port), done, top, files, events, wd, fault, requested))
            elif scenario == "choked":
                jobs.append(pool.submit(challenge, listen(19203), done, top, files, events, wd,
                                        requested, seed))
            elif scenario != "utp":
                jobs.append(pool.submit(seed, listen(19203), done, top, files, events, wd,
                                        "recheck" if resume else "btmh" if btmh else "", requested))
            answer = observe([*cmd, mode], wd, allowed, ports)
        finally:
            done.set_result(None)
            for job in jobs:
                job.result()
        if private and magnet:
            require(answer == ["private-conflict"] and events == ["metadata"] and
                    not any(output.iterdir()), "private disclosure")
            if dht:
                require(timeline == [(i, b"get_peers") for i in range(19100, 19103)] +
                        [(19102, b"announce_peer")], "public stop")
            else:
                require(timeline == [(19082, b"started"), (19082, b"stopped")], "private stop")
            print("verified discovery", scenario, kind, "private stop", flush=True)
            return
        if scenario == "repair":
            require(events[0][0] == "corrupt" and events[1] == "duplicate" and
                    ("repair", *events[0][1:]) in events, "missing clean retry")
        if scenario == "loss":
            require("loss" in events and "block" in events and events.index("loss") <
                    events.index("block"), "mid-transfer recovery")
        subset = [] if resume else ["subset", sha256(files[b"b.bin"]).hexdigest()]
        require(answer == ["admitted", digest, *subset, "staged"], "discovery result")
        require(expected(wd, fixture) == files, "payload")
        if scenario in ("utp", "mixed", "loss"):
            require("syn" in events, "missing uTP handshake")
        if scenario == "utp":
            require("data" in events, "missing uTP data")
        else:
            require("block" in events, "missing TCP payload")
            if resume:
                require(requested == {7} | set(range((8 << 20)//P, (64 << 20)//P)), "piece reset")
            else:
                check_subset(top[b"info"], files, requested, False)
        require(("metadata" in events) == magnet, "source form")
        if dht:
            cold = [(19100, b"get_peers"), (19101, b"get_peers")]
            warm = [(19102, b"get_peers")]
            if token == b"verified":
                warm.append((19102, b"announce_peer"))
            require(timeline == (cold+warm)*(1+magnet)+warm, "DHT transcript")
        else:
            cycle = [(19082, b"started"), (19082, b"stopped")]
            if scenario == "fallback":
                cycle = [(19100, b"get_peers")]+cycle
            if tiers:
                cycle = [(19080, b"started"), (19081, b"started")]+cycle
            expected_events = cycle*(1 if resume else 2+magnet)
            if scheme == "udp":
                expected_events.insert(2 if tiers else 0, (19082, b"expired"))
            require(timeline == expected_events, "tracker transcript")
        print("verified discovery", scenario, kind, "v6" if host == "::1" else "v4", flush=True)


def suite(cmd, inspector, inputs, seed, check_subset):
    def run(*args, **kwargs):
        trial(cmd, inspector, inputs, seed, check_subset, *args, **kwargs)
    for host in ("127.0.0.1", "::1"):
        for kind, scenario in (("v1", "compact"), ("v2", "expanded"),
                               ("hybrid", "https"), ("v1", "udp")):
            run(kind, scenario, host)
    for kind in ("v1", "v2", "hybrid"):
        run(kind, "compact", private=True)
    run("hybrid", "compact", magnet=True)
    run("hybrid", "compact", magnet=True, btmh=True)
    run("hybrid", "dht", magnet=True, btmh=True)
    run("v2", "dht", magnet=True)
    run("v1", "dht", token=None)
    run("hybrid", "dht", token=1)
    run("v1", "fallback")
    run("hybrid", "dht", private=True, magnet=True)
    run("v1", "compact", private=True, magnet=True)
    run("v1", "utp")
    run("v1", "mixed")
    run("v1", "loss")
    run("v1", "repair")
    run("v1", "choked")
    from bt_generate import generate
    from verify import blocks
    kinds = ("v1", "v2", "hybrid")
    generate(inputs, "ve-large.bin", {"ve-large.bin": b"".join(blocks(64 << 20))}, kinds)
    for kind in kinds:
        run(kind, "recheck")
