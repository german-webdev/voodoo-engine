"""Bounded discovery for the disconnected lab. Never resolve a supplied hostname."""
from contextlib import ExitStack
from os import urandom
from pathlib import Path
import socket
import ssl
from struct import pack, unpack
from time import monotonic
from urllib.parse import quote_from_bytes, unquote_to_bytes

from bt_isolated import guard
from bt_strict import Reader, check, topics
from verify import bencode

V4 = "127.0.0.1"
V6 = "::1"
TRACKERS = {
    f"{scheme}://{label}:{port}/announce".encode(): (scheme, host, port)
    for host, label in ((V4, V4), (V6, "[::1]"))
    for scheme in ("http", "https", "udp") for port in range(19080, 19086)
}
DISCOVERED_PORTS = (19203, 19204)
NODES = (19100, 19101, 19102)


class PrivateConflict(ValueError):
    """Stop resolution immediately if public discovery found private metadata."""


def parse_magnet(uri, route):
    check(len(uri) <= 4096 and uri.startswith(b"magnet:?"), "magnet")
    exact, urls = [], []
    for part in uri[8:].split(b"&"):
        if part.startswith(b"tr="):
            url = unquote_to_bytes(part[3:])
            check(url in TRACKERS and len(urls) < 8, "tracker outside lab")
            urls.append((url,))
        else:
            exact.append(part)
    requested = topics(b"magnet:?" + b"&".join(exact))
    check(type(route) is int or (route in ("seed", "dht") and not urls), "magnet consent")
    return requested, tuple(urls)


def family(host):
    check(host in (V4, V6), "nonlocal address")
    return socket.AF_INET if host == V4 else socket.AF_INET6


def endpoint(host, port):
    check(host in (V4, V6) and type(port) is int and port in DISCOVERED_PORTS, "unapproved peer")
    return host, port


def compact(data, host):
    width = 6 if host == V4 else 18
    check(type(data) is bytes and 0 < len(data) <= width*16 and len(data) % width == 0,
          "compact peers")
    peers = []
    for start in range(0, len(data), width):
        pair = data[start:start+width]
        check(pair[:-2] == socket.inet_pton(family(host), host), "foreign peer")
        peers.append(endpoint(host, int.from_bytes(pair[-2:], "big")))
    return peers


def peer_list(reply, host):
    check(type(reply) is dict and b"failure reason" not in reply, "announce error")
    values = reply.get(b"peers6" if host == V6 and b"peers6" in reply else b"peers")
    if type(values) is not list:
        return compact(values, host)
    check(0 < len(values) <= 16, "peer count")
    for item in values:
        check(type(item) is dict and item.get(b"ip") == host.encode(), "peer address")
        endpoint(host, item.get(b"port"))
    return [(host, item[b"port"]) for item in values]


def http_announce(target, topic, client, event, left, downloaded):
    scheme, host, port = target
    label = host if host == V4 else "[::1]"
    path = ("/announce?info_hash=" + quote_from_bytes(topic, safe="") +
            "&peer_id=" + quote_from_bytes(client, safe="") +
            f"&port=19300&compact=1&uploaded=0&left={left}&downloaded={downloaded}&event={event}")
    with ExitStack() as stack:
        sock = stack.enter_context(socket.socket(family(host)))
        sock.settimeout(1.5)
        sock.connect((host, port))
        if scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cadata=Path("origin.pem").read_text(encoding="ascii"))
            sock = stack.enter_context(context.wrap_socket(sock, server_hostname=host))
        sock.sendall(f"GET {path} HTTP/1.0\r\nHost: {label}:{port}\r\n\r\n".encode())
        stream = stack.enter_context(sock.makefile("rb"))
        check(stream.readline(64) == b"HTTP/1.0 200 OK\r\n", "tracker status")
        header = stream.readline(64)
        check(header.startswith(b"Content-Length: ") and header[16:-2].isdigit()
              and header.endswith(b"\r\n") and stream.readline(4) == b"\r\n", "tracker headers")
        size = int(header[16:-2])
        check(0 < size <= 16384, "tracker size")
        body = stream.read(size+1)
        check(len(body) == size, "tracker truncation")
        reply = Reader(body).finish()
        check(type(reply) is dict and b"failure reason" not in reply, "tracker refusal")
        return peer_list(reply, host) if event == "started" else None


def udp_call(sock, connection, action, body):
    transaction = urandom(4)
    sock.send(pack("!QI", connection, action)+transaction+body)
    deadline = monotonic()+1
    for _ in range(8):
        remaining = deadline-monotonic()
        check(remaining > 0, "tracker timeout")
        sock.settimeout(remaining)
        packet = sock.recv(2049)
        if len(packet) < 8 or packet[4:8] != transaction:
            continue
        op = int.from_bytes(packet[:4], "big")
        check(op != 3, "tracker error")
        if op != action or len(packet) > 2048:
            continue
        if (op == 0 and len(packet) == 16) or (op == 1 and len(packet) >= 20):
            return packet[8:]
    raise ValueError("unmatched tracker response")


def udp_announce(target, topic, client, event, left, downloaded):
    _, host, port = target
    body = pack("!20s20sQQQII4siH", topic, client, downloaded, left, 0,
                2 if event == "started" else 3, 0, client[-4:], -1, 19300)
    with socket.socket(family(host), socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.connect((host, port))
        for attempt in range(2):
            # Never carry a cookie between events or across a failed exchange.
            cookie, = unpack("!Q", udp_call(sock, 0x41727101980, 0, b""))
            try:
                reply = udp_call(sock, cookie, 1, body)
                return compact(reply[12:], host) if event == "started" else None
            except (OSError, ValueError):
                if attempt:
                    raise


class Dht:
    """An ephemeral IPv4 lookup. Cache a validated referral only within this owner."""
    def __init__(self):
        self.node = urandom(20)
        self.last = None

    def query(self, sock, port, name, args):
        tx = urandom(4)
        sock.sendto(bencode({b"t": tx, b"y": b"q", b"q": name, b"a": {b"id": self.node, **args}}),
                    (V4, port))
        for _ in range(4):
            data, source = sock.recvfrom(2049)
            if source != (V4, port) or len(data) > 2048:
                continue
            response = Reader(data).finish()
            if type(response) is not dict or response.get(b"t") != tx:
                continue
            reply = response.get(b"r")
            check(response.get(b"y") == b"r" and type(reply) is dict and
                  type(reply.get(b"id")) is bytes and len(reply[b"id"]) == 20, "DHT reply")
            return reply
        raise ValueError("unmatched DHT reply")

    def lookup(self, topic):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(.75)
            queue = [NODES[0]]
            if type(self.last) is int and self.last in NODES:
                queue.insert(0, self.last)
            self.last = None
            seen = set()
            while queue:
                port = queue.pop(0)
                if port in seen:
                    continue
                seen.add(port)
                try:
                    reply = self.query(sock, port, b"get_peers", {b"info_hash": topic})
                except TimeoutError:
                    continue
                if b"values" in reply:
                    values = reply[b"values"]
                    check(type(values) is list and 0 < len(values) <= 16 and
                          all(type(v) is bytes and len(v) == 6 for v in values), "DHT peers")
                    peer = compact(b"".join(values), V4)[0]
                    token = reply.get(b"token")
                    if type(token) is bytes and 0 < len(token) <= 64:
                        self.query(sock, port, b"announce_peer",
                                   {b"info_hash": topic, b"port": 19300, b"token": token})
                    self.last = port
                    return peer
                nodes = reply.get(b"nodes")
                check(type(nodes) is bytes and 0 < len(nodes) <= 26*8 and len(nodes)%26 == 0,
                      "DHT referrals")
                for i in range(0, len(nodes), 26):
                    next_port = int.from_bytes(nodes[i+24:i+26], "big")
                    check(nodes[i+20:i+24] == socket.inet_aton(V4) and next_port in NODES,
                          "foreign DHT node")
                    queue.append(next_port)
        raise ValueError("no DHT peer")


class Discovery:
    def __init__(self, route, topic, tiers, total):
        self.route, self.topic, self.total = route, topic, total
        self.client = b"-VE0031-"+urandom(12)
        self.active = None
        self.candidates = []
        fallback = type(route) is dict and list(route) == ["fallback"]
        self.dht = Dht() if route == "dht" or fallback else None
        if fallback:
            route = route["fallback"]
            check(type(route) is int, "fallback index")
        urls = [url for tier in tiers for url in tier]
        self.targets = []
        if type(route) is int:
            check(0 <= route < len(urls) and urls[route] in TRACKERS, "tracker consent")
            self.targets = [TRACKERS[urls[route]]]
            check(not fallback or self.targets[0][1] == V4, "DHT fallback family")
        elif route == "tiers":
            check(0 < len(urls) <= 6 and all(url in TRACKERS for url in urls), "tiers")
            self.targets = [TRACKERS[url] for url in urls]
        else:
            check(route in ("seed", "dht"), "discovery policy")

    def announce(self, target, event, downloaded):
        send = udp_announce if target[0] == "udp" else http_announce
        return send(target, self.topic, self.client, event, max(0, self.total-downloaded), downloaded)

    def start(self, downloaded=0):
        guard()
        check(self.active is None, "unfinished announce")
        self.candidates.clear()
        if self.route == "seed":
            return V4, 19200
        if self.dht:
            try:
                return self.dht.lookup(self.topic)
            except (OSError, ValueError):
                if not self.targets:
                    raise
        for target in self.targets:
            try:
                peers = self.announce(target, "started", downloaded)
            except (OSError, ValueError):
                continue
            self.active = target
            self.candidates = list(dict.fromkeys(peers))
            return self.candidates.pop(0)
        raise ValueError("no approved tracker peer")

    def stop(self, downloaded=0):
        self.candidates.clear()
        if self.active is not None:
            self.announce(self.active, "stopped", downloaded)
            self.active = None
