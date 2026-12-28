"""One-shot loopback fixtures, deliberately restricted to the reference transcript."""
from hashlib import sha256
import socket
from struct import pack, unpack
from time import monotonic_ns

from bt_verify import decode, require
from verify import bencode

HOST = "127.0.0.1"
HEADER = b"\x13BitTorrent protocol"
EXT = b"\0\0\0\0\0\x10\0\0"
CLIENT = b"-VE0001-" + b"C"*12
SEED = b"-VE0001-" + b"S"*12


def compact(port):
    return socket.inet_aton(HOST) + pack("!H", port)


def endpoint(data, port):
    require(data == compact(port), "unexpected destination")
    return HOST, port


def local(udp=False, port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    sock.settimeout(5)
    if not udp and port:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, port))
    return sock


class Micro:
    """Lossless, stop-and-wait uTP subset. One stream, no retransmission or extensions."""
    def __init__(self, sock, port=None):
        self.sock = sock
        self.buffer = bytearray()
        self.delay = self.ack = 0
        if port is not None:
            sock.connect((HOST, port))
            self.tx, self.rx, self.seq = 100, 100, 1
            self.packet(4)
            self.tx += 1
            self.seq += 1
            kind, seq, ack, _ = self.receive()
            require((kind, ack) == (2, 1), "SYN acknowledgement")
            self.ack = (seq-1) % 65536
        else:
            _, peer = sock.recvfrom(1500, socket.MSG_PEEK)
            require(peer[0] == HOST, "nonlocal SYN")
            sock.connect(peer)
            self.tx = self.rx = 100
            kind, self.ack, _, _ = self.receive()
            require(kind == 4, "SYN")
            self.rx += 1
            self.seq = 200
            self.packet(2)

    def packet(self, kind, body=b""):
        stamp = (monotonic_ns()//1000) % (1 << 32)
        self.sock.send(pack("!BBHIIIHH", kind*16+1, 0, self.tx, stamp, self.delay,
                            65536, self.seq, self.ack) + body)

    def receive(self):
        raw = self.sock.recv(1500)
        tag, ext, cid, stamp, _, _, seq, ack = unpack("!BBHIIIHH", raw[:20])
        require((tag % 16, ext, cid) == (1, 0, self.rx), "uTP header")
        self.delay = (monotonic_ns()//1000 - stamp) % (1 << 32)
        return tag >> 4, seq, ack, raw[20:]

    def sendall(self, data):
        for start in range(0, len(data), 1200):
            self.packet(0, data[start:start+1200])
            kind, _, ack, _ = self.receive()
            require((kind, ack) == (2, self.seq), "uTP ACK")
            self.seq += 1

    def recv(self, size):
        if not self.buffer:
            kind, seq, _, data = self.receive()
            require(kind == 0 and seq == self.ack+1, "uTP DATA")
            self.ack = seq
            self.packet(2)
            self.buffer.extend(data)
        chunk = self.buffer[:size]
        del self.buffer[:size]
        return bytes(chunk)


def take(sock, size):
    out = bytearray()
    while len(out) < size:
        data = sock.recv(size-len(out))
        require(data, "early EOF")
        out.extend(data)
    return bytes(out)


def send(sock, data):
    sock.sendall(pack("!I", len(data)) + data)


def frame(sock, prefix):
    size, = unpack("!I", take(sock, 4))
    require(len(prefix) <= size <= 32768, "frame size")
    data = take(sock, size)
    require(data.startswith(prefix), "unexpected message")
    return data[len(prefix):]


def handshake(sock, topic, server=False):
    own, other = (SEED, CLIENT) if server else (CLIENT, SEED)
    hello = HEADER + EXT + topic
    if not server:
        sock.sendall(hello + own)
    require(take(sock, 68) == hello + other, "handshake")
    if server:
        sock.sendall(hello + own)


def hash_query(root):
    # First two piece hashes and the right sibling subtree covering positions 2 and 3.
    return root + pack("!IIII", 4, 0, 2, 2)


def hash_reply(layer):
    missing = bytes(32)
    for _ in range(4):
        missing = sha256(missing*2).digest()
    return layer[:64] + sha256(layer[64:] + missing).digest()


def seed(sock, topic, pieces, torrent=None):
    handshake(sock, topic, True)
    send(sock, b"\x05" + bytes([256 - (1 << (8-len(pieces)))]))
    if torrent is not None:
        info = bencode(torrent[b"info"])
        send(sock, b"\x14\0" + bencode({b"m": {b"ut_metadata": 1}, b"metadata_size": len(info)}))
        client = decode(frame(sock, b"\x14\0"))
        request = decode(frame(sock, b"\x14\1"))
        require(request == {b"msg_type": 0, b"piece": 0}, "metadata request")
        send(sock, bytes([20, client[b"m"][b"ut_metadata"]]) +
             bencode({b"msg_type": 1, b"piece": 0, b"total_size": len(info)}) + info)
        (root, layer), = torrent[b"piece layers"].items()
        query = frame(sock, b"\x15")
        require(query == hash_query(root), "hash request")
        send(sock, b"\x16" + query + hash_reply(layer))
    require(not frame(sock, b"\2"), "interest")
    send(sock, b"\1")
    for idx, piece in enumerate(pieces):
        for offset in range(0, len(piece), 16384):
            data = piece[offset:offset+16384]
            request = frame(sock, b"\6")
            require(unpack("!III", request) == (idx, offset, len(data)), "block request")
            send(sock, b"\7" + request[:8] + data)


def fetch(sock, sizes):
    send(sock, b"\2")
    require(not frame(sock, b"\1"), "unchoke")
    result = []
    for i, size in enumerate(sizes):
        piece = bytearray()
        while len(piece) < size:
            n = min(16384, size-len(piece))
            addr = pack("!II", i, len(piece))
            send(sock, b"\6" + addr + pack("!I", n))
            block = frame(sock, b"\7" + addr)
            require(len(block) == n, "block size")
            piece.extend(block)
        result.append(bytes(piece))
    return result
