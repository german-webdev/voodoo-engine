"""Reference client for the isolated lab. No arbitrary endpoints or public bootstrap."""
import errno
import socket
from hashlib import sha1, sha256
from pathlib import Path
import sys
from urllib.parse import quote_from_bytes

from bt_verify import P, decode, reference, require
from bt_wire import (CLIENT, HOST, Micro, bencode, endpoint, fetch, frame, handshake,
                     hash_query, local, send)


def announce(port, topic):
    query = "info_hash=" + quote_from_bytes(topic, safe="")
    query += "&peer_id=" + CLIENT.decode() + "&port=19299&uploaded=0&downloaded=0"
    query += "&left=524288&compact=1&event=started"
    with local() as sock:
        sock.connect((HOST, port))
        sock.sendall(f"GET /announce?{query} HTTP/1.0\r\nHost: {HOST}:{port}\r\n\r\n".encode())
        with sock.makefile("rb") as f:
            headers, data = f.read(4096).split(b"\r\n\r\n")
    require(headers.startswith(b"HTTP/1.0 200 "), "tracker")
    return decode(data)[b"peers"]


def private(root, output, udp):
    raw = (root / "ve-set-v1-private.torrent").read_bytes()
    spans = {}
    torrent = decode(raw, spans)
    info = torrent[b"info"]
    require(info.get(b"private") == 1, "private required")
    topic = sha1(spans[b"info"]).digest()
    port = 19080 + int(udp)
    require(torrent[b"announce-list"][int(udp)] == [f"http://{HOST}:{port}/announce".encode()],
            "approved tracker")
    peer = announce(port, topic)
    _, port = endpoint(peer, 19200 + int(udp))
    with local(udp) as sock:
        if udp:
            stream = Micro(sock, port)
        else:
            sock.connect((HOST, port))
            stream = sock
        handshake(stream, topic)
        require(frame(stream, b"\5") == b"\xc0", "v1 bitfield")
        pieces = fetch(stream, [P, P])
    require(b"".join(sha1(p).digest() for p in pieces) == info[b"pieces"], "piece hashes")
    publish(output, "ve-set", ("a.bin", "b.bin", "c.bin"),
            (pieces[0][:196608], pieces[0][196608:]+pieces[1][:65536], pieces[1][65536:]))


def discovery(topic):
    with local(True) as sock:
        target = HOST, 19100
        for hop in range(3):
            tid = bytes([0, hop])
            sock.sendto(bencode({b"t": tid, b"y": b"q", b"q": b"get_peers",
                                 b"a": {b"id": CLIENT, b"info_hash": topic}}), target)
            data, source = sock.recvfrom(1024)
            msg = decode(data)
            require(source == target and msg[b"t"] == tid and msg[b"y"] == b"r", "DHT response")
            reply = msg[b"r"]
            if hop < 2:
                target = endpoint(reply[b"nodes"][20:], 19101+hop)
            else:
                return endpoint(reply[b"values"][0], 19202)


def magnet(root, output):
    raw = (root / "ve-edge-v2-open.magnet").read_bytes()
    prefix = b"magnet:?xt=urn:btmh:1220"
    require(raw.startswith(prefix) and len(raw) == len(prefix)+64, "v2-only magnet")
    digest = bytes.fromhex(raw[len(prefix):].decode())
    with local() as sock:
        sock.connect(discovery(digest[:20]))
        handshake(sock, digest[:20])
        require(frame(sock, b"\5") == b"\xf0", "v2 bitfield")
        hello = decode(frame(sock, b"\x14\0"))
        length = hello[b"metadata_size"]
        require(0 < length <= 16384, "single metadata block")
        send(sock, b"\x14\0" + bencode({b"m": {b"ut_metadata": 7}}))
        send(sock, bytes([20, hello[b"m"][b"ut_metadata"]]) + bencode({b"msg_type": 0, b"piece": 0}))
        reply = frame(sock, b"\x14\7")
        require(decode(reply[:-length]) == {b"msg_type": 1, b"piece": 0, b"total_size": length}
                and sha256(reply[-length:]).digest() == digest, "metadata identity")
        info = decode(reply[-length:])
        require(info[b"meta version"] == 2 and b"private" not in info, "public v2 only")
        tree = info[b"file tree"]
        root_hash = tree[b"tail"][b""][b"pieces root"]
        query = hash_query(root_hash)
        send(sock, b"\x15" + query)
        proof = frame(sock, b"\x16" + query)
        require(len(proof) == 96 and sha256(sha256(proof[:64]).digest()+proof[64:]).digest()
                == root_hash, "piece proof")
        short, *parts = fetch(sock, [17, P, P, 17])
    tail = b"".join(parts)
    require(reference(short)[0] == tree[b"short"][b""][b"pieces root"]
            and reference(tail)[0] == root_hash, "v2 payload")
    publish(output, "ve-edge", ("empty", "short", "tail"), (b"", short, tail))


def publish(output, name, paths, files):
    folder = output / name
    folder.mkdir()
    for path, data in zip(paths, files, strict=True):
        (folder / path).write_bytes(data)


def blocked():
    # Documentation prefix, only inside the new loopback namespace.
    for udp in (False, True):
        # A forced loopback source can fail address validation before routing
        # on Windows. Let Winsock choose the source in the NIC-free guest.
        kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        with (socket.socket(socket.AF_INET, kind) if sys.platform == "win32" else local(udp)) as sock:
            sock.settimeout(5)
            try:
                if udp:
                    sock.sendto(b"control", ("192.0.2.1", 19100))
                else:
                    sock.connect(("192.0.2.1", 19200))
            except OSError as exc:
                code = exc.winerror if sys.platform == "win32" else exc.errno
                require(code == (10051 if sys.platform == "win32" else errno.ENETUNREACH),
                        "unexpected route result")
            else:
                raise ValueError("unblocked control")


if __name__ == "__main__":
    from bt_isolated import guard
    guard()
    scenario, inputs, out = sys.argv[1:]
    if scenario == "negative":
        blocked()
    elif scenario == "public-dht":
        magnet(Path(inputs), Path(out))
    elif scenario in ("private-tcp", "private-utp"):
        private(Path(inputs), Path(out), scenario == "private-utp")
    else:
        raise ValueError("unknown scenario")
