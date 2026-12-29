"""Metadata-only resolver for the isolated, explicitly approved TCP seed."""
import socket
from struct import pack, unpack
from time import monotonic

from dataclasses import replace
from bt_discovery import Discovery, PrivateConflict, family, parse_magnet
from bt_isolated import guard
from bt_strict import BLOCK, LIMITS, Reader, blank, check, inspect, match_info, verify_layer
from bt_wire import HEADER, send
from verify import bencode

PEER = ("127.0.0.1", 19200)


def collect(size, request, receive):
    # Keep a bounded request window. Only exact duplicates of accepted
    # blocks may repeat and neither duplicates nor retries extend the deadline.
    parts = bytearray(size)
    count = (size + BLOCK - 1) // BLOCK
    complete = bytearray(count)
    duplicates = 8
    for first in range(0, count, 8):
        end = min(first + 8, count)
        for i in range(first, end):
            request(i)
        remaining = end - first
        while remaining:
            reader = Reader(receive())
            header = reader.read()
            check(type(header) is dict, "metadata header")
            i = header.get(b"piece")
            check(type(i) is int and 0 <= i < end and
                  header == {b"msg_type": 1, b"piece": i, b"total_size": size},
                  "metadata reply")
            part = reader.raw[reader.pos:]
            start = i * BLOCK
            stop = min(start + BLOCK, size)
            check(len(part) == stop-start, "metadata block length")
            if complete[i]:
                check(duplicates > 0 and parts[start:stop] == part, "metadata duplicate")
                duplicates -= 1
                continue
            parts[start:stop] = part
            complete[i] = 1
            remaining -= 1
    return bytes(parts)


def exchange(sock, requested, deadline, cancelled, limits=LIMITS):
    def receive(size):
        data = bytearray()
        while len(data) < size:
            if cancelled():
                raise InterruptedError
            remaining = deadline - monotonic()
            check(remaining > 0, "metadata timeout")
            sock.settimeout(min(.2, remaining))
            try:
                chunk = sock.recv(size-len(data))
            except TimeoutError:
                continue
            check(chunk, "peer closed")
            data.extend(chunk)
        return bytes(data)

    def message(prefix):
        for _ in range(8):
            size, = unpack("!I", receive(4))
            check(0 < size <= 32768, "frame size")
            frame = receive(size)
            if frame.startswith(prefix):
                return frame[len(prefix):]
            check(frame[:1] == b"\x05" or frame == b"\1", "unexpected peer message")
        raise ValueError("too many frames")

    topic = (requested.get(b"btih") or requested[b"btmh"])[:20]
    sock.sendall(HEADER + b"\0\0\0\0\0\x10\0\0" + topic + b"-VE0031-" + b"M"*12)
    hello = receive(68)
    check(hello[:20] == HEADER and hello[25] & 16 and hello[28:48] == topic, "handshake")
    send(sock, b"\x14\0" + bencode({b"m": {b"ut_metadata": 7}}))
    ext = Reader(message(b"\x14\0")).finish()
    check(type(ext) is dict and type(ext.get(b"m")) is dict, "extensions")
    channel = ext[b"m"].get(b"ut_metadata")
    size = ext.get(b"metadata_size")
    check(type(channel) is int and 0 < channel < 256 and type(size) is int
          and 0 < size <= limits.metadata_bytes, "metadata offer")
    info = collect(size, lambda i: send(sock, bytes([20, channel]) + bencode(
        {b"msg_type": 0, b"piece": i})), lambda: message(b"\x14\7"))
    layout = match_info(info, requested, limits)
    if layout.private:
        raise PrivateConflict("private metadata after disclosure")
    layers = {}
    needed = layout.required()
    check(size + sum(32*n+48 for n in needed.values()) <= limits.metadata_bytes,
          "proof budget")
    for root, count in needed.items():
        # A complete layer needs no uncles. Split large trees into aligned subtrees.
        width = 1 << (count-1).bit_length()
        batch = min(width, 512)
        data = bytearray()
        for start in range(0, width, batch):
            query = root + pack("!IIII", (layout.piece//BLOCK).bit_length()-1,
                                start, batch, batch.bit_length()-2)
            send(sock, b"\x15" + query)
            reply = message(b"\x16")
            check(reply.startswith(query) and len(reply) == len(query)+batch*32, "proof reply")
            data.extend(reply[len(query):])
        check(data[count*32:] == blank(layout.piece)*(width-count), "proof padding")
        layer = bytes(data[:count*32])
        verify_layer(layout.piece, root, count, layer)
        layers[root] = layer
    suffix = b"12:piece layers" + bencode(layers) if layout.v2 else b""
    return inspect(b"d4:info" + layout.info + suffix + b"e", limits)


def resolve(uri, cancelled, limits=LIMITS, route="seed"):
    requested, tiers = parse_magnet(uri, route)
    guard()
    deadline = monotonic()+8
    topic = (requested.get(b"btih") or requested[b"btmh"])[:20]
    source = Discovery(route, topic, tiers, 1)
    if cancelled():
        raise InterruptedError
    resolved = False
    try:
        peer = source.start()
        for attempt in range(3):
            if cancelled():
                raise InterruptedError
            check(monotonic() < deadline, "timeout")
            try:
                with socket.socket(family(peer[0])) as sock:
                    sock.settimeout(1)
                    sock.connect(peer)
                    admitted = exchange(sock, requested, deadline, cancelled, limits)
                    result = replace(admitted, tiers=tiers, v2_topic=b"btih" not in requested)
                    resolved = True
                    return result
            except (InterruptedError, PrivateConflict):
                raise
            except (ValueError, OSError):
                if attempt == 2:
                    raise ValueError("metadata unavailable") from None
    finally:
        try:
            source.stop()
        except (OSError, ValueError):
            # Preserve the original failure, especially disclosure or cancellation.
            # A failed stopped announce must still veto a successful resolution.
            if resolved:
                raise
