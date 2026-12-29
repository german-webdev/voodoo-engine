"""Receive one bounded BEP 11 referral from an approved synthetic peer."""
from socket import socket
from time import monotonic

from bt_discovery import V4, compact, family
from bt_isolated import guard
from bt_strict import Reader, check
from verify import bencode


def referrals(data, host, origin):
    check(0 < len(data) <= 4096, "PEX size")
    packet = Reader(data).finish()
    key = b"added" if host == V4 else b"added6"
    dropped = b"dropped" if host == V4 else b"dropped6"
    check(type(packet) is dict and key in packet and
          packet.keys() <= {key, key+b".f", dropped}, "PEX keys")
    added = compact(packet[key], host)
    flags = packet.get(key+b".f", bytes(len(added)))
    check(type(flags) is bytes and len(flags) == len(added), "PEX flags")
    removed = packet.get(dropped, b"")
    peers = added + ([] if removed == b"" else compact(removed, host))
    check(len(set(peers)) == len(peers) and origin not in added, "PEX duplicates")
    return added


def exchange(topic, client, origin):
    guard()
    host, _ = origin
    end = monotonic()+2
    with socket(family(host)) as sock:
        def read(n):
            data = bytearray()
            while len(data) < n:
                remaining = end-monotonic()
                check(remaining > 0, "PEX timeout")
                sock.settimeout(remaining)
                part = sock.recv(n-len(data))
                check(part, "PEX truncated")
                data.extend(part)
            return bytes(data)

        def frame(channel):
            size = int.from_bytes(read(4), "big")
            check(2 < size <= 4098, "PEX frame")
            check(read(2) == bytes([20, channel]), "PEX channel")
            return read(size-2)

        header = b"\x13BitTorrent protocol"
        sock.settimeout(2)
        sock.connect(origin)
        sock.sendall(header+bytes.fromhex("0000000000100000")+topic+client)
        hello = read(68)
        check(hello[:20] == header and hello[25] & 16 and hello[28:48] == topic and
              hello[48:] != client, "PEX handshake")
        message = b"\x14\0"+bencode({b"m": {b"ut_pex": 9}})
        sock.sendall(len(message).to_bytes(4, "big")+message)
        handshake = Reader(frame(0)).finish()
        check(type(handshake) is dict and type(handshake.get(b"m")) is dict, "PEX map")
        remote = handshake[b"m"].get(b"ut_pex")
        check(type(remote) is int and 0 < remote < 256, "PEX disabled")
        return referrals(frame(9), host, origin)
