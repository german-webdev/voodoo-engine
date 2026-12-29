"""BT-02. The isolated supervisor runs two separate owners for each magnet."""
from base64 import b32encode
from functools import partial
from hashlib import sha1, sha256
from pathlib import Path
import socket
import tempfile
from time import monotonic

from bt_generate import generate
from bt_screen import process
from bt_verify import B, decode, require
from bt_wire import HEADER, SEED, bencode, send, take


def metadata(sock, info, topic, fault):
    sock.settimeout(8)
    hello = take(sock, 68)
    require(hello[:20] == HEADER and hello[28:48] == topic and hello[25] & 16,
            "metadata handshake")
    sock.sendall(HEADER + b"\0\0\0\0\0\x10\0\0" + hello[28:48] + SEED)
    send(sock, b"\x14\0" + bencode({b"m": {b"ut_metadata": 3}, b"metadata_size": len(info)}))
    count = (len(info)+B-1)//B
    require(2 <= count <= 8, "expected multi-block info")
    extension = b"\x14\0"+bencode({b"m": {b"ut_metadata": 7}})
    require(take(sock, 4) == len(extension).to_bytes(4, "big"), "extension size")
    require(take(sock, len(extension)) == extension, "metadata channel")
    for i in range(count):
        query = b"\x14\3" + bencode({b"msg_type": 0, b"piece": i})
        require(take(sock, 4+len(query)) == len(query).to_bytes(4, "big")+query, "metadata request")
    start = None
    if fault == "reject":
        send(sock, b"\x14\7"+bencode({b"msg_type": 2, b"piece": 0}))
    else:
        if fault == "forged":
            # Keep bencode, geometry and length valid. Only the topic check can reject it.
            altered = info.replace(b"5:a.bin", b"5:A.bin")
            require(altered != info and bencode(decode(altered)) == altered, "forged info")
            info = altered
        for i in reversed(range(count)):
            frame = b"\x14\7"+bencode({b"msg_type": 1, b"piece": i,
                                        b"total_size": len(info)+(fault == "size")})+info[B*i:B*(i+1)]
            if not i:
                start = monotonic()
            send(sock, frame)
            if fault == "size":
                break
            if i == count-1:
                if fault == "conflict":
                    send(sock, frame[:-1]+bytes([frame[-1] ^ 1]))
                    break
                send(sock, frame)
    require(sock.recv(1) == b"", "unexpected request before selection")
    return start


def source(listener, done, top, files, events, wd, *, resume, requested, seed, topic):
    info = bencode(top[b"info"])
    faults = ("conflict", "forged") if resume else ("reject", "size")
    for fault in (*faults, "valid"):
        while not done.done():
            try:
                sock, _ = listener.accept()
                break
            except socket.timeout:
                continue
        else:
            raise ValueError("missing metadata attempt")
        with sock:
            start = metadata(sock, info, topic, fault)
        events.append(fault)
    if resume:
        seed(listener, done, top, files, events, wd, "resolved", requested)
    else:
        while not done.done():
            try:
                sock, _ = listener.accept()
            except socket.timeout:
                continue
            with sock:
                raise ValueError("unexpected deferred connection")
        require(start is not None and monotonic()-start >= 15, "short selection delay")


def trial(cmd, uri, topic, top, files, seed, check_subset):
    envelope = {k: v for k, v in top.items() if k in (b"info", b"piece layers")}
    digest = sha256(bencode(envelope)).hexdigest()
    identity = sha256(bencode(top[b"info"])+b"()").hexdigest()
    prefix = ["admitted", digest, "manifest", identity]
    with tempfile.TemporaryDirectory() as work:
        wd = Path(work)
        (wd/"input").write_bytes(uri)
        output = wd/"payload"
        output.mkdir()
        requested = set()
        for resume in (False, True):
            server = partial(source, resume=resume, requested=requested, seed=seed, topic=topic)
            mode = "--resume" if resume else "--defer"
            answer, events = process([*cmd, mode], wd, top, files, True, server=server, timeout=120)
            if not resume:
                require(answer == [*prefix, "deferred"] and events == ["reject", "size", "valid"]
                        and not list(output.iterdir()) and not (wd/"selected").exists()
                        and not (wd/"expanded").exists(), "unexpected deferred result")
            else:
                require(events[:3] == ["conflict", "forged", "valid"] and
                        set(events[3:]) == {"block"}, "unexpected resolution sequence")
                require(answer == [*prefix, "subset", sha256(files[b"b.bin"]).hexdigest(), "staged"],
                        "unexpected restart result")
                check_subset(top[b"info"], files, requested, False)
                for name, data in files.items():
                    require((output/"ve-many"/name.decode()).read_bytes() == data, "payload mismatch")
    print("verified delayed selection", flush=True)


def suite(cmd, seed, check_subset):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        # Portable short paths with enough entries for multiple metadata blocks in every format.
        files = {b"a.bin": b"a"*(12*B), b"b.bin": b"b"*(8*B), b"c.bin": b"c"*(12*B)}
        for i in range(180):
            files[("x%03d"%i+"z"*74).encode()] = bytes([i])*B
        generate(root, "ve-many", {k.decode(): v for k, v in files.items()}, ("v1", "v2", "hybrid"))
        for kind, count in (("v1", 2), ("v2", 1), ("hybrid", 4)):
            base = "ve-many-"+kind+"-open"
            top = decode((root/(base+".torrent")).read_bytes())
            info = bencode(top[b"info"])
            v1 = sha1(info).digest()
            v2 = sha256(info).digest()
            hex_topic = b"xt=urn:btih:"+v1.hex().encode()
            multihash = b"xt=urn:btmh:1220"+v2.hex().encode()
            variants = {}
            if kind != "v2":
                variants[hex_topic] = v1
                variants[b"xt=urn:btih:"+b32encode(v1)] = v1
            if kind != "v1":
                variants[multihash] = v2[:20]
            if kind == "hybrid":
                variants[hex_topic+b"&"+multihash] = v1
            magnets = sorted(root.glob(base+"*.magnet"))
            require(len(magnets) == count, "magnet count")
            for magnet in magnets:
                uri = magnet.read_bytes()
                require(uri.startswith(b"magnet:?"), "magnet scheme")
                trial(cmd, uri, variants.pop(uri[8:]), top, files, seed, check_subset)
            require(not variants, "missing topic")
