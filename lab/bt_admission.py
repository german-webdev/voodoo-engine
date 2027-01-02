"""Independent TCP seed and byte checks for the guarded libtorrent candidate."""
from functools import partial
from hashlib import sha1, sha256
from pathlib import Path
import os
import socket
from struct import unpack
import sys
import tempfile

from bt_generate import build
from bt_isolated import DESTINATIONS, guard, run
from bt_screen import WHEEL_MODULE, process
from bt_verify import P, decode, expected, inventory, require
from bt_wire import HEADER, SEED, bencode, send, take


def check_subset(meta, files, requested, restart):
    # Compute piece coverage independently from the first two fixture lengths.
    first, middle = list(files.values())[:2]
    start = len(first)
    if b"meta version" in meta:
        start += -start % P
    allowed = set(range(start//P, (start+len(middle)+P-1)//P))
    require(requested <= allowed and (restart or requested == allowed), "subset pieces")


def frames(sock, events, reset_after="block"):
    # Read coalesced frames in a single call. A Windows peer can reset an
    # idle stream immediately on pause, discarding unread receive buffers.
    start = len(events)
    pending = bytearray()
    while True:
        try:
            chunk = sock.recv(65540)
        except TimeoutError:
            require(not pending, "partial frame at timeout")
            raise
        except ConnectionResetError:
            if pending or sys.platform != "win32" or reset_after not in events[start:]:
                raise
            return
        if not chunk:
            require(not pending, "truncated frame")
            return
        pending.extend(chunk)
        while len(pending) >= 4:
            size, = unpack("!I", pending[:4])
            require(size <= 65536, "wire frame")
            if len(pending) < size+4:
                break
            yield bytes(pending[4:size+4])
            del pending[:size+4]


def seed(listener, done, top, files, events, wd, fault, requested):
    meta = top[b"info"]
    info = bencode(meta)
    peer_id = b"Y"*20 if fault == "corrupt-peer" else SEED
    topics = set()
    if b"pieces" in meta:
        topics.add(sha1(info).digest())
    if b"meta version" in meta:
        topics.add(sha256(info).digest()[:20])
        data = b"".join(v.ljust((len(v)+P-1)//P*P, b"\0") for v in files.values())
    else:
        data = b"".join(files.values())
    count = (len(data)+P-1)//P
    bits = ((1 << count)-1) << (-count % 8)
    if fault == "corrupt-peer":
        require(count == 2, "corruption fixture")
        bits = 0x80
    while not done.done():
        try:
            sock, _ = listener.accept()
        except socket.timeout:
            continue
        with sock:
            sock.settimeout(8)
            hello = take(sock, 68)
            require(hello[:20] == HEADER and hello[28:48] in topics, "peer identity")
            if fault == "btmh":
                require(hello[28:48] == sha256(info).digest()[:20], "unexpected hybrid topic")
            ext = bytearray(8)
            ext[5] = 16
            if len(topics) == 2:
                ext[7] = hello[27] & 16
            sock.sendall(HEADER + ext + hello[28:48] + peer_id)
            send(sock, b"\x05" + bits.to_bytes((count+7)//8, "big"))
            send(sock, b"\x14\0" + bencode({b"m": {b"ut_metadata": 3}, b"metadata_size": len(info)}))
            send(sock, b"\1")
            channel = None
            for msg in frames(sock, events):
                if msg.startswith(b"\x14\0"):
                    channel = decode(msg[2:])[b"m"].get(b"ut_metadata")
                elif msg.startswith(b"\x14\3"):
                    require(fault != "resolved" and type(channel) is int and 0 < channel < 256,
                            "unexpected metadata request")
                    query = decode(msg[2:])
                    i = query[b"piece"]
                    require(query[b"msg_type"] == 0 and 0 <= i*16384 < len(info), "metadata")
                    part = info[16384*i:16384*(i+1)]
                    if fault == "bad-info":
                        part = bytes(len(part))
                    send(sock, bytes([20, channel]) + bencode(
                        {b"msg_type": 1, b"piece": i + (fault == "wrong-index"),
                         b"total_size": len(info) + (fault == "wrong-size")}) + part)
                    events.append("metadata")
                elif msg.startswith(b"\x15"):
                    key, layer = next(iter(top[b"piece layers"].items()))
                    blocks = len(layer)//32
                    width = 1 << (blocks-1).bit_length()
                    require(msg[1:33] == key and unpack("!IIII", msg[33:]) ==
                            (4, 0, width, width.bit_length()-2), "proof query")
                    if fault == "recover" and "drop" not in events:
                        events.append("drop")
                        break
                    if fault == "cancel":
                        (wd / "cancel").touch()
                        events.append("cancel")
                        break
                    blank = bytes(32)
                    for _ in range(4):
                        blank = sha256(blank*2).digest()
                    reply = layer + blank*(width-blocks)
                    bad = fault == "bad-proof" or (fault == "recover" and "bad" not in events)
                    if bad:
                        reply = bytes([reply[0] ^ 1]) + reply[1:]
                    if fault == "short-proof":
                        reply = reply[:-1]
                        bad = True
                    events.append("bad" if bad else "proof")
                    send(sock, b"\x16" + msg[1:] + reply)
                elif msg.startswith(b"\6"):
                    if not (wd / "expanded").exists():
                        require((wd / "selected").exists(), "early payload")
                        requested.add(unpack("!I", msg[1:5])[0])
                    if "metadata" in events and top.get(b"piece layers"):
                        require("proof" in events, "payload before good proof")
                    index, start, n = unpack("!III", msg[1:])
                    if fault == "recheck":
                        requested.add(index)
                    offset = index*P+start
                    block = data[offset:offset+n]
                    require(0 < n <= 16384 and start+n <= P and len(block) == n, "block")
                    if fault == "corrupt-peer" and not events:
                        block = bytes([block[0] ^ 1])+block[1:]
                        events.append(("corrupt", index, start))
                        send(sock, b"\7" + msg[1:9] + block)
                        events.append("duplicate")
                    if fault == "corrupt-peer" and start+n == P:
                        from time import sleep
                        sleep(.05)
                    send(sock, b"\7" + msg[1:9] + block)
                    if fault == "repair-peer":
                        events.append(("repair", index, start))
                    events.append("block")
                elif msg.startswith(b"\7"):
                    raise ValueError("unexpected upload")


def trial(command, raw, top, files, fault="", restart=False):
    magnet = raw.startswith(b"magnet:")
    reject = fault in ("invalid", "conflict", "bad-info", "bad-proof", "cancel",
                       "wrong-index", "wrong-size", "short-proof")
    with tempfile.TemporaryDirectory() as work:
        wd = Path(work)
        output = wd / "payload"
        output.mkdir()
        (wd / "input").write_bytes(raw)
        for again in ([False, True] if restart else [False]):
            if again:
                (wd / "selected").unlink()
                (wd / "expanded").unlink()
                # The host restores only the known payload tree. Keep any native
                # part file in the retired private grant until the trial exits.
                retired = wd / "retired"
                output.rename(retired)
                output.mkdir()
                (retired / "ve-edge").rename(output / "ve-edge")
                with (output / "ve-edge/tail").open("r+b") as f:
                    f.truncate(P)
            requested = set()
            server = partial(seed, fault="" if again else fault, requested=requested)
            answer, events = process(command, wd, top, files, fault != "invalid", server=server, timeout=120)
            require(("metadata" in events) == (magnet and fault != "invalid"), "metadata trace")
            if reject:
                require(answer == ["cancelled" if fault == "cancel" else "rejected"] and
                        "block" not in events and not (wd / "selected").exists() and
                        not (wd / "expanded").exists() and not list(output.iterdir()),
                        "unexpected admission")
                if fault in ("bad-proof", "short-proof"):
                    require(events.count("bad") == 3, "missing bad proof")
                if fault == "cancel":
                    require(events.count("cancel") == 1, "cancel ignored")
                print(fault, "refused", flush=True)
                return
            envelope = {k: v for k, v in top.items() if k in (b"info", b"piece layers")}
            digest = sha256(bencode(envelope) if magnet else raw).hexdigest()
            subset = ["subset", sha256(list(files.values())[1]).hexdigest()] if len(files) > 1 else []
            require(answer == ["admitted", digest, *subset, "staged"], "selection or input mismatch")
            require("block" in events and (wd / "expanded").exists(), "missing transfer")
            if len(files) > 1:
                check_subset(top[b"info"], files, requested, again)
            if magnet and top.get(b"piece layers"):
                proofs = [e for e in events if e in ("drop", "bad", "proof")]
                require(proofs == (["drop", "bad", "proof"] if fault == "recover" and not again
                                   else ["proof"]), "proof sequence")
            name = top[b"info"][b"name"].decode()
            require(expected(wd, name) == files, "payload mismatch")
            print("restart" if again else "complete", events.count("block"), "blocks",
                  events.count("proof"), "proofs", flush=True)


def suite(root, command):
    for name in ("ve-edge", "ve-set"):
        files = expected(root, name)
        for kind in ("hybrid", "v2", "v1"):
            base = name + "-" + kind + "-open"
            torrent = root / (base + ".torrent")
            top = decode(torrent.read_bytes())
            proof = bool(top.get(b"piece layers"))
            for source in [torrent, *sorted(root.glob(base + "*.magnet"))]:
                print(source.name, end=" ", flush=True)
                recover = proof and source != torrent
                trial(command, source.read_bytes(), top, files, "recover" if recover else "",
                      restart=name == "ve-edge")
    for name, formats in (("ve-large.bin", ("v1", "v2", "hybrid")), ("ve-meta.bin", ("v1",))):
        files = expected(root, name)
        for kind in formats:
            path = root / f"{name}-{kind}-open.torrent"
            top = decode(path.read_bytes())
            for source in (path, path.with_suffix(".magnet")):
                print(source.name, end=" ", flush=True)
                trial(command, source.read_bytes(), top, files)
    base = root / "ve-edge-hybrid-open.torrent"
    top = decode(base.read_bytes())
    files = expected(root, "ve-edge")
    uri = base.with_suffix(".magnet").read_bytes()
    for fault in ("cancel", "bad-proof", "bad-info", "wrong-index", "wrong-size", "short-proof"):
        trial(command, uri, top, files, fault)
    trial(command, uri[:-64] + b"1"*64, top, files, "conflict")
    trial(command, uri + b"&xt=urn:btih:" + b"0"*40, top, files, "invalid")
    for kind in ("hybrid", "v2"):
        small = decode((root / f"ve-set-{kind}-open.torrent").read_bytes())
        del small[b"piece layers"]
        print(kind, "no layer needed", end=" ", flush=True)
        trial(command, bencode(small), small, expected(root, "ve-set"))
    trial(command, base.read_bytes()+b"e", top, files, "invalid")
    trial(command, b"d4:info" + bencode(top[b"info"]) + base.read_bytes()[1:], top, files, "invalid")
    for fault in ("missing", "corrupt", "root", "tree", "padding", "order", "path"):
        bad = decode(base.read_bytes())
        meta = bad[b"info"]
        if fault == "missing":
            del bad[b"piece layers"]
        elif fault == "corrupt":
            layers = bad[b"piece layers"]
            key, = layers
            layers[key] = bytes(len(layers[key]))
        elif fault == "root":
            del meta[b"file tree"][b"tail"][b""][b"pieces root"]
        elif fault == "tree":
            meta[b"file tree"][b"other"] = meta[b"file tree"].pop(b"tail")
        elif fault == "padding":
            meta[b"files"][2][b"length"] -= 1
        elif fault == "path":
            meta[b"name"] = b".."
        else:
            meta[b"files"].reverse()
        print(fault, end=" ", flush=True)
        trial(command, bencode(bad), top, files, "invalid")


if __name__ == "__main__":
    guard()
    wheel = Path(sys.argv[1]).resolve()
    windows = sys.platform == "win32"
    require(len(sys.argv) in (3, 4) or (not windows and len(sys.argv) == 2),
            "expected wheel, Rust owner and optional source inspector")
    module, = (wheel / "libtorrent").glob("*.pyd" if windows else "*.so")
    from bt_worker import linux312_pin
    pins = {(3, 10): WHEEL_MODULE,
            (3, 12): linux312_pin(module.name)}
    if windows:
        from bt_worker import windows_pin
        pins = {(3, 13): windows_pin(module.name)}
    require(sha256(module.read_bytes()).hexdigest() == pins.get(sys.version_info[:2]),
            "unrecognized module")
    cmd = [sys.executable, "-B", str(Path(__file__).with_name("bt_adapter.py")), str(module),
           pins[sys.version_info[:2]]]
    if len(sys.argv) >= 3:
        cmd = [str(Path(sys.argv[2]).resolve()), sys.executable,
               str(Path(__file__).with_name("bt_worker.py")), str(module)]
        print("Rust owner with pinned libtorrent", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        inputs = Path(tmp) / "inputs"
        build(inputs, full=True)
        require(sha256(inventory(inputs)).hexdigest() ==
                "a1314ba93a7d2d233bc89fd2e09149f2ae28aa7d0e7dcd42893e123eb03ec09a", "corpus")
        for scenario in DESTINATIONS:
            run(inputs, scenario)
        suite(inputs, cmd)
        if len(sys.argv) >= 3 and sys.platform == "linux":
            from bt_pin_trial import suite as pins
            pins(cmd, inputs, seed, check_subset)
        if len(sys.argv) >= 3:
            # Exercise the transition around the intermittent mainline failure.
            # Every attempt must pass, including the first one.
            files = expected(inputs, "ve-edge")
            torrent = inputs / "ve-edge-v2-open.torrent"
            top = decode(torrent.read_bytes())
            for i in range(10):
                magnet = i % 2 == 1
                source = torrent.with_suffix(".magnet") if magnet else torrent
                print("repeat", i, end=" ", flush=True)
                trial(cmd, source.read_bytes(), top, files, "recover" if magnet else "", restart=True)
        if len(sys.argv) == 4 and os.environ.get("VE_BT_OUTAGE") == "1":
            from bt_recovery import drains
            drains(cmd, inputs)
    if len(sys.argv) == 4:
        from bt_sources import suite as sources
        sources(Path(sys.argv[3]).resolve())
        from bt_magnets import suite as magnets
        magnets(cmd, seed, check_subset)
        from bt_routes import suite as routes
        with tempfile.TemporaryDirectory() as work:
            inputs = Path(work)/"inputs"
            build(inputs)
            inventory(inputs, full=False)
            routes(cmd, Path(sys.argv[3]).resolve(), inputs, seed, check_subset)
            from bt_policy import suite as policy
            policy(cmd, inputs, seed)
            from bt_seeding import suite as seeding
            seeding(cmd, inputs)
            from bt_privacy import suite as privacy
            privacy(cmd, inputs, seed)
            if os.environ.get("VE_BT_OUTAGE") == "1":
                from bt_recovery import suite as recovery
                recovery(cmd, inputs, seed)
                from bt_outage import suite as outage
                outage(cmd, inputs, seed)
                from bt_idle import suite as idle
                idle(cmd, inputs, seed)
