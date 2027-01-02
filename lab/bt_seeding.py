"""Post-publication wire witness for the single-file TCP trial."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha1, sha256
import os
from pathlib import Path
from struct import pack, unpack
import tempfile
from time import monotonic, sleep

from bt_admission import frames
from bt_isolated import guard
from bt_network import observe
from bt_policy import hello, tracker, upload
from bt_routes import Listener, bind
from bt_verify import B, P, decode, require
from bt_wire import HOST, bencode, send


def witness(listener, topic, data, wd, name, mode, received):
    upload(listener, topic, data, wd/"verified")
    if mode == "satisfied":
        return
    segments = 2 if mode in ("restart", "resume-time") else 1
    for part in range(segments):
        start = monotonic()
        chunk = []
        elapsed = segment(listener, topic, data, wd, name, mode, chunk, len(received), start)
        received.append((len(chunk), elapsed))
        if mode == "pause-change":
            # The first connection has closed. Replace the file with identical bytes.
            path = wd/"published"/name
            path.rename(wd/"original")
            path.write_bytes(data)
    if mode in ("first", "time", "resume-time"):
        require(1.75 <= sum(duration for _, duration in received) <= 2.25, "peer time limit")


def segment(listener, topic, data, wd, name, mode, received, part, waiting):
    path = wd/"published"/name
    with hello(listener, topic, False) as sock:
        if part:
            require(monotonic()-waiting >= 2.1, "pause duration")
        connected = monotonic()
        require(path.read_bytes() == data, "published result")
        send(sock, b"\5\0")
        send(sock, b"\2")
        ready = False
        events = []
        for message in frames(sock, events):
            if message[:1] == b"\5":
                require(message == b"\5\xe0", "seed bitfield")
                ready = True
            elif message == b"\1":
                require(ready and not received, "seed unchoke")
                began = monotonic()
                for start in range(0, P, B):
                    send(sock, b"\6"+pack("!III", part, start, B))
            elif message[:1] == b"\7":
                piece, start = unpack("!II", message[1:9])
                require(piece == part and start == len(received)*B and
                        message[9:] == data[part*P+start:part*P+start+B], "seed block")
                received.append(monotonic()-began)
                events.append("block")
                if mode == "edit":
                    require(len(received) == 1, "upload after in-place change")
                    stamp = path.stat()
                    with path.open("r+b") as output:
                        output.seek(-1, 2)
                        output.write(bytes([data[-1] ^ 1]))
                    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                if mode == "change":
                    require(len(received) == 1, "upload after replacement")
                    path.rename(wd/"original")
                    path.write_bytes(bytes(len(data)))
            else:
                raise ValueError("unexpected seed frame")
    elapsed = monotonic()-connected
    require(received and received[-1] >= len(received)*B/65536-.15, "seed rate")
    if mode == "edit":
        require(path.read_bytes() == data[:-1]+bytes([data[-1] ^ 1]), "unexpected repair")
    elif mode == "change":
        require(path.read_bytes() == bytes(len(data)) and
                (wd/"original").read_bytes() == data, "published repair")
    else:
        require(path.read_bytes() == data, "published mutation")
    return elapsed


def owner_restart(cmd, wd, allowed, ports, mode):
    limit = "time" if mode == "resume-time" else "ratio"
    first = observe([*cmd, "--seed-owner-"+limit], wd, allowed, ports,
                    by_worker=[(allowed, ports)])
    require(len(first) == 8 and first[-3] == "paused" and first[-1] == "staged",
            "owner handoff")
    state = wd/"seed-state"
    saved = state.read_bytes()
    require(32 < len(saved) <= 1024, "checkpoint size")
    sleep(2.2)
    ports.clear()
    targets = set() if mode == "pause-change" else allowed
    second = observe([*cmd, "--seed-restore-"+limit], wd, targets, ports,
                     by_worker=[(targets, ports)])
    require(second[:2] == first[:2] and state.read_bytes() == saved+b"\0",
            "owner source and consumption")
    if limit == "ratio":
        replay = observe([*cmd, "--seed-spent"], wd, set(), set(), by_worker=[(set(), set())])
        require(replay == [*first[:2], "blocked"], "checkpoint replay")
    return first[:-1]+second[2:]


def trial(cmd, inputs, kind, mode, *, owner=False):
    guard()
    name = "ve-policy.bin"
    data = (inputs/"payload"/name).read_bytes()
    top = decode((inputs/(name+"-"+kind+"-open.torrent")).read_bytes())
    info = bencode(top[b"info"])
    topic = (sha256(info) if kind == "v2" else sha1(info)).digest()[:20]
    url = f"http://{HOST}:19082/announce".encode()
    top[b"announce-list"] = [[url]]
    top[b"announce"] = url
    raw = bencode(top)
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(2) as pool:
        wd = Path(work)
        (wd/"input").write_bytes(raw)
        (wd/"payload").mkdir()
        done, ports, events, received = Future(), set(), [], []
        allowed = {("TCP", "connect", HOST, p) for p in (19082, 19203)}
        def listen(port):
            return Listener(bind(stack, HOST, port), ports, HOST)

        server = pool.submit(tracker, listen(19082), done, topic, 19082, 19203, events)
        seed_listener = listen(19203)
        peer = pool.submit(witness, seed_listener, topic, data, wd, name, mode, received)
        try:
            restart = mode in ("restart", "resume-time", "pause-change")
            if owner:
                answer = owner_restart(cmd, wd, allowed, ports, mode)
            else:
                answer = observe([*cmd, "--seed-"+mode], wd, allowed, ports, 40, workers=1+int(restart))
            seed_listener.sock.setblocking(False)
            try:
                unexpected, _ = seed_listener.accept()
            except BlockingIOError:
                pass
            else:
                unexpected.close()
                raise ValueError("unexpected seed connection")
        finally:
            done.set_result(True)
            peer.result()
            server.result()
        received = [count for count, _ in received]
        sent = P+sum(received)*B
        pause, extra = [], []
        if mode == "pause-stop":
            require(len(received) == 1 and received[0] >= 3, "stop while paused")
            pause = ["paused", str(sent)]
        if restart:
            require(received and received[0] >= 3, "missing first segment")
            if mode == "pause-change":
                require(len(received) == 1 and (wd/"original").read_bytes() == data and
                        (wd/"published"/name).read_bytes() == data, "paused replacement")
            else:
                require(len(received) == 2 and received[1] > 0, "missing restart")
            carried = P+received[0]*B
            pause = ["paused", str(carried)]
            if mode != "pause-change":
                extra = [(b"stopped", carried), (b"started", carried)]
        reason = {"change": "changed", "edit": "changed", "manual": "manual", "ratio": "ratio",
                  "last": "ratio", "first": "time", "restart": "ratio", "resume-time": "time",
                  "satisfied": "ratio", "time": "time", "pause-change": "changed",
                  "pause-stop": "manual"}[mode]
        seconds = int(answer[-2])
        require(answer == ["admitted", sha256(raw).hexdigest(), "uploaded", str(P), "published",
                           *pause, "stopped", reason, str(sent), str(seconds), "staged"], "seed result")
        announces = [(b"started", 0), (b"stopped", P)]
        if mode != "satisfied":
            announces.extend([(b"started", P), *extra, (b"stopped", sent)])
        require(events == [(19082, event, n) for event, n in announces], "seed tracker counters")
        if mode == "satisfied":
            require(sent == P and seconds == 0 and (wd/"published"/name).read_bytes() == data,
                    "already satisfied")
        elif reason == "ratio":
            require(sent == 3*P//2, "ratio limit")
        elif reason == "time":
            require(seconds == 2 and sent < 3*P//2, "time limit")
        elif mode not in ("pause-change", "pause-stop"):
            require(sent == P+B, "seed stop")
        print("Owner seed lab" if owner else "Read-only lab", kind, mode, "passed", flush=True)


def suite(cmd, inputs):
    for kind in ("v1", "v2", "hybrid"):
        trial(cmd, inputs, kind, "ratio")
        trial(cmd, inputs, kind, "restart")
    for mode in ("pause-stop", "pause-change", "satisfied", "resume-time",
                 "first", "last", "manual", "time", "change", "edit"):
        trial(cmd, inputs, "hybrid", mode)
    for kind in ("v1", "v2", "hybrid"):
        trial(cmd, inputs, kind, "restart", owner=True)
    for mode in ("resume-time", "pause-change"):
        trial(cmd, inputs, "hybrid", mode, owner=True)
