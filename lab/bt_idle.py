"""Independent witnesses for initial public TCP stalls in the long profile."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from select import select
from struct import pack, unpack
import tempfile
from time import monotonic, sleep

from bt_isolated import guard
from bt_network import observe
from bt_outage import fixture
from bt_policy import hello, tracker
from bt_routes import Listener, bind
from bt_verify import B, P, require
from bt_wire import HEADER, HOST, bencode, send, take
from verify import blocks


class Announce(Listener):
    started = None

    def accept(self):
        pair = super().accept()
        if self.started is None:
            self.started = monotonic()
        return pair


def check_stall(http):
    require(http.started is not None, "missing discovery")
    elapsed = monotonic()-http.started
    require(30 <= elapsed < 31, f"stall timing {elapsed:.3f}")


def unanswered(listener, done, topic, top, files, wd, seed, http):
    # Hold the connections open without a handshake response. The peer may
    # retry following its own handshake timeout. Never send an unsolicited SYN.
    seen = []
    deadline = monotonic()+38
    with ExitStack() as stack:
        while not (wd/"stalled").exists():
            require(not done.done() and monotonic() < deadline, "missing handshake timeout")
            try:
                sock, _ = listener.accept()
            except TimeoutError:
                continue
            stack.enter_context(sock)
            sock.settimeout(4)
            first = take(sock, 68)
            require(first[:20] == HEADER and first[28:48] == topic, "handshake identity")
            seen.append(monotonic())
            require(len(seen) <= 5, "unbounded unanswered retries")
        require(seen, "missing handshake attempts")
        check_stall(http)
        while not (wd/"paused").exists():
            require(not done.done() and monotonic() < deadline, "missing pause")
            sleep(.01)
    (wd/"available").touch(exist_ok=False)
    events = []
    seed(listener, done, top, files, events, wd, None, set())
    require(events.count("block")*B == 3*P, "unanswered recovery")


def idle_peer(listener, done, topic, data, wd, empty, http):
    from bt_admission import frames
    # A handshake with no data must not reset the probe interval. Require the
    # client to express interest on each connection before dropping the peer.
    closed = None
    if not empty:
        for delay in (0, 2, 4):
            earliest = None if closed is None else closed+delay
            with hello(listener, topic, False, earliest=earliest) as sock:
                if earliest is not None:
                    require(monotonic() < earliest+2, "late retry handshake")
                send(sock, b"\5\xe0")
                for msg in frames(sock, []):
                    require(msg[:1] not in (b"\1", b"\6", b"\7"), "early transfer")
                    if msg == b"\2":
                        break
                else:
                    raise ValueError("missing interest")
                sleep(.15)
                closed = monotonic()
    earliest = None if closed is None else closed+8
    with hello(listener, topic, False, earliest=earliest) as sock:
        if earliest is not None:
            require(monotonic() < earliest+2, "late final handshake")
        send(sock, b"\5"+(b"\0" if empty else b"\xe0"))
        if empty:
            send(sock, b"\1")
        deadline = monotonic()+35
        while not (wd/"stalled").exists() or select([sock], [], [], 0)[0]:
            require(not done.done() and monotonic() < deadline, "missing stall")
            if select([sock], [], [], .01)[0]:
                length, = unpack("!I", take(sock, 4))
                require(length <= 128 and take(sock, length)[:1] not in (b"\1", b"\6", b"\7"),
                        "unexpected idle traffic")
        check_stall(http)
        if empty:
            for index in range(3):
                send(sock, b"\4"+pack("!I", index))
        else:
            send(sock, b"\1")
        seen, offsets = [], set()
        for packet in frames(sock, seen):
            require(packet[:1] not in (b"\1", b"\7"), "idle upload")
            if packet[:1] != b"\6":
                continue
            i, start, size = unpack("!III", packet[1:])
            offset = i*P+start
            require(i < 3 and start < P and start%B == 0 and size == B
                    and offset not in offsets, "idle request")
            send(sock, b"\7"+packet[1:9]+data[offset:offset+size])
            offsets.add(offset)
            seen.append("block")
        require(len(offsets)*B == len(data), "idle recovery")


def trial(cmd, inputs, seed, kind, scenario):
    guard()
    name = "ve-policy.bin"
    data = b"".join(blocks(3*P))
    top, topic = fixture(inputs, name, kind, 19082)
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(2) as pool:
        wd = Path(work)
        (wd/"input").write_bytes(bencode(top))
        (wd/"payload").mkdir()
        (wd/"expanded").touch()
        done, events, ports = Future(), [], set()
        http = Announce(bind(stack, HOST, 19082), ports, HOST)
        peer = Listener(bind(stack, HOST, 19203), ports, HOST)
        allowed = {("TCP", "connect", HOST, p) for p in (19082, 19203)}
        calls = pool.submit(tracker, http, done, topic, 19082, 19203, events)
        if scenario == "unanswered":
            transfer = pool.submit(unanswered, peer, done, topic, top, {name.encode(): data}, wd, seed, http)
        else:
            transfer = pool.submit(idle_peer, peer, done, topic, data, wd, scenario == "empty", http)
        try:
            answer = observe([*cmd, "--idle"], wd, allowed, ports, 65, by_worker=[(allowed, ports)])
        finally:
            done.set_result(True)
            calls.result()
            transfer.result()
        require(events == [(19082, b"started", 0), (19082, b"stopped", 0)] *
                (2 if scenario == "unanswered" else 1), "idle announce order")
        require(len(answer) == 3 and answer[:2] == ["idle", scenario] and 30000 <= int(answer[2]) < 31000,
                "idle classification")
        require((wd/"payload"/name).read_bytes() == data, "idle payload")
        print("Idle lab", kind, scenario, answer[2], "passed", flush=True)


def suite(cmd, inputs, seed):
    for kind in ("v1", "v2", "hybrid"):
        for scenario in ("unanswered", "choked", "empty"):
            trial(cmd, inputs, seed, kind, scenario)
