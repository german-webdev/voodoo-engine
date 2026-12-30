"""Six peer outages under a single Rust owner, observed for 30 minutes."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import tempfile
from time import monotonic_ns, sleep

from bt_generate import generate
from bt_isolated import guard
from bt_network import observe
from bt_outage import PREFIX, connected, fixture, verify_retries
from bt_perf import Link, NAME, NS, TOTAL, until
from bt_perf_watch import sample
from bt_policy import tracker
from bt_routes import Listener, bind
from bt_verify import B, P, expected, require, verify
from bt_wire import HEADER, HOST, SEED, bencode, send, take
from verify import blocks

OTHER = "ve-policy.bin"
BREAKS = 6
ROLES = 2*BREAKS+1
GROUP = PREFIX//P


def offset(epoch):
    require(1 <= epoch <= BREAKS, "cycle")
    return (155+(epoch-1)*300)*NS


class Endpoint(Listener):
    """One tracker and peer pair per task type. Attribute by the full announce sequence."""
    def __init__(self, stack, roles, events, phases, wd, port, queued, http):
        super().__init__(bind(stack, HOST, port), roles[0][1], HOST)
        self.roles, self.events, self.phases = roles, events, phases
        self.wd, self.queued, self.http = wd, queued, http
        self.topic_port = 19082+queued

    def accept(self):
        conn, peer = self.sock.accept()
        try:
            index = len(self.events)//2
            epoch = index//2+1
            require(peer[0] == HOST and index < ROLES and self.queued == index%2, "wrong task")
            if self.queued:
                require((self.wd/f"released-{epoch}").exists() and
                        not (self.wd/f"queued-{epoch}").exists(), "queue outside slot")
            elif epoch > 1:
                require((self.wd/f"available-{epoch-1}").exists(), "return before permission")
            self.roles[index][1].add(peer[1])
            phase = self.phases[index]
            if self.http:
                phase.setdefault("announce", monotonic_ns())
                return conn, peer
            require(len(self.events)%2 and self.events[-1] == (self.topic_port, b"started", 0),
                    "missing approved referral")
            phase.setdefault("connect", monotonic_ns())
            return Link(conn, phase, phase["sent"]), peer
        except Exception:
            conn.close()
            raise


def segment(peer, topic, data, epoch, due, done, wd):
    """Advertise a single new piece at a time to keep the stream useful until loss."""
    from bt_admission import frames
    peer.sock.settimeout(20)
    conn, _ = peer.accept()
    with conn:
        conn.settimeout(15)
        request = take(conn, 68)
        require(request[:20] == HEADER and request[28:48] == topic, "topic")
        conn.sendall(HEADER+bytes(8)+topic+SEED)
        first = (epoch-1)*GROUP
        send(conn, b"\5"+(1 << (TOTAL//P-first-1)).to_bytes(TOTAL//P//8, "big"))
        send(conn, b"\1")
        start = monotonic_ns()
        require(start < due-120*NS, "late cycle start")
        messages = frames(conn, [])
        for piece in range(GROUP):
            index = first+piece
            if piece:
                until(start+(due-start)*piece//(GROUP-1))
                send(conn, b"\4"+pack("!I", index))
            seen = set()
            for message in messages:
                require(message[:1] != b"\7", "unexpected upload")
                if message[:1] != b"\6":
                    continue
                i, pos, n = unpack("!III", message[1:])
                require(i == index and n == B and pos < P and pos%B == 0 and pos not in seen,
                        "unexpected piece request")
                seen.add(pos)
                at = i*P+pos
                send(conn, b"\7"+message[1:9]+data[at:at+B])
                if len(seen)*B == P:
                    break
            require(len(seen)*B == P, "incomplete piece")
        while not (wd/f"prefix-{epoch}").exists():
            require(not done.done() and monotonic_ns() < due+4*NS, "missing prefix")
            sleep(.002)
        connected(conn.sock)
    closed = monotonic_ns()
    require(due <= closed < due+NS, "missed interruption")
    return closed


def absence(peer, epoch, lost, done, wd, data, small):
    retries = []
    peer.sock.settimeout(.05)
    while monotonic_ns()-lost < 120*NS:
        require(not done.done(), "premature exit")
        try:
            conn, remote = peer.sock.accept()
        except TimeoutError:
            continue
        with conn:
            require(remote[0] == HOST and not (wd/f"released-{epoch}").exists(), "late retry")
            peer.roles[2*epoch-2][1].add(remote[1])
            retries.append((monotonic_ns()-lost)/NS)
    verify_retries(retries)
    require((wd/f"queued-{epoch}").exists(), "missing queue transfer")
    require((wd/f"other-{epoch}"/OTHER).read_bytes() == small, "queued bytes")
    with (wd/"payload"/NAME).open("rb") as f:
        require(f.read(epoch*PREFIX) == data[:epoch*PREFIX], "lost prefix")
    now = monotonic_ns()
    require(lost+120*NS <= now < lost+121*NS, "late availability")
    peer.phases[2*epoch]["allowed"] = now
    (wd/f"available-{epoch}").touch(exist_ok=False)


def report(answer, times, phases, resources):
    cpu, rss, handles, observations = resources
    record = dict(cpu_us=cpu, rss=rss, handles=handles, observations=observations)
    require(1800*NS <= times["finished"]-times["add"] < 1810*NS, "trial duration")
    require(times["finished"] <= times["checked"] and
            phases[-1]["last"] <= times["finished"], "verification order")
    record["elapsed_us"] = (times["finished"]-times["add"])//1000
    record["checked_us"] = (times["checked"]-times["add"])//1000
    for index, phase in enumerate(phases):
        begin = 0 if index%2 else index//2*PREFIX
        end = 3*P if index%2 else (TOTAL if index == ROLES-1 else begin+PREFIX)
        require(phase["sent"] == set(range(begin, end, B)) and
                phase["announce"] <= phase["connect"] <= phase["payload"] <= phase["piece"]
                <= phase["last"], "phase evidence")
    previous = 0
    for epoch in range(1, BREAKS+2):
        require(answer[0] == "phase" and all(v.isdecimal() for v in answer[1:11]), "timing")
        start, ready, selected, grant, discovery, first, prefix, stall, wait, drain = map(int, answer[1:11])
        answer = answer[11:]
        require(start >= previous and 0 < ready <= selected <= grant <= discovery <= first
                <= wait <= drain, "owner order")
        previous = start+drain
        phase = phases[2*epoch-2]
        allowed = times["add"] if epoch == 1 else phase["allowed"]
        first_at = times["first-1" if epoch == 1 else f"again-{epoch}"]
        delay = (first_at-allowed+999)//1000
        require(allowed <= phase["announce"] and phase["piece"] <= first_at <= phase["last"]
                and first <= delay, "first piece witness")
        record[f"first_{epoch}_us"] = delay
        record[f"ready_{epoch}_us"] = ready
        record[f"select_{epoch}_us"] = selected-ready
        record[f"grant_{epoch}_us"] = grant-selected
        record[f"allowed_{epoch}_us"] = (allowed-times["add"])//1000
        record[f"announce_{epoch}_us"] = (phase["announce"]-allowed)//1000
        record[f"connect_{epoch}_us"] = (phase["connect"]-allowed)//1000
        record[f"discovery_{epoch}_us"] = discovery-grant
        if epoch <= BREAKS:
            lost = phase["lost"]
            other = phases[2*epoch-1]
            require(first <= prefix and 29_000_000 <= stall-prefix < 31_000_000 and
                    60_000_000 <= wait-prefix <= drain-prefix < 61_000_000, "release deadline")
            scheduled = times["add"]+offset(epoch)
            require(scheduled <= lost < scheduled+NS and
                    lost+120*NS <= phases[2*epoch]["allowed"] < lost+121*NS, "outage window")
            # The last HAVE cannot leave before scheduled. The prefix marker and close
            # follow within the same second. Never allow an early queue grant just
            # because the owner wrote a release marker.
            require(lost >= phase["last"] and scheduled+60*NS <= other["announce"] <= other["last"]
                    < phases[2*epoch]["allowed"], "queue handoff")
            record[f"stall_{epoch}_us"] = stall-prefix
            record[f"release_{epoch}_us"] = drain-prefix
            record[f"queued_announce_{epoch}_us"] = (other["announce"]-lost)//1000
            record[f"queue_{epoch}_us"] = (other["last"]-lost)//1000
            record[f"loss_{epoch}_us"] = (lost-times["add"])//1000
        else:
            require(not prefix and not stall and start+drain <= 1_800_000_000, "late completion")
    require(len(answer) == 4 and answer[0] == "poll", "missing poll data")
    record["polls"], record["missed"], record["late_us"] = map(int, answer[1:])
    require(record["polls"] > 0 and min(record["late_us"], record["missed"]) >= 0, "poll data")
    record["worst_us"] = max(record[f"first_{epoch}_us"] for epoch in range(2, BREAKS+2))
    return record


def verify_trees(wd, data, small):
    for i in range(BREAKS+1):
        root, name, payload = ((wd/f"other-{i}", OTHER, small) if i else (wd/"payload", NAME, data))
        path = root/name
        require(list(root.iterdir()) == [path] and path.stat().st_size == len(payload), "verified tree")
        received = path.read_bytes()
        require(received == payload and sha256(received).digest() == sha256(payload).digest(),
                "verified bytes")


def cycles(cmd, inputs, seed, kind):
    guard()
    large = expected(inputs, NAME)
    data = large[NAME.encode()]
    verify((inputs/f"{NAME}-{kind}-open.torrent").read_bytes(), large, NAME, kind, False)
    small = b"".join(blocks(3*P))
    generate(inputs, OTHER, {OTHER: small}, (kind,))
    main, topic = fixture(inputs, NAME, kind, 19082)
    queued, second = fixture(inputs, OTHER, kind, 19083)
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack, ThreadPoolExecutor(5) as pool:
        wd = Path(work)
        for key, top in (("input", main), ("second", queued)):
            (wd/key).write_bytes(bencode(top))
        (wd/"expanded").touch()
        (wd/"payload").mkdir()
        for epoch in range(1, BREAKS+1):
            (wd/f"other-{epoch}").mkdir()
        roles = [({("TCP", "connect", HOST, p+i%2) for p in (19082, 19203)}, set())
                 for i in range(ROLES)]
        allowed = set().union(*(dest for dest, _ in roles))
        phases = [dict(sent=set()) for _ in range(ROLES)]
        events, times, done = [], {}, Future()

        def endpoint(port, other, http):
            return Endpoint(stack, roles, events, phases, wd, port, other, http)

        peer = endpoint(19203, False, False)
        alternate = endpoint(19204, True, False)

        def transfer():
            for epoch in range(1, BREAKS+1):
                while "add" not in times:
                    require(not done.done(), "missing start")
                    sleep(.005)
                due = times["add"]+offset(epoch)
                lost = segment(peer, topic, data, epoch, due, done, wd)
                phases[2*epoch-2]["lost"] = lost
                absence(peer, epoch, lost, done, wd, data, small)
                print("Cycle return permitted", epoch, flush=True)
            peer.sock.settimeout(.1)
            seed(peer, done, main, large, [], wd, None, set())

        def verify_output():
            verify_trees(wd, data, small)

        jobs = [pool.submit(tracker, endpoint(19082, False, True), done, topic, 19082, 19203, events),
                pool.submit(tracker, endpoint(19083, True, True), done, second, 19083, 19204, events),
                pool.submit(transfer),
                pool.submit(seed, alternate, done, queued, {OTHER.encode(): small}, [], wd, None, set())]
        markers = ("first-1", *(f"again-{e}" for e in range(2, BREAKS+2)))
        watch = pool.submit(sample, wd, done, times, ROLES, verify_output, markers=markers)
        try:
            answer = observe([*cmd, "--perf-long"], wd, allowed, set(), 1870, workers=ROLES,
                             by_worker=roles)
        finally:
            done.set_result(True)
            for job in jobs:
                job.result()
            resources = watch.result()
        verify_output()  # Repeat after process exit and all witnesses have joined.
        require(events == [(19082+i%2, action, 0) for i in range(ROLES)
                           for action in (b"started", b"stopped")], "slot order")
        return report(answer, times, phases, resources)
