"""Line-framed control channel for the Rust lab owner. No candidate handles escape."""
from dataclasses import replace
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from shutil import disk_usage
import sys
import time

# The owner starts a trusted script with -I -S, including for offline inspection.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from bt_adapter import cancelled, open_handle, select
from bt_isolated import guard
from bt_recheck import recheck, scan
from bt_readonly import Seed
from bt_resolve import resolve
from bt_discovery import Discovery, PrivateConflict, V4
from bt_strict import LIMITS, check, inspect


def receive():
    line = sys.stdin.buffer.readline(1 << 20)
    check(line.endswith(b"\n"), "request frame")
    return json.loads(line)


def reply(**fields):
    print(json.dumps(fields, separators=(",", ":")), flush=True)


def admit():
    request = receive()
    limits = replace(LIMITS, **{key: min(n, getattr(LIMITS, key))
                                for key, n in request["limits"].items()})
    n = request["size"]
    check(0 < n <= limits.metadata_bytes, "input size")
    raw = sys.stdin.buffer.read(n)
    check(len(raw) == n, "truncated input")
    if request["resolve"]:
        admitted = resolve(raw, cancelled, limits, request["route"])
    else:
        admitted = inspect(raw, limits)
    layout = admitted.layout
    storage = {"storage": "proc-fd-1"} if sys.platform == "linux" else {}
    reply(identity=list(admitted.identity), digest=list(sha256(admitted.raw).digest()),
          v1=bool(layout.v1), v2=bool(layout.v2), private=layout.private,
          reservable=len(layout.files) == 1 and layout.files[0].size > 2*layout.piece,
          files=[[f.path, f.size] for f in layout.files],
          trackers=[[url.decode("ascii") for url in tier] for tier in admitted.tiers], **storage)
    return admitted


def linux312_pin(name):
    return {"__init__.cpython-312-x86_64-linux-gnu.so":
            "444a6fe94c784d019efbdb7b3e84f6522231f6585777073ab2a801b2267e7db5",
            "libtorrent.so": "ead69db4cdadd4d963e6c70875c7111655e91233ba59b0d2bccb697dd4b6d66e"}.get(name)


def windows_pin(name):
    return {"__init__.cp313-win_amd64.pyd": "685dd66d501205b33e6aa70006e49ef8582e572ff0fec9fdf578216958d98ad7",
            "libtorrent.pyd": "41af8a1b7ae612d1ba04fd3ac8be57371e9f68e996d9991a41792e235ee10faf"}.get(name)


def binding(module=None):
    guard()
    path = Path(module if module is not None else sys.argv[1])
    pins = {(3, 10): "cc51236bc27249a9dd1b6fd681c52495b87b7d63425a1749d230e9e023f86d87",
            (3, 12): linux312_pin(path.name)}
    if sys.platform == "win32":
        pins = {(3, 13): windows_pin(path.name)}
    check(sha256(path.read_bytes()).hexdigest() == pins.get(sys.version_info[:2]), "module")
    spec = spec_from_file_location("libtorrent", path)
    lt = module_from_spec(spec)
    spec.loader.exec_module(lt)
    check(lt.__version__.startswith("2.1.3."), "libtorrent version")
    return lt


def wait_alert(session, kind, reason):
    deadline = time.monotonic() + 10
    while True:
        if any(isinstance(a, kind) for a in session.pop_alerts()):
            return
        check(time.monotonic() < deadline, reason)
        time.sleep(.01)


def peer_events(lt, session):
    # Boost.Python wraps pointers into the current alert queue. Only the
    # observations, never those wrappers, may survive the next pop.
    alerts = session.pop_alerts()
    disconnected = any(isinstance(a, (lt.peer_disconnected_alert, lt.peer_error_alert))
                       for a in alerts)
    return disconnected, any(isinstance(a, lt.peer_connect_alert) for a in alerts)


def remove_and_wait(lt, session, handle):
    session.pop_alerts()
    session.remove_torrent(handle)
    wait_alert(session, lt.torrent_removed_alert, "removal timeout")


def pause_and_flush(lt, session, handle, uploading=False):
    # Old alerts cannot acknowledge a new pause or an explicit disk barrier.
    session.pop_alerts()
    handle.pause()
    wait_alert(session, lt.torrent_paused_alert, "pause timeout")
    status = handle.status()
    check(status.flags & lt.torrent_flags.paused and not status.errc.value(), "pause failed")
    session.pop_alerts()
    handle.flush_cache()
    wait_alert(session, lt.cache_flushed_alert, "flush timeout")
    status = handle.status()
    check(status.flags & lt.torrent_flags.paused and not status.errc.value() and (uploading or not status.total_payload_upload),
          "flush failed")
    return status.total_payload_upload


def finished(lt, status, progress, layout, indices, wanted):
    # On a restart is_finished can describe a previously complete selection.
    # Do not let a paused or checking snapshot complete the new run.
    return (not (status.flags & lt.torrent_flags.paused) and status.state not in
            (status.checking_files, status.checking_resume_data) and status.is_finished and
            all(progress[indices[i]] == layout.files[i].size for i in wanted))


class Outage:
    """One public TCP file. Count new high water marks, never retransmitted bytes."""
    def __init__(self):
        self.useful = self.verified = 0
        self.last_block = self.last_piece = self.absent = None
        self.retry = self.attempt = 0

    @staticmethod
    def block(lt, session, host):
        blocked = lt.ip_filter()
        blocked.add_rule(host, host, 1)
        session.set_ip_filter(blocked)

    def arm(self, lt, session, handle, host):
        # The native peer scan runs independently of the owner's next poll.
        # Keep a disconnected entry ineligible past the 60 s slot deadline.
        # A permitted probe queues a fresh candidate after explicit eviction.
        session.apply_settings(dict(close_redundant_connections=False, min_reconnect_time=120))
        handle.set_flags(lt.torrent_flags.apply_ip_filter)
        self.reset_candidates(lt, session, host)

    def reset_candidates(self, lt, session, host):
        self.block(lt, session, host)
        session.set_ip_filter(lt.ip_filter())

    def disconnected(self, lt, session, host):
        self.block(lt, session, host)

    def sample(self, now, checking, peers, useful, verified, *, offered=False):
        if checking:
            self.last_block = self.absent = None
            return "none"
        if verified > self.verified:
            self.verified, self.last_piece = verified, now
        if useful > self.useful:
            self.useful, self.last_block = useful, now
            self.absent = None
            self.attempt = 0
        if self.last_block is None:
            self.last_block = now
        if peers:
            self.absent = None
        elif self.absent is None:
            self.absent = now
            self.retry = now + self.delay()
        if now-self.last_block >= 30:
            if self.absent is not None and now-self.absent >= 60:
                return "waiting_peers"
            if self.useful:
                return "after_progress"
            if not peers:
                return "connect_failed"
            return "connected_idle" if offered else "no_useful_pieces"
        return "none"

    def delay(self):
        # Only useful data resets the backoff. Handshakes can be short-lived.
        return (2, 4, 8, 16, 30, 60)[min(self.attempt, 5)]

    def dispatched(self, now):
        # A queued candidate is not a connection. Anchor subsequent delays
        # to the observed outgoing attempt, including a failed handshake.
        if self.absent is not None:
            self.retry = max(self.retry, now + self.delay())

    def probe(self, now):
        if self.absent is None or now < self.retry:
            return False
        self.attempt += 1
        self.retry = now + self.delay()
        return True


def carried_upload(carry, staging_id):
    check(type(carry) is list and len(carry) == 2 and carry[1] == staging_id and
          type(carry[0]) is int and 0 <= carry[0] < 1 << 64, "upload continuity")
    return carry[0]


def serve(admitted, outage_type=Outage):
    msg = receive()
    if msg["op"] == "shutdown":
        reply(retired=8)
        return
    route = msg["route"]
    check(msg["op"] == "prepare", "prepare")
    root = Path(msg["root"])
    lt = binding()
    layout = admitted.layout
    topic = layout.v2 if admitted.v2_topic else layout.v1 or layout.v2
    source = Discovery(route, topic[:20], admitted.tiers,
                       sum(f.size for f in layout.files))
    transport = msg["transport"]
    check(source.private_pair == layout.private or type(route) is int, "private consent")
    rate = msg.get("rate")
    limits = msg.get("seed")
    if limits is not None:
        check(type(limits) is list and len(limits) == 2 and
              all(type(n) is int and n >= 0 for n in limits) and rate is not None and
              source.total <= 4 << 20 and len(layout.files[0].path) == 1,
              "seed limits")
    history = msg.get("history")
    meta = root.stat()
    staging_id = sha256(repr((meta.st_dev, meta.st_ino)).encode("ascii")).hexdigest()
    carry = msg["carry"]
    if carry is not None:
        check(rate is not None and limits is None and history is None, "upload continuity")
        source.uploaded = carried_upload(carry, staging_id)
    if history is not None:
        check(limits is not None and type(history) is list and len(history) == 4 and history[3] == staging_id and
              all(type(n) is int and 0 <= n < 1 << 64 for n in history[:2]) and
              type(history[2]) is str and len(history[2]) == 64, "seed history")
        source.uploaded = history[0]
    uploading = rate is not None and history is None and carry is None
    last = (source.total-1)//layout.piece
    if rate is not None:
        check(type(rate) is int and 16384 <= rate <= 1048576 and not layout.private and
              type(route) is int and transport == "tcp" and len(layout.files) == 1 and
              last >= 2 and (not uploading or not root.joinpath(*layout.files[0].path).exists()), "upload grant")
    host = source.targets[0][1] if source.targets else V4
    check(all(t[1] == host for t in source.targets), "mixed address families")
    pins = None
    if sys.platform == "linux":
        from bt_pins import PinnedFiles
        lease = msg.get("lease")
        check(lease == [meta.st_dev, meta.st_ino], "staging identity")
        pins = PinnedFiles(root, layout, lease, fresh=uploading)
    session, handle, indices, count = open_handle(lt, admitted, root, transport, host, pins)
    fallback = transport == "mixed"
    baseline = source.uploaded

    def apply_selection():
        priorities = select(identity, admitted, wanted, indices, count)
        handle.prioritize_files(priorities)
        deadline = time.monotonic()+5
        while True:
            current = handle.get_file_priorities()
            if all(current[index] == priorities[index] for i, index in enumerate(indices)
                   if layout.files[i].size):
                break
            check(time.monotonic() < deadline, "selection timeout")
            time.sleep(.01)
        if uploading:
            # Never grant a payload slot to a handle allowed to fetch the final piece.
            handle.piece_priority(last, 0)
            check(handle.piece_priority(last) == 0 and not handle.have_piece(last), "reservation")
            handle.set_upload_limit(rate)
            # A peer may become a seed while announcing the next wanted piece.
            session.apply_settings(dict(unchoke_slots_limit=1, upload_rate_limit=rate,
                                        close_redundant_connections=False))

    def pause():
        nonlocal baseline
        sent = max(handle.status().total_payload_upload,
                   pause_and_flush(lt, session, handle, uploading))
        check(uploading or sent == 0, "unexpected upload")
        source.uploaded = max(source.uploaded, baseline+sent)
        baseline = source.uploaded

    def retire():
        nonlocal session, handle, uploading
        remove_and_wait(lt, session, handle)
        # Removal alone does not join the session thread. Drop the handle
        # and the last session reference before replying or switching peers.
        handle = None
        session = None
        uploading = False

    def reopen(switch, downloaded):
        nonlocal session, handle, indices, count, peer
        pause()
        retire()
        if switch:
            source.retire_tracker(downloaded)
            peer = source.start(downloaded)
        session, handle, indices, count = open_handle(lt, admitted, root, transport, host, pins)
        apply_selection()
        if outage is not None:
            outage.arm(lt, session, handle, host)
        handle.resume()
        connect(peer)

    def restore_upload():
        # This fresh handle has no peer list, tracker or payload slots. Check
        # staging before granting a new slot, even on an immediate resume.
        nonlocal uploading
        session.pop_alerts()
        handle.force_recheck()
        handle.resume()
        wait_alert(session, lt.torrent_checked_alert, "resume check timeout")
        pause_and_flush(lt, session, handle)
        status = handle.status()
        check(status.state not in (status.checking_files, status.checking_resume_data) and
              not status.num_peers and not handle.have_piece(last), "resume reservation")
        if status.num_pieces < last:
            uploading = True
            apply_selection()

    def connect(peer):
        if peer is None:
            return
        # Preserve the binding's default flags and set pex_lt_v2 for a v2-only topic.
        if admitted.v2_topic:
            handle.connect_peer(peer, 0, 0x8d)
        else:
            handle.connect_peer(peer)

    peer = None
    resume_upload = carry is not None
    waiting = None
    outage = None
    limited = False
    running = False
    retry = 0
    wanted = []
    seed = None
    scanning = None
    checked = False
    try:
        if carry is not None:
            # Do not echo HAVE for pieces the returning peer already advertised.
            # The uploading handle is retired as soon as the reservation is reached.
            session.apply_settings(dict(send_redundant_have=False))
        if history is not None:
            # Reopen the private staging data offline. No endpoint or resume blob
            # is passed to the native handle. A mismatch cannot start a download.
            identity, wanted = admitted.identity, [0]
            recheck(root, layout, cancelled, pins)
            apply_selection()
            handle.resume()
            deadline = time.monotonic()+8
            while not handle.status().is_seeding:
                check(not handle.status().errc.value() and time.monotonic() < deadline,
                      "offline restart")
                time.sleep(.02)
            pause_and_flush(lt, session, handle)
            checked = True
        if pins is not None:
            pins.verify()
        reply(staging_id=staging_id)
        while True:
            msg = receive()
            op = msg["op"]
            if pins is not None:
                pins.verify()
            if op == "shutdown":
                check(not running, "pause before shutdown")
                break
            if scanning is not None:
                check(op in ("check_next", "check_abort"), "scan in progress")
                if op == "check_abort":
                    scanning.close()
                    scanning = None
                    reply()
                    continue
            if history is not None:
                check(op in ("seed", "seed_sample", "stop_seed"), "resume only")
            if seed is not None:
                if op == "seed_sample":
                    reply(staging_id=staging_id, **seed.counters())
                    continue
                check(op == "stop_seed", "terminal seed")
                seed.close()
            elif op == "seed":
                check(limits is not None and not running and checked and not uploading and
                      wanted == [0] and handle.status().is_seeding, "incomplete seed")
                published = Path(msg["published"])
                check(published.is_absolute() and ".." not in published.parts and
                      not root.samefile(published), "published root")
                seed = Seed(lt, session, handle, layout, source, published, rate, limits, history)
            elif op == "run":
                checked = False
                check(not running, "already running")
                wanted = msg["files"]
                identity = bytes(msg["identity"])
                apply_selection()
                if resume_upload:
                    restore_upload()
                    resume_upload = False
                wait_empty = type(route) is int and not layout.private and transport == "tcp"
                outage = outage_type() if wait_empty and limits is None and len(layout.files) == 1 else None
                if outage is not None:
                    check(disk_usage(root).free >= 16384, "no storage credit")
                    outage.arm(lt, session, handle, host)
                peer = source.start(handle.status().total_wanted_done, wait_empty=wait_empty)
                if wait_empty and peer is None:
                    # Do not let a previous selection's native peer list bypass the wait.
                    waiting = time.monotonic()
                else:
                    handle.resume()
                    connect(peer)
                last_payload = handle.status().total_payload_download
                last_change = time.monotonic()
                running = True
                retry = time.monotonic()+1
            elif op == "sample":
                status = handle.status()
                check(not status.errc.value() and (uploading or not status.total_payload_upload),
                      "session error")
                # A pressure pause has already folded this handle into the baseline.
                # Its native statistics are still visible until a resume or retirement.
                if uploading and running and not limited:
                    check(handle.piece_priority(last) == 0 and not handle.have_piece(last),
                          "reservation lost")
                    source.uploaded = max(source.uploaded, baseline+status.total_payload_upload)
                progress = handle.file_progress(lt.torrent_handle.piece_granularity)
                observed = msg["files"]
                done = running and finished(lt, status, progress, layout, indices, wanted)
                if running and not done and outage is not None:
                    # Latch storage exhaustion until the owner drains this grant.
                    # Never probe or penalize a peer while blocked on local storage.
                    if not limited and disk_usage(root).free < 16384:
                        if waiting is None:
                            pause()
                        else:
                            # An empty tracker list already holds the handle paused.
                            waiting = None
                        limited = True
                    if limited:
                        drained = handle.status()
                        check(drained.flags & lt.torrent_flags.paused and not drained.num_peers and
                              not drained.errc.value(), "storage drain")
                        reply(verified=handle.file_progress(lt.torrent_handle.piece_granularity)[indices[0]],
                              peers=0, uploaded=source.uploaded, done=False, stall="local_limited")
                        continue
                if waiting is not None:
                    check(running and status.flags & lt.torrent_flags.paused and not status.num_peers,
                          "unexpected transfer while waiting")
                    source.refresh_failed(status.total_wanted_done)
                    if source.candidates:
                        peer = source.candidates.pop(0)
                        waiting = None
                        handle.resume()
                        connect(peer)
                        retry = time.monotonic()+1
                elif running and not done:
                    cutoff = uploading and status.num_pieces == last
                    switch = source.refresh_failed(status.total_wanted_done)
                    if switch is False:
                        # Keep live transfers, but retry only the latest approved list.
                        peer = None
                    if cutoff or switch:
                        reopen(switch, status.total_wanted_done)
                        retry = time.monotonic()+1
                if running and not done and fallback:
                    now = time.monotonic()
                    if status.total_payload_download != last_payload:
                        last_payload = status.total_payload_download
                        last_change = now
                    elif now-last_change >= 3:
                        # Retire an established but black-holed uTP path as well as a lost SYN.
                        pause_and_flush(lt, session, handle)
                        session.apply_settings(dict(enable_outgoing_utp=False))
                        handle.resume()
                        connect(peer)
                        retry = now+1
                        fallback = False
                disconnected, dispatched = peer_events(lt, session)
                stall = "none"
                peers = status.num_peers
                now = time.monotonic()
                probe = now >= retry
                if waiting is not None:
                    if now-waiting >= 30:
                        stall = "no_candidates"
                elif running and not done and outage is not None:
                    checking = status.state in (status.checking_files, status.checking_resume_data)
                    paused = bool(status.flags & lt.torrent_flags.paused)
                    useful = handle.file_progress()[indices[0]]
                    # A reconnect attempt without a completed handshake is not a source.
                    pending = lt.peer_info.handshake | lt.peer_info.connecting
                    established = [p for p in handle.get_peer_info() if not (p.flags & pending)]
                    peers = len(established)
                    stall = outage.sample(now, checking or paused, peers,
                                          useful, progress[indices[0]],
                                          offered=any(p.num_pieces for p in established))
                    # connect_peer adds the endpoint to a native retry list. Evict
                    # the disconnected peer from this single-handle session until
                    # the next probe. The binding does not expose clear_peers.
                    if not peers and disconnected:
                        outage.disconnected(lt, session, host)
                    if dispatched:
                        outage.dispatched(now)
                    probe = not status.num_peers and stall != "waiting_peers" and outage.probe(now)
                if running and not done and waiting is None and not status.num_peers and probe:
                    if source.candidates:
                        peer = source.candidates.pop(0)
                    if outage is not None and peer is not None:
                        # connect_peer queues a candidate. Queue while drained so
                        # the resume boost can dispatch it immediately instead
                        # of waiting for the session's periodic peer scan.
                        pause()
                        outage.reset_candidates(lt, session, host)
                        connect(peer)
                        handle.resume()
                    else:
                        connect(peer)
                    retry = time.monotonic()+1
                reply(verified=sum(progress[indices[i]] for i in observed),
                      peers=peers, uploaded=source.uploaded, done=done,
                      stall=stall)
                continue
            elif op == "pause":
                check(running, "not running")
                if limited:
                    limited = False
                elif waiting is None:
                    pause()
                else:
                    # No resume was issued. An already paused handle emits no new pause alert.
                    status = handle.status()
                    check(status.flags & lt.torrent_flags.paused and not status.num_peers and
                          not status.errc.value(), "waiting pause")
                    waiting = None
                downloaded = handle.status().total_wanted_done
                resume_upload = uploading
                if source.private_pair or uploading:
                    # Even a failed started event on resume may select another tracker.
                    # Never reactivate an old peer list or a previous upload grant.
                    retire()
                    session, handle, indices, count = open_handle(lt, admitted, root, transport, host, pins)
                source.stop(downloaded)
                running = False
                if pins is not None:
                    pins.verify()
            elif op in ("recheck", "check_next"):
                check(not running, "pause first")
                if op == "recheck":
                    checked = False
                    scanning = scan(root, layout, cancelled, pins)
                check(scanning is not None, "scan not started")
                progress = next(scanning, None)
                if progress is None:
                    scanning = None
                    checked = True
                reply(read=progress)
                continue
            else:
                raise ValueError("unknown request")
            reply()
    finally:
        try:
            if scanning is not None:
                scanning.close()
            if seed is not None:
                seed.close()
                seed = None
            if handle is not None:
                retire()
        finally:
            source.stop()
    # Never recycle a mapped descriptor while a native session could reopen it.
    # On a failed drain the disposable process keeps the pins until exit.
    if pins is not None:
        pins.verify()
        pins.close()
    reply(retired=8)


def main(outage_type=Outage):
    try:
        value = admit()
    except InterruptedError:
        reply(error="cancelled")
    except PrivateConflict:
        reply(error="private")
    except (OSError, ValueError):
        reply(error="invalid")
    else:
        try:
            serve(value, outage_type)
        except InterruptedError:
            reply(error="cancelled")
        except (RuntimeError, ValueError, OSError):
            reply(error="failed")


if __name__ == "__main__":
    main()
