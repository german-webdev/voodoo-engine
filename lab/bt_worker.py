"""Line-framed control channel for the Rust lab owner. No candidate handles escape."""
from dataclasses import replace
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys
import time

# The owner starts a trusted script with -I -S, including for offline inspection.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from bt_adapter import cancelled, open_handle, select
from bt_isolated import guard
from bt_recheck import recheck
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
    reply(identity=list(admitted.identity), digest=list(sha256(admitted.raw).digest()),
          v1=bool(layout.v1), v2=bool(layout.v2), private=layout.private,
          files=[[f.path, f.size] for f in layout.files],
          trackers=[[url.decode("ascii") for url in tier] for tier in admitted.tiers])
    return admitted


def binding(module=None):
    guard()
    pins = {(3, 10): "cc51236bc27249a9dd1b6fd681c52495b87b7d63425a1749d230e9e023f86d87",
            (3, 12): "444a6fe94c784d019efbdb7b3e84f6522231f6585777073ab2a801b2267e7db5"}
    if sys.platform == "win32":
        pins = {(3, 13): "685dd66d501205b33e6aa70006e49ef8582e572ff0fec9fdf578216958d98ad7"}
    path = Path(module if module is not None else sys.argv[1])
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


def pause_and_flush(lt, session, handle):
    # Old alerts cannot acknowledge a new pause or an explicit disk barrier.
    session.pop_alerts()
    handle.pause()
    wait_alert(session, lt.torrent_paused_alert, "pause timeout")
    status = handle.status()
    check(status.paused and not status.errc.value(), "pause failed")
    session.pop_alerts()
    handle.flush_cache()
    wait_alert(session, lt.cache_flushed_alert, "flush timeout")
    status = handle.status()
    check(status.paused and not status.errc.value() and not status.total_payload_upload,
          "flush failed")


def finished(status, progress, layout, indices, wanted):
    # On a restart is_finished can describe a previously complete selection.
    # Do not let a paused or checking snapshot complete the new run.
    return (not status.paused and status.state not in
            (status.checking_files, status.checking_resume_data) and status.is_finished and
            all(progress[indices[i]] == layout.files[i].size for i in wanted))


def serve(admitted):
    msg = receive()
    if msg["op"] == "shutdown":
        reply()
        return
    route = msg["route"]
    check(msg["op"] == "prepare" and (not admitted.layout.private or type(route) is int), "prepare")
    root = Path(msg["root"])
    lt = binding()
    layout = admitted.layout
    topic = layout.v2 if admitted.v2_topic else layout.v1 or layout.v2
    source = Discovery(route, topic[:20], admitted.tiers,
                       sum(f.size for f in layout.files))
    host = source.targets[0][1] if source.targets else V4
    check(all(t[1] == host for t in source.targets), "mixed address families")
    session, handle, indices, count = open_handle(lt, admitted, root, msg["transport"], host)
    fallback = msg["transport"] == "mixed"
    def connect(peer):
        # Preserve the binding's default flags and set pex_lt_v2 for a v2-only topic.
        if admitted.v2_topic:
            handle.connect_peer(peer, 0, 0x8d)
        else:
            handle.connect_peer(peer)

    peer = None
    running = False
    retry = 0
    wanted = []
    try:
        reply()
        while True:
            msg = receive()
            op = msg["op"]
            if op == "shutdown":
                break
            if op == "run":
                check(not running, "already running")
                wanted = msg["files"]
                priorities = select(bytes(msg["identity"]), admitted, wanted, indices, count)
                handle.prioritize_files(priorities)
                deadline = time.monotonic()+5
                while True:
                    current = handle.get_file_priorities()
                    if all(current[index] == priorities[index] for i, index in enumerate(indices)
                           if layout.files[i].size):
                        break
                    check(time.monotonic() < deadline, "selection timeout")
                    time.sleep(.01)
                peer = source.start(handle.status().total_wanted_done)
                handle.resume()
                connect(peer)
                last_payload = handle.status().total_payload_download
                last_change = time.monotonic()
                running = True
                retry = time.monotonic()+1
            elif op == "sample":
                status = handle.status()
                check(not status.errc.value() and not status.total_payload_upload, "session error")
                progress = handle.file_progress(lt.torrent_handle.piece_granularity)
                observed = msg["files"]
                done = running and finished(status, progress, layout, indices, wanted)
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
                if running and not done and not status.num_peers and time.monotonic() >= retry:
                    if source.candidates:
                        peer = source.candidates.pop(0)
                    connect(peer)
                    retry = time.monotonic()+1
                session.pop_alerts()
                reply(verified=sum(progress[indices[i]] for i in observed),
                      peers=status.num_peers, uploaded=status.total_payload_upload, done=done)
                continue
            elif op == "pause":
                check(running, "not running")
                pause_and_flush(lt, session, handle)
                source.stop(handle.status().total_wanted_done)
                running = False
            elif op == "recheck":
                check(not running, "pause first")
                recheck(root, layout, cancelled)
            else:
                raise ValueError("unknown request")
            reply()
    finally:
        session.remove_torrent(handle)
        source.stop()
    reply()


if __name__ == "__main__":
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
            serve(value)
        except InterruptedError:
            reply(error="cancelled")
        except (RuntimeError, ValueError, OSError):
            reply(error="failed")
