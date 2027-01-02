"""Disposable lab process. Load the pinned native binding only after admission."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
import time

from bt_isolated import guard
from bt_recheck import recheck
from bt_resolve import PEER, resolve
from bt_strict import LIMITS, check, inspect


def cancelled():
    return Path("cancel").exists()


def mapping(lt, ti, layout):
    check(ti.info_section() == layout.info, "binding changed info")
    ids = ti.info_hashes()
    check(str(ids.v1) == (layout.v1 or bytes(20)).hex() and
          str(ids.v2) == (layout.v2 or bytes(32)).hex(), "binding changed topics")
    fs = ti.layout()
    indices = []
    for i in range(fs.num_files()):
        if fs.file_flags(i) & lt.file_storage.flag_pad_file:
            continue
        check(len(indices) < len(layout.files), "extra file")
        file = layout.files[len(indices)]
        check(Path(fs.file_path(i)).parts == file.path and fs.file_size(i) == file.size,
              "binding changed layout")
        indices.append(i)
    check(len(indices) == len(layout.files), "missing file")
    return indices, fs.num_files()


def select(identity, admitted, wanted, indices, count):
    check(identity == admitted.identity and wanted and len(set(wanted)) == len(wanted),
          "selection")
    priorities = [0]*count
    for i in wanted:
        check(type(i) is int and 0 <= i < len(indices), "file id")
        priorities[indices[i]] = 4
    return priorities


def open_handle(lt, admitted, root, transport="tcp", host="127.0.0.1", pins=None):
    layout = admitted.layout
    params = lt.load_torrent_buffer(admitted.raw)
    indices, count = mapping(lt, params.ti, layout)
    f = lt.torrent_flags
    params.flags = (f.disable_dht | f.disable_lsd | f.disable_pex | f.override_trackers |
                    f.override_web_seeds | f.default_dont_download | f.paused)
    params.trackers = []
    params.tracker_tiers = []
    if pins is None:
        params.save_path = str(root.resolve())
    else:
        names = pins.configure(params, indices)
    check(transport in ("tcp", "utp", "mixed") and host in ("127.0.0.1", "::1"), "transport")
    check(transport == "tcp" or (not layout.private and host == "127.0.0.1"), "uTP profile")
    session = lt.session(dict(
        enable_dht=False, enable_lsd=False, enable_upnp=False, enable_natpmp=False,
        listen_interfaces="" if transport == "tcp" else "127.0.0.1:19300",
        max_retry_port_bind=0, listen_system_port_fallback=False, outgoing_interfaces=host,
        enable_incoming_tcp=False, enable_outgoing_tcp=transport != "utp",
        enable_outgoing_utp=transport != "tcp", enable_incoming_utp=False,
        unchoke_slots_limit=0, out_enc_policy=2, allow_multiple_connections_per_ip=True,
        min_reconnect_time=1, alert_mask=lt.alert.category_t.all_categories,
    ))
    # Include loopback peers in the global limits without the local exemption.
    classes = lt.ip_filter()
    mask = 1 << int(lt.session.global_peer_class_id)
    classes.add_rule("0.0.0.0", "255.255.255.255", mask)
    classes.add_rule("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", mask)
    session.set_peer_class_filter(classes)
    handle = session.add_torrent(params)
    if pins is not None:
        mapped = handle.get_renamed_files()
        check(mapped.export_filenames(params.ti.layout()) == names, "native mapping changed")
    return session, handle, indices, count


def transfer(lt, admitted):
    layout = admitted.layout
    session, handle, indices, count = open_handle(lt, admitted, Path("payload"))
    deadline = time.monotonic() + (90 if len(indices) == 1 else 14)
    try:
        # Keep one handle, including during subset expansion. No resume blob.
        all_ids = list(range(len(indices)))
        groups = [[1], all_ids] if len(indices) > 1 else [all_ids]
        for wanted in groups:
            priorities = select(admitted.identity, admitted, wanted, indices, count)
            if cancelled():
                raise InterruptedError
            handle.prioritize_files(priorities)
            # Priority changes are asynchronous. Wait for the new selection before resume.
            while True:
                current = handle.get_file_priorities()
                if all(current[index] == priorities[index] for i, index in enumerate(indices)
                       if layout.files[i].size):
                    break
                if cancelled():
                    raise InterruptedError
                check(time.monotonic() < deadline, "selection timeout")
                time.sleep(.01)
            Path("expanded" if len(wanted) == len(indices) else "selected").touch()
            handle.resume()
            retry = 0
            while True:
                if cancelled():
                    raise InterruptedError
                check(time.monotonic() < deadline, "transfer timeout")
                status = handle.status()
                if not status.num_peers and time.monotonic() > retry:
                    handle.connect_peer(PEER)
                    retry = time.monotonic()+1
                check(not status.errc.value() and not status.total_payload_upload, "session error")
                progress = handle.file_progress(lt.torrent_handle.piece_granularity)
                if status.is_finished and all(
                    progress[indices[i]] == layout.files[i].size for i in wanted
                ):
                    break
                session.pop_alerts()
                time.sleep(.02)
            handle.pause()
            while not any(isinstance(a, lt.torrent_paused_alert) for a in session.pop_alerts()):
                check(time.monotonic() < deadline, "pause timeout")
                time.sleep(.01)
            if len(wanted) < len(indices):
                file = layout.files[wanted[0]]
                digest = sha256()
                with Path("payload", *file.path).open("rb") as source:
                    for part in iter(lambda: source.read(65536), b""):
                        if cancelled():
                            raise InterruptedError
                        digest.update(part)
                    check(source.tell() == file.size, "subset size")
                print("subset", digest.hexdigest(), flush=True)
        recheck("payload", layout, cancelled)
        if cancelled():
            raise InterruptedError
        print("staged", flush=True)
    finally:
        session.remove_torrent(handle)


def main():
    guard()
    with Path("input").open("rb") as source:
        raw = source.read(LIMITS.metadata_bytes+1)
    try:
        admitted = resolve(raw, cancelled) if raw.startswith(b"magnet:") else inspect(raw)
        check(not admitted.layout.private, "tracker required")
    except ValueError:
        print("rejected")
        return
    except InterruptedError:
        print("cancelled")
        return
    if cancelled():
        print("cancelled")
        return
    print("admitted", sha256(admitted.raw).hexdigest(), flush=True)
    # Load the exact extension, never a package selected via sys.path.
    module = Path(sys.argv[1])
    check(sha256(module.read_bytes()).hexdigest() == sys.argv[2], "binding changed")
    spec = spec_from_file_location("libtorrent", module)
    lt = module_from_spec(spec)
    spec.loader.exec_module(lt)
    check(lt.__version__.startswith("2.1.3."), "libtorrent version")
    transfer(lt, admitted)


if __name__ == "__main__":
    main()
