"""One BT-11 trial, through the pinned Python binding, in a disposable process."""
from pathlib import Path
import sys
import time

from bt_isolated import guard
from bt_verify import require


def trial(lt):
    require(lt.__version__.startswith("2.1.3."), "libtorrent version")
    raw = Path("input").read_bytes()
    magnet = raw.startswith(b"magnet:")
    try:
        p = lt.parse_magnet_uri(raw.decode()) if magnet else lt.load_torrent_buffer(raw)
    except RuntimeError:
        print("rejected")
        return
    session = lt.session(dict(
        enable_dht=False, enable_lsd=False, enable_upnp=False, enable_natpmp=False,
        listen_interfaces="", outgoing_interfaces="127.0.0.1",
        enable_incoming_tcp=False, enable_outgoing_utp=False, enable_incoming_utp=False,
        out_enc_policy=2, close_redundant_connections=False, min_reconnect_time=1,
        alert_mask=lt.alert.category_t.all_categories,
    ))
    f = lt.torrent_flags
    p.flags = (f.disable_dht | f.disable_lsd | f.disable_pex | f.override_trackers |
               f.override_web_seeds | f.default_dont_download | f.paused)
    p.trackers = []
    p.tracker_tiers = []
    p.save_path = str(Path("payload").resolve())
    h = session.add_torrent(p)
    start = time.monotonic()
    h.resume()
    if magnet:
        h.connect_peer(("127.0.0.1", 19200))
    while not h.status().has_metadata:
        if any(isinstance(a, lt.metadata_failed_alert) for a in session.pop_alerts()):
            print("metadata-failed")
            return
        require(time.monotonic() - start < 8, "metadata timeout")
        time.sleep(.02)
    elapsed = int((time.monotonic() - start) * 1000)
    ids = h.info_hashes()
    print("listed", elapsed, ids.v1, ids.v2, flush=True)
    if Path("transfer").exists():
        resumed = None
        fs = h.torrent_file().layout()
        names = [Path(fs.file_path(i)).name for i in range(fs.num_files())]
        groups = [["b.bin"], ["a.bin", "b.bin", "c.bin"]]
        if "tail" in names:
            groups = [["empty", "short", "tail"]]
        for wanted in groups:
            Path("selected").touch()
            h.prioritize_files([4 if name in wanted else 0 for name in names])
            size = sum(fs.file_size(names.index(name)) for name in wanted)
            h.connect_peer(("127.0.0.1", 19200))
            while True:
                if Path("offline").exists():
                    Path("offline").unlink()
                    resumed = time.monotonic()
                    h.connect_peer(("127.0.0.1", 19200))
                progress = h.file_progress()
                if h.status().is_finished and all(
                    progress[i] == fs.file_size(i) for i, name in enumerate(names) if name in wanted
                ):
                    break
                require(time.monotonic() - start < 12, "transfer timeout")
                time.sleep(.02)
            print("complete", size, flush=True)
            if "tail" in names and not Path("restart").exists():
                require(resumed is not None, "missing return notification")
                print("return-ms", int((time.monotonic() - resumed) * 1000))
    session.remove_torrent(h)


if __name__ == "__main__":
    guard()
    sys.path.insert(0, sys.argv[1])
    import libtorrent
    trial(libtorrent)
    peak = next(s for s in Path("/proc/self/status").read_text().splitlines() if s.startswith("VmHWM:"))
    print("peak-KiB", peak.split()[1])
