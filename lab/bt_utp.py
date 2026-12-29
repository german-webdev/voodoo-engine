"""Loopback-only UDP relay between a native seed and the observed candidate."""
from contextlib import contextmanager, ExitStack
from pathlib import Path
from select import select
import socket
from time import monotonic, sleep

from bt_isolated import guard
from bt_verify import require
from bt_worker import binding

HOST = "127.0.0.1"
ORIGIN = (HOST, 19204)


@contextmanager
def origin(module, metainfo, directory):
    guard()
    lt = binding(module)
    settings = dict(enable_dht=False, enable_lsd=False, enable_upnp=False, enable_natpmp=False,
                    listen_interfaces="127.0.0.1:19204", outgoing_interfaces=HOST,
                    enable_incoming_tcp=False, enable_incoming_utp=True,
                    enable_outgoing_tcp=False, enable_outgoing_utp=False, in_enc_policy=2,
                    allow_multiple_connections_per_ip=True)
    session = lt.session(settings)
    params = lt.load_torrent_buffer(metainfo)
    f = lt.torrent_flags
    params.flags = (f.disable_dht | f.disable_lsd | f.disable_pex | f.override_trackers |
                    f.override_web_seeds | f.seed_mode)
    params.trackers = []
    params.tracker_tiers = []
    params.save_path = str(Path(directory).resolve())
    handle = session.add_torrent(params)
    try:
        until = monotonic()+8
        while not handle.status().is_seeding:
            require(monotonic() < until, "uTP origin not ready")
            sleep(.02)
        yield
    finally:
        session.remove_torrent(handle)


def relay(sock, done, events, wd, drop):
    with ExitStack() as stack:
        upstream, downstream = {}, {}
        while not done.done():
            for current in select([sock, *downstream], [], [], .1)[0]:
                data, peer = current.recvfrom(65536)
                require(len(data) >= 20 and data[0] & 15 == 1 and data[0] >> 4 <= 4,
                        "unexpected uTP packet")
                tag = data[0] >> 4
                if current is sock:
                    require(peer[0] == HOST and (wd/"selected").exists(), "unexpected uTP origin")
                    if tag == 4:
                        events.append("syn")
                    if drop == "mixed" or "loss" in events:
                        continue
                    if peer not in upstream:
                        require(tag == 4 and len(upstream) < 8, "unexpected UDP source")
                        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                        udp.bind((HOST, 0))
                        udp.connect(ORIGIN)
                        upstream[peer] = udp
                        downstream[udp] = peer
                    upstream[peer].send(data)
                else:
                    require(peer == ORIGIN, "unexpected seed")
                    if drop == "loss" and events.count("data") >= 20:
                        if "loss" not in events:
                            events.append("loss")
                        continue
                    if tag == 0:
                        events.append("data")
                    sock.sendto(data, downstream[current])
