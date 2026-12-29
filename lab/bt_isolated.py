"""Run in a fresh Linux network namespace or a disconnected Windows guest. Trace each reference client separately."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha1, sha256
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from urllib.parse import unquote_to_bytes

from bt_generate import build
from bt_verify import P, decode, expected, inventory, require
from bt_wire import HOST, Micro, bencode, compact, local, seed

DESTINATIONS = {
    "negative": {("TCP", "connect", "192.0.2.1", 19200),
                 ("UDP", "sendto", "192.0.2.1", 19100)},
    "private-tcp": {("TCP", "connect", HOST, p) for p in (19080, 19200)},
    "private-utp": {("TCP", "connect", HOST, 19081), ("UDP", "connect", HOST, 19201)},
    "public-dht": {("UDP", "sendto", HOST, p) for p in (19100, 19101, 19102)}
                  | {("TCP", "connect", HOST, 19202)},
}


def guard():
    if sys.platform == "win32":
        from bt_windows import guard as windows_guard
        return windows_guard()
    current = os.readlink("/proc/self/ns/net")
    require(current != os.environ["VE_PARENT_NET"],
            "separate network namespace required")
    require([name for _, name in socket.if_nameindex()] == ["lo"], "loopback only")
    require(not Path("/proc/net/route").read_text().splitlines()[1:], "unexpected IPv4 route")
    require(all(line.split()[-1] == "lo" for line in Path("/proc/net/ipv6_route").read_text().splitlines()),
            "unexpected IPv6 route")


def tracker(listener, topic, port):
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(5)
        with conn.makefile("rb") as f:
            line = f.readline(2048)
            require(line.startswith(b"GET /announce?") and line.endswith(b" HTTP/1.0\r\n"), "GET")
            fields = dict(pair.split(b"=", 1) for pair in line.split(b"?")[1].split()[0].split(b"&"))
            require(unquote_to_bytes(fields[b"info_hash"]) == topic and fields[b"event"] == b"started",
                    "unexpected announce")
            require(f.readline(256).startswith(b"Host: ") and f.readline(256) == b"\r\n", "headers")
        body = bencode({b"interval": 60, b"peers": compact(port)})
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


def dht(sock, topic, hop):
    data, client = sock.recvfrom(1024)
    request = decode(data)
    require(request[b"q"] == b"get_peers" and request[b"a"][b"info_hash"] == topic,
            "unexpected discovery")
    reply = {b"id": bytes([hop+1])*20, b"token": b"lab"}
    if hop < 2:
        reply[b"nodes"] = bytes([hop+2])*20 + compact(19101+hop)
    else:
        reply[b"values"] = [compact(19202)]
    sock.sendto(bencode({b"t": request[b"t"], b"y": b"r", b"r": reply}), client)


def serve(sock, topic, pieces, torrent, udp):
    if udp:
        seed(Micro(sock), topic, pieces)
    else:
        conn, _ = sock.accept()
        with conn:
            conn.settimeout(5)
            seed(conn, topic, pieces, torrent)


def observe(trace, allowed):
    seen = set()
    connected = {}
    for line in trace.read_text().splitlines():
        if "<NETLINK:[ROUTE:" in line and "sa_family=AF_NETLINK, nl_pid=0," in line:
            continue  # socket.if_nameindex queries the local kernel.
        closed = re.match(r'\s*(\d+)?\s*close\((\d+)(?:<|\))', line)
        if closed:
            connected.pop(closed.groups(), None)
            continue
        call = re.match(r'\s*(\d+)?\s*(connect|sendto)\((\d+)<(TCP|UDP):\[([^\]>-]+)', line)
        require(call is not None, "missing socket type or unexpected operation")
        pid, operation, fd, protocol, source = call.groups()
        # The single-threaded client may reuse a descriptor after close.
        # Some kernels show only an inode or a bound endpoint in -yy output.
        descriptor = pid, fd
        if "NULL, 0)" in line and operation == "sendto":
            peer = re.search(r'->([0-9.]+):(\d+)\]', line)
            connection = connected.get(descriptor)
            require(connection is not None and connection[0][0] == protocol, "unobserved socket")
            addr, identities = connection
            require(identities.setdefault(source.isdecimal(), source) == source,
                    "changed connected socket")
            if peer:
                require(addr[2:] == (peer[1], int(peer[2])), "unexpected peer")
            else:
                require("->" not in line and (source.isdecimal() or
                        re.fullmatch(r"127\.0\.0\.1:\d+", source)), "unknown connected socket")
            continue
        dest = re.search(r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"\)', line)
        require(dest is not None, "unclassified socket operation")
        addr = protocol, operation, dest[2], int(dest[1])
        require(addr in allowed, "unexpected destination")
        if addr[2] != HOST:
            require("= -1 ENETUNREACH" in line, "egress not blocked")
        elif operation == "connect":
            require(line.endswith(" = 0") or " = -1 EINPROGRESS" in line, "failed connect")
            connected[descriptor] = addr, {source.isdecimal(): source}
        seen.add(addr)
    require(seen == allowed, "missing trace evidence")


def run(root, scenario):
    profile = root.parent / scenario
    profile.mkdir()
    output = profile / "payload"
    output.mkdir()
    public = scenario == "public-dht"
    udp = scenario == "private-utp"
    negative = scenario == "negative"
    name = "ve-edge" if public else "ve-set"
    trace = profile / "trace"
    with ExitStack() as stack:
        def bind(port, datagram=False):
            sock = stack.enter_context(local(datagram, port))
            if not datagram:
                sock.listen(1)
            return sock

        jobs = []
        allowed = DESTINATIONS[scenario]
        if not negative:
            files = expected(root, name)
            if public:
                torrent = decode((root / "ve-edge-v2-open.torrent").read_bytes())
                topic = sha256(bencode(torrent[b"info"])).digest()[:20]
                tail = files[b"tail"]
                pieces = [files[b"short"], tail[:P], tail[P:2*P], tail[2*P:]]
                for i in range(3):
                    jobs.append((dht, bind(19100+i, True), topic, i))
                port = 19202
            else:
                meta = decode((root / "ve-set-v1-private.torrent").read_bytes())
                topic = sha1(bencode(meta[b"info"])).digest()
                torrent = None
                raw = b"".join(files.values())
                pieces = [raw[:P], raw[P:]]
                port = 19200 + int(udp)
                announce = 19080 + int(udp)
                jobs.append((tracker, bind(announce), topic, port))
            jobs.append((serve, bind(port, udp), topic, pieces, torrent, udp))

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(*job) for job in jobs]
            command = [sys.executable, "-B", str(Path(__file__).with_name("bt_client.py")),
                       scenario, str(root), str(output)]
            if sys.platform == "win32":
                import bt_windows
                with bt_windows.trace(allowed, negative) as client:
                    bt_windows.run(command, profile, client, 20)
            else:
                subprocess.run(["strace", "-f", "-yy", "-qq", "-s", "0", "-o", str(trace),
                                "-e", "trace=connect,sendto,sendmsg,sendmmsg,close,close_range,dup2,dup3",
                                *command], cwd=profile, timeout=20, check=True)
            for future in futures:
                future.result()
        if sys.platform != "win32":
            observe(trace, allowed)
        if not negative:
            require(expected(profile, name) == files, "result bytes")
            require({p.relative_to(output).as_posix() for p in output.rglob("*")} ==
                    {name, *(name + "/" + path.decode() for path in files)}, "extra output")
        print(scenario, "observed", len(allowed), "destinations", flush=True)


if __name__ == "__main__":
    guard()
    with tempfile.TemporaryDirectory() as work:
        inputs = Path(work) / "inputs"
        build(inputs)
        inventory(inputs, full=False)
        for case in DESTINATIONS:
            run(inputs, case)
