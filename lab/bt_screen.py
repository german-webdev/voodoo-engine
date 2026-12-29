"""BT-11 admission only. Start with tools/bt-screen.sh, never on a host network."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1, sha256
import os
from pathlib import Path
import re
import shutil
import socket
from struct import pack, unpack
import subprocess
import sys
import tempfile

from bt_generate import build
from bt_isolated import DESTINATIONS, guard, run
from bt_verify import P, decode, expected, inventory, require
from bt_wire import HEADER, SEED, bencode, local, send, take

PORT = 19200
TRACE = ("%network,write,writev,sendfile,splice,vmsplice,io_uring_setup,io_uring_enter,"
         "io_submit,setns,unshare,pidfd_getfd,copy_file_range")
WHEEL_MODULE = "cc51236bc27249a9dd1b6fd681c52495b87b7d63425a1749d230e9e023f86d87"


class ObservedListener:
    def __init__(self, listener):
        self.listener = listener
        self.ports = set()

    def accept(self):
        conn, (host, port) = self.listener.accept()
        require(host == "127.0.0.1", "unexpected peer address")
        self.ports.add(port)
        return conn, (host, port)


def observe(lines, peer, accepted=()):
    # -ff returns per-thread logs in arbitrary order. A TCP write can show
    # only a socket inode on hosts without full endpoint diagnostics.
    connected_ids = set()
    written_ids = set()
    connected = False
    completed = False
    for line in lines:
        call = line.partition("(")[0]
        if call == "connect":
            require(peer and re.match(r'connect\(\d+<TCP:\[.+?\]>, \{sa_family=AF_INET, '
                    r'sin_port=htons\(19200\), sin_addr=inet_addr\("127.0.0.1"\)\}, 16\)', line),
                    "unexpected connect")
            identity = re.match(r'connect\(\d+<TCP:\[([1-9]\d*)\]>', line)
            if identity and (" = 0" in line or " = -1 EINPROGRESS" in line):
                connected_ids.add(identity[1])
            connected = True
        elif call in ("write", "writev", "sendto", "sendmsg"):
            if call.startswith("write") and (re.match(r'writev?\(\d+</', line)
                                            or "<pipe:[" in line or "<anon_inode:" in line):
                continue
            if (call in ("sendto", "sendmsg") and "<NETLINK:[" in line
                    and ("nl_pid=0," in line or "NULL, 0)" in line)):
                continue
            identity = re.match(r'\w+\(\d+<TCP:\[([1-9]\d*)\]>', line)
            if identity:
                written_ids.add(identity[1])
            explicit = re.match(r'\w+\(\d+<TCP:\[127\.0\.0\.1:\d+->127\.0\.0\.1:19200\]>', line)
            local = re.match(r'\w+\(\d+<TCP:\[127\.0\.0\.1:(\d+)\]>', line)
            if local:
                require(int(local[1]) in accepted, "unobserved source port")
            if not (peer and (explicit or identity or local)):
                kind = next((name for name in ("TCP", "UDP", "NETLINK", "UNIX")
                             if "<" + name + ":[" in line), "unknown")
                raise ValueError("unexpected " + kind + " " + call)
            require(call != "sendto" or "NULL, 0)" in line, "unexpected datagram target")
            require(call != "sendmsg" or "msg_name=NULL" in line, "unexpected message target")
        elif call == "socket":
            require(re.match(r"socket\(AF_INET6?, SOCK_(STREAM|DGRAM)", line) or
                    "socket(AF_UNIX, SOCK_DGRAM" in line or
                    ("socket(AF_NETLINK," in line and "NETLINK_ROUTE" in line), "socket family")
        elif call == "bind":
            require("AF_NETLINK" in line or 'inet_addr("127.0.0.1")' in line or
                    'inet_addr("0.0.0.0")' in line or 'inet_pton(AF_INET6, "::"' in line, "unexpected bind")
        elif call in ("getsockname", "getpeername", "setsockopt", "getsockopt",
                      "shutdown", "recvfrom", "recvmsg", "recvmmsg"):
            continue
        elif line == "+++ exited with 0 +++":
            completed = True
        elif not line.startswith("--- "):
            raise ValueError("unclassified syscall: " + call)
    require(written_ids <= connected_ids, "unobserved TCP inode")
    require(completed and connected == peer, "incomplete network evidence")


def serve(listener, done, top, files, events, wd):
    info = bencode(top[b"info"])
    topics = set()
    if b"pieces" in top[b"info"]:
        topics.add(sha1(info).digest())
    if b"meta version" in top[b"info"]:
        topics.add(sha256(info).digest()[:20])
    while not done.done():
        try:
            sock, _ = listener.accept()
        except socket.timeout:
            continue
        with sock:
            sock.settimeout(8)
            hello = take(sock, 68)
            require(hello[:20] == HEADER and hello[28:48] in topics, "peer identity")
            ext = bytearray(8)
            ext[5] = 16
            if b"meta version" in top[b"info"] and b"pieces" in top[b"info"]:
                ext[7] = hello[27] & 16
            sock.sendall(HEADER + ext + hello[28:48] + SEED)
            count = 2 if b"meta version" not in top[b"info"] else 3
            if b"tail" in files:
                count = 4
            send(sock, b"\x05" + bytes([256 - (1 << (8-count))]))
            send(sock, b"\x14\0" + bencode({b"m": {b"ut_metadata": 1}, b"metadata_size": len(info)}))
            channel = None
            if count == 4:
                data = files[b"tail"]
                pieces = [files[b"short"].ljust(P, b"\0"), data[:P], data[P:2*P], data[2*P:].ljust(P, b"\0")]
            elif count == 2:
                raw = b"".join(files.values())
                pieces = [raw[:P], raw[P:]]
            else:
                pieces = [v.ljust(P, b"\0") for v in files.values()]
            send(sock, b"\1")
            while True:
                if not sock.recv(1, socket.MSG_PEEK):
                    break
                size, = unpack("!I", take(sock, 4))
                require(size <= 65536, "frame size")
                msg = take(sock, size)
                if msg.startswith(b"\x14\0"):
                    channel = decode(msg[2:])[b"m"][b"ut_metadata"]
                elif msg.startswith(b"\x14\1"):
                    query = decode(msg[2:])
                    require(query[b"msg_type"] == 0 and query[b"piece"] == 0, "metadata")
                    send(sock, bytes([20, channel]) + bencode(
                        {b"msg_type": 1, b"piece": 0, b"total_size": len(info)}) + info)
                    events.append("metadata")
                elif msg.startswith(b"\x15"):
                    key, layer = next(iter(top[b"piece layers"].items()))
                    query = unpack("!IIII", msg[33:])
                    require(msg[1:33] == key and query == (4, 0, 4, 1), "proof request")
                    if "drop" not in events and not (wd / "restart").exists():
                        events.append("drop")
                        (wd / "offline").touch()
                        break
                    blank = bytes(32)
                    for _ in range(4):
                        blank = sha256(blank * 2).digest()
                    send(sock, b"\x16" + msg[1:] + layer + blank)
                    events.append("proof")
                elif msg.startswith(b"\6"):
                    require((wd / "selected").exists(), "early payload")
                    index, start, n = unpack("!III", msg[1:])
                    if count == 4 and "drop" not in events and not (wd / "restart").exists():
                        continue
                    data = pieces[index][start:start+n]
                    require(len(data) == n and n <= 16384, "block")
                    send(sock, b"\7" + msg[1:9] + data)
                    events.append("block")


def process(command, wd, top, files, peer, *, server=serve, timeout=18):
    """Trace all threads. The seed and the trace are independent witnesses."""
    guard()
    if sys.platform == "win32":
        from bt_windows import trace, run
        allowed = {("TCP", "connect", "127.0.0.1", PORT)} if peer else set()
        # Successful local sources inspect a second time for the lease collision test.
        workers = 2 if peer and not (wd / "input").read_bytes().startswith(b"magnet:") else 1
        with local(port=PORT) as listener, trace(allowed, workers=workers) as client:
            listener.listen()
            listener.settimeout(.1)
            events = []
            with ThreadPoolExecutor(1) as pool:
                result = pool.submit(run, command, wd, client, timeout)
                witness = ObservedListener(listener)
                server(witness, result, top, files, events, wd)
                answer = result.result()
            require(bool(witness.ports) == peer, "missing independent connection evidence")
        return answer, events
    observer = shutil.which("strace")
    require(observer and Path(observer).is_absolute(), "missing independent observer")
    with local(port=PORT) as listener, tempfile.TemporaryDirectory() as traces:
        listener.listen()
        listener.settimeout(.1)
        events = []
        env = dict(PATH="/usr/bin:/bin", HOME=str(wd), TMPDIR=str(wd),
                   VE_PARENT_NET=os.environ["VE_PARENT_NET"])
        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(subprocess.run, [
                "timeout", "-k", "2", str(timeout), observer, "-ff", "-yy", "-s", "0",
                "-o", str(Path(traces) / "trace"), "-e", "trace=" + TRACE, *command],
                cwd=wd, env=env, stdout=subprocess.PIPE, text=True, check=True)
            witness = ObservedListener(listener)
            server(witness, result, top, files, events, wd)
            answer = result.result().stdout.split()
        logs = [p.read_text().splitlines() for p in Path(traces).glob("trace.*")]
        require(logs and all(log and log[-1] == "+++ exited with 0 +++" for log in logs),
                "incomplete thread trace")
        require(bool(witness.ports) == peer, "missing independent connection evidence")
        observe((line for log in logs for line in log), peer, witness.ports)
        return answer, events


def trial(command, raw, top, files, outcome, transfer=False):
    magnet = raw.startswith(b"magnet:")
    peer = transfer or (magnet and outcome in ("listed", "metadata-failed"))
    with tempfile.TemporaryDirectory() as work:
        wd = Path(work)
        output = wd / "payload"
        output.mkdir()
        (wd / "input").write_bytes(raw)
        if transfer:
            (wd / "transfer").touch()
        edge = transfer and b"tail" in files
        for restart in ([False, True] if edge else [False]):
            if restart:
                # Restore only disk state, with a known short final file.
                (wd / "restart").touch()
                (wd / "selected").unlink()
                with (output / "ve-edge/tail").open("r+b") as f:
                    f.truncate(P)
            answer, events = process(command, wd, top, files, peer)
            require(answer[-2] == "peak-KiB" and int(answer[-1]) > 0, "missing memory sample")
            print(*answer[-2:], end=" ")
            answer = answer[:-2]
            require(answer[0] == outcome, "admission changed, reassess this build")
            require(("metadata" in events) == (peer and magnet), "metadata exchange")
            require(("block" in events) == transfer, "payload exchange")
            if not transfer:
                require(not list(output.iterdir()), "unexpected payload")
            if outcome != "listed":
                print(outcome, flush=True)
                return
            info = bencode(top[b"info"])
            if b"pieces" in top[b"info"]:
                require(answer[2] == sha1(info).hexdigest(), "v1 identity")
            if command[0] == sys.executable and b"meta version" in top[b"info"]:
                require(answer[3] == sha256(info).hexdigest(), "v2 identity")
            print("listed-ms", int(answer[1]), end=" ")
            if transfer:
                name = top[b"info"][b"name"].decode()
                require(expected(wd, name) == files, "payload mismatch")
                if edge:
                    require(answer[4:6] == ["complete", "524322"], "edge size")
                    if restart:
                        require("proof" in events, "missing proof on restart")
                        print("restart", end=" ")
                    else:
                        require("drop" in events and answer[6] == "return-ms", "interruption")
                        print("return-ms", int(answer[7]), end=" ")
                else:
                    require(answer[4:] == ["complete", "131072", "complete", "524288"], "selection")
                print("bytes-ok blocks", events.count("block"), "proofs", events.count("proof"), end="")
            print(flush=True)


def negatives(root, command):
    for fault in ("valid", "missing", "corrupt", "root", "tree", "padding", "order"):
        top = decode((root / "ve-edge-hybrid-open.torrent").read_bytes())
        layers = top[b"piece layers"]
        key, = layers
        info = top[b"info"]
        if fault == "missing":
            del top[b"piece layers"]
        elif fault == "corrupt":
            layers[key] = bytes(len(layers[key]))
        elif fault == "root":
            del info[b"file tree"][b"tail"][b""][b"pieces root"]
        elif fault == "tree":
            info[b"file tree"][b"other"] = info[b"file tree"].pop(b"tail")
        elif fault == "padding":
            info[b"files"][2][b"length"] -= 1
        elif fault == "order":
            info[b"files"].reverse()
        # Reproduce the pinned build's failure. Listing "missing" blocks eligibility.
        outcome = "listed" if fault in ("valid", "missing") else "rejected"
        print("hybrid", fault, end=" ", flush=True)
        trial(command, bencode(top), top, {}, outcome)


def screen(root, command, rasterbar):
    files = expected(root, "ve-set")
    for kind in ("v2", "v1", "hybrid"):
        base = "ve-set-" + kind + "-open"
        torrent = root / (base + ".torrent")
        top = decode(torrent.read_bytes())
        for source in [torrent, *sorted(root.glob(base + "*.magnet"))]:
            print(source.name, end=" ", flush=True)
            raw = source.read_bytes()
            outcome = "listed"
            if not rasterbar:
                if source == torrent and kind == "v2":
                    outcome = "decode-error"
                elif source != torrent and b"btih" not in raw:
                    outcome = "requires-v1"
            trial(command, raw, top, files, outcome, transfer=rasterbar)
    # Keep the correct v1 topic, replace only the v2 digest.
    print("hybrid conflicting topics", end=" ", flush=True)
    top = decode((root / "ve-set-hybrid-open.torrent").read_bytes())
    conflict = (root / "ve-set-hybrid-open.magnet").read_bytes()[:-64] + b"1"*64
    trial(command, conflict, top, files, "metadata-failed" if rasterbar else "listed")
    if rasterbar:
        print("v2 proof interruption", end=" ", flush=True)
        base = "ve-edge-v2-open"
        top = decode((root / (base + ".torrent")).read_bytes())
        trial(command, (root / (base + ".magnet")).read_bytes(), top,
              expected(root, "ve-edge"), "listed", transfer=True)
        negatives(root, command)
        print("BT-11 BLOCKED: missing layer accepted")
    else:
        print("BT-11 BLOCKED: v2-only input unsupported")


if __name__ == "__main__":
    guard()
    wheel = Path(sys.argv[1]).resolve()
    module, = (wheel / "libtorrent").glob("*.so")
    require(sha256(module.read_bytes()).hexdigest() == WHEEL_MODULE, "unrecognized wheel")
    lt = [sys.executable, "-B", str(Path(__file__).with_name("bt_lt.py")), str(wheel)]
    rq = [str(Path(sys.argv[2]).resolve())]
    for cmd in (lt, rq):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "inputs"
            build(root, full=True)
            require(sha256(inventory(root)).hexdigest() ==
                    "a1314ba93a7d2d233bc89fd2e09149f2ae28aa7d0e7dcd42893e123eb03ec09a", "corpus")
            for case in DESTINATIONS:
                run(root, case)
            screen(root, cmd, cmd == lt)
