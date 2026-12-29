"""BT-01, fixed synthetic metainfo only. Launch through the isolated supervisor."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

from bt_generate import build
from bt_isolated import guard
from bt_verify import decode, inventory, require
from bt_wire import HOST, bencode, local
from bt_screen import TRACE, observe
from bt_windows import trace

PORT = 19082
REQUEST = b"GET /source HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"


def cases(inputs):
    for kind in ("v1", "v2", "hybrid"):
        raw = (inputs / f"ve-set-{kind}-open.torrent").read_bytes()
        yield raw, 0, kind+"-"+sha256(raw).hexdigest()
        for limit in range(1, 6):
            # v1 packs the three files into two pieces. Aligned formats need three.
            yield raw, 6 if limit == 3 and kind == "v1" else limit, "invalid"
        entry = b"4:info" + bencode(decode(raw)[b"info"])
        require(raw.count(entry) == 1, "unique info span")
        for bad in (raw.replace(entry, entry*2),
                    raw.replace(b"i262144e", b"i0262144e"), b"999999999999999999999:"+raw,
                    raw + b"e", raw.replace(b"i262144e", b"i0e"),
                    raw.replace(b"6:ve-set", b"2:..")):
            require(bad != raw, "fixture mutation")
            yield bad, 0, "invalid"
        if kind != "v2":
            item = decode(raw)
            item[b"info"][b"pieces"] = item[b"info"][b"pieces"][:-20]
            yield bencode(item), 0, "invalid"
            item = decode(raw)
            item[b"info"][b"length"] = 1
            yield bencode(item), 0, "invalid"


def tls_contexts(owner, wd, export=False):
    cert = subprocess.check_output([owner, "--certificate"], cwd=wd, timeout=10)
    path = wd/"fixture.pem"
    path.write_bytes(cert)
    try:
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(path)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        public = cert.partition(b"-----BEGIN PRIVATE KEY-----")[0]
        client.load_verify_locations(cadata=public.decode())
        if export:
            (wd/"origin.pem").write_bytes(public)
    finally:
        path.unlink()
    return server, client


def serve(listener, server, rows):
    for data, _, _ in rows:
        conn, (host, _) = listener.accept()
        require(host == HOST, "unexpected origin client")
        conn.settimeout(8)
        with server.wrap_socket(conn, server_side=True) as tls:
            with tls.makefile("rb") as stream:
                require(stream.read(len(REQUEST)) == REQUEST, "source request")
            tls.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data)+data)


def fetch(client):
    with socket.socket() as sock:
        sock.settimeout(8)
        sock.connect((HOST, PORT))
        with client.wrap_socket(sock, server_hostname=HOST) as tls:
            tls.sendall(REQUEST)
            with tls.makefile("rb") as stream:
                require(stream.readline(64) == b"HTTP/1.0 200 OK\r\n", "source status")
                header = stream.readline(64)
                require(header.startswith(b"Content-Length: ") and stream.readline(4) == b"\r\n",
                        "source length")
                size = int(header.split()[1])
                require(0 < size <= 65535, "source size")
                body = stream.read(size+1)
                require(len(body) == size, "truncated source")
                return body


def inspect(owner, rows, wd):
    expected = []
    batch = bytearray()
    for data, limit, answer in rows:
        batch.extend(len(data).to_bytes(2, "big")+data+bytes([limit]))
        expected.append(answer)
    batch.extend(b"\0\0")
    workers = sum(limit != 1 for _, limit, _ in rows)
    command = [owner, sys.executable, Path(__file__).with_name("bt_worker.py").resolve()]
    guard()
    if sys.platform == "win32":
        with trace(set(), workers=workers) as pids:
            with subprocess.Popen(command, cwd=wd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
                pids.append(p.pid)
                try:
                    actual, _ = p.communicate(batch, timeout=120)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
                    raise
                require(p.returncode == 0, "inspection exit")
    else:
        with tempfile.TemporaryDirectory() as logs:
            base = Path(logs) / "trace"
            actual = subprocess.run(["timeout", "-k", "2", "120", "strace", "-ff", "-yy",
                                     "-s", "0", "-o", str(base), "-e", "trace="+TRACE+",execve",
                                     *command], cwd=wd, input=batch, stdout=subprocess.PIPE,
                                    check=True, timeout=130).stdout
            traces = [p.read_text().splitlines() for p in Path(logs).glob("trace.*")]
            require(traces and all(t and t[-1] == "+++ exited with 0 +++" for t in traces),
                    "missing inspector exit")
            lines = [line for t in traces for line in t]
            require(sum(line.startswith("execve(") for line in lines) == workers+1,
                    "inspection worker count")
            observe((line for line in lines if not line.startswith("execve(")), False)
    guard()
    results = [s.partition(":") for s in actual.decode().split()]
    require([row[0] for row in results] == expected, "admission mismatch")
    identities = [bytes.fromhex(value) for _, sep, value in results if sep]
    require(len(identities) == len(set(identities)) == 3 and
            all(len(value) == 32 for value in identities), "manifest identities")
    require(not list(wd.iterdir()), "unexpected inspection file")
    print("verified", len(rows), "cases", workers, "offline workers", flush=True)
    return identities


def suite(owner):
    guard()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        inputs = root/"inputs"
        build(inputs)
        inventory(inputs, full=False)
        rows = list(cases(inputs))
        require(len(rows) == 40, "inspection corpus")
        wd = root/"empty"
        wd.mkdir()
        server, client = tls_contexts(owner, wd)
        print("local", flush=True)
        identities = inspect(owner, rows, wd)
        print("https", flush=True)
        with local(port=PORT) as listener, ThreadPoolExecutor(1) as pool:
            listener.listen()
            done = pool.submit(serve, listener, server, rows)
            remote = [(fetch(client), limit, answer) for _, limit, answer in rows]
            done.result()
        require(rows == remote, "source mismatch")
        require(inspect(owner, remote, wd) == identities, "changed manifest over HTTPS")


if __name__ == "__main__":
    suite(Path(sys.argv[1]).resolve())
