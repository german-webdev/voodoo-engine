"""Shared synthetic HTTP/1.1 fixture for the local qualification profiles."""
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
from threading import Condition, Thread
from time import monotonic, sleep
from verify import blocks

MIB = 1 << 20
PLAN_BYTES = Path(__file__).with_name("qualification.json").read_bytes().replace(b"\r\n", b"\n")
PLAN = json.loads(PLAN_BYTES)
PLAN_SHA = sha256(PLAN_BYTES).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fixture(size):
    data = b"".join(blocks(size * MIB))
    digest = sha256(data).hexdigest()
    require(digest == PLAN["fixtures_mib"][str(size)], "fixture mismatch")
    return memoryview(data), digest


def verify_file(path, digest):
    check = sha256()
    require(path.is_file() and not path.is_symlink(), "invalid output")
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(MIB), b""):
            check.update(part)
    require(check.hexdigest() == digest, "wrong SHA-256")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        s = self.server
        with s.cv:
            s.active += 1
            s.peak = max(s.peak, s.active)
            s.requests += 1
        try:
            self.respond(s)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            with s.cv:
                s.disconnects += 1
        except Exception as error:
            with s.cv:
                s.errors.append(type(error).__name__)
        finally:
            with s.cv:
                s.active -= 1
                s.cv.notify_all()

    def respond(self, s):
        total = len(s.data)
        require(self.path == "/object" and self.request_version == "HTTP/1.1"
                and self.headers["Accept-Encoding"] == "identity", "unexpected request")
        match = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers["Range"])
        lo = int(match[1])
        hi = int(match[2]) + 1 if match[2] else total
        initial = self.headers["Range"] == "bytes=0-"
        require(0 <= lo < hi <= total and self.headers["If-Range"] ==
                (None if initial else '"stable"'), "bad range or validator")
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {lo}-{hi-1}/{total}")
        self.send_header("ETag", '"stable"')
        self.send_header("Content-Length", str(hi-lo))
        self.send_header("Connection", "close")
        self.end_headers()
        if initial and s.split:
            hi = MIB
        # The unique EOF request waits for the other ranges to cross 75%.
        # With one stream it reaches the same threshold itself.
        slow = False
        if s.tail and hi == total:
            with s.cv:
                if s.slow_at is None:
                    if initial:
                        self.emit(s, 0, total * 3 // 4)
                        lo = total * 3 // 4
                    require(s.cv.wait_for(lambda: s.sent >= total * 3 // 4, 4), "tail not reached")
                    s.slow_at = (lo, monotonic())
                    slow = True
        rate = 512 * 1024 if slow else s.rate if not initial else 0
        if not rate:
            self.emit(s, lo, hi)
            return
        start = monotonic()
        for pos in range(lo, hi, 65536):
            end = min(pos + 65536, hi)
            sleep(max(0, min(s.drain, start + (end-lo)/rate) - monotonic()))
            self.emit(s, pos, end)

    def emit(self, s, lo, hi):
        self.wfile.write(s.data[lo:hi])
        with s.cv:
            s.sent += hi - lo
            s.cv.notify_all()


class Origin(ThreadingHTTPServer):
    request_queue_size = 32

    def __init__(self, data, split, tail, rate):
        super().__init__(("127.0.0.1", 0), Handler)
        self.cv = Condition()
        self.active = self.sent = self.peak = self.requests = self.disconnects = 0
        self.slow_at, self.errors = None, []
        self.data, self.split, self.tail, self.rate = data, split, tail, rate
        self.drain = float("inf")


@contextmanager
def origins(count, data, split=True, tail=False, rate=0):
    with ExitStack() as stack:
        servers = []
        for _ in range(count):
            server = stack.enter_context(Origin(data, split, tail, rate))
            Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
            stack.callback(server.shutdown)
            servers.append(server)
        yield servers
