"""Observe concurrent HTTP/1.1 ranges, their file offsets and cancellation."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import select
import socket
import signal
import subprocess
import sys
import tempfile
import threading
import time
from verify import blocks

M = 1024 * 1024
DATA = b"".join(blocks(25 * M))
SHA = hashlib.sha256(DATA).hexdigest()
EXE = str(Path(sys.argv[1]).resolve())


class Server(ThreadingHTTPServer):
    request_queue_size = 32

    def __exit__(self, *exc):
        self.shutdown()
        super().__exit__(*exc)


def connected(peer):
    # A slow fixture thread may still be sleeping after the client has
    # closed its stream. Count actual live connections, including idle ones.
    try:
        readable, _, _ = select.select([peer], [], [], 0)
        return not readable or bool(peer.recv(1, socket.MSG_PEEK))
    except OSError:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        s = self.server
        header = self.headers["Range"]
        assert self.request_version == "HTTP/1.1" and self.headers["Accept-Encoding"] == "identity"
        initial = header == "bytes=0-"
        if initial:
            assert self.headers["If-Range"] is None
            lo, hi = 0, len(DATA)
        else:
            assert self.headers["If-Range"] == '"stable"'
            left, right = re.fullmatch(r"bytes=(\d+)-(\d+)", header).groups()
            lo, hi = int(left), int(right)+1
            assert 0 <= lo < hi <= len(DATA)
        tracked = not initial or s.slots == 1
        with s.lock:
            first = len(s.windows) < s.slots
            if tracked:
                s.windows.append((lo, hi))
                s.live.add(self.connection)
                active = sum(connected(peer) for peer in s.live)
                s.high = max(s.high, active)
        try:
            if tracked and first:
                s.ready.wait(timeout=20)
            slow = not initial and lo == M and first
            if tracked and first and s.mode == "burst":
                time.sleep(3)
            if s.mode == "drip" and not initial and not slow:
                assert s.dripping.wait(3)
                s.conflict_at = time.monotonic()
                self.send_response(412)
                self.end_headers()
                return
            if s.mode == "fixed" and slow:
                assert s.fast.wait(timeout=20)
            # Cancellation needs a real split even when a busy local writer
            # suppresses adaptation. Frame a valid short 206 for [1, 7) MiB
            # of the requested [1, 9) lease. At least 2 MiB must be replanned.
            # The separate adapt case still requires a heuristic split.
            if slow and s.mode == "cancel":
                assert hi == 9*M
                hi = 7*M
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {lo}-{hi-1}/{len(DATA)}")
            self.send_header("ETag", '"other"' if slow and s.mode == "changed" else '"stable"')
            if slow and s.mode == "drip":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"0")
                s.dripping.set()
                for _ in range(60):
                    time.sleep(.15)
                    self.wfile.write(b"0")
                return
            self.send_header("Content-Length", str(hi-lo))
            self.end_headers()
            if initial and s.slots > 1:
                self.wfile.write(DATA[:M])
                return
            if not first and s.mode == "cancel":
                # Hold every successor until interruption. Require two
                # distinct disjoint owners inside the original slow lease.
                with s.lock:
                    tail = sorted(set(s.windows[s.slots:]))
                    if (len(tail) >= 2 and all(2*M < a < b <= 9*M for a, b in tail)
                            and all(a[1] <= b[0] for a, b in zip(tail, tail[1:]))):
                        s.splitting.set()
                s.release.wait(15)
            if slow and s.mode in ("stall", "adapt", "cancel", "fixed-slow", "rate"):
                if s.mode == "stall":
                    self.wfile.write(DATA[lo:lo+5*M])
                    self.connection.settimeout(20)
                    assert self.rfile.read(1) == b""
                    s.closed.set()
                    return
                # Keep the same 4 MiB paced prefix for all four strategies.
                # Allow time for a peer to finish and the writer's two-second
                # pressure guard to clear before sending the remaining burst.
                self.wfile.write(DATA[lo:lo+5*M//4])
                lo += 5*M//4
                for _ in range(44):
                    time.sleep(.32)
                    self.wfile.write(DATA[lo:lo+M//16])
                    lo += M//16
            self.wfile.write(memoryview(DATA)[lo:hi])
            if not slow:
                s.fast.set()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as error:
            s.errors.append(repr(error))
        finally:
            if tracked:
                with s.lock:
                    s.live.discard(self.connection)


def check_trace(result, complete):
    events = [json.loads(row) for row in result.splitlines()]
    chunks = [event["write"] for event in events if event["event"] == "written"]
    assert all(c["write_id"] == i+1 for i,c in enumerate(chunks))
    spans = [(c["start"], c["end"]) for c in chunks]
    last = 0
    for start, end in sorted(spans):
        assert last <= start < end <= len(DATA)
        if complete:
            assert start == last
        last = end
    if complete:
        assert last == len(DATA)
        assert events[-1]["event"] == "completed" and events[-1]["task"]["verified"]
    return spans


def execute(slots, mode, root):
    with Server(("127.0.0.1", 0), Handler) as s:
        cancel = mode in ("cancel", "cancel-fixed")
        s.slots, s.mode = slots, "cancel" if cancel else mode
        s.live = set()
        s.high = 0
        s.errors, s.windows = [], []
        s.ready, s.lock = threading.Barrier(slots), threading.Lock()
        s.fast, s.closed = threading.Event(), threading.Event()
        s.dripping = threading.Event()
        s.splitting, s.release = threading.Event(), threading.Event()
        threading.Thread(target=s.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{s.server_port}/object"
        args = [EXE, url, "--loopback", str(s.server_port), "-x", str(slots),
                "--checksum", SHA, "--json", "--trace-writes"]
        if mode == "burst":
            args += ["--limit-rate", str(2*M)]
        if mode == "rate":
            args += ["--limit-rate", str(12*M)]
        if mode in ("adapt", "cancel", "rate"):
            args.append("--adaptive")
        if cancel:
            flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            with (root / "trace").open("wb") as stream:
                p = subprocess.Popen(args, cwd=root, stdout=stream, creationflags=flags)
                try:
                    assert s.splitting.wait(25), (p.poll(), s.errors, s.windows)
                    if mode == "cancel-fixed":
                        assert sorted(s.windows[slots:]) == [(7*M, 8*M), (8*M, 9*M)], s.windows
                    p.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
                    assert p.wait(timeout=12) == 130
                finally:
                    s.release.set()
                    if p.poll() is None:
                        p.kill()
                        p.wait()
            assert not (root / "object").exists()
            spans = check_trace((root / "trace").read_bytes(), False)
            s.mode = "resume"
            result = subprocess.run([EXE, "resume", "1", "--loopback", str(s.server_port),
                                     "--json", "--trace-writes", "-x", str(slots)],
                                    input=(url+"\n").encode(), cwd=root, capture_output=True, timeout=60)
            assert result.returncode == 0, result.stdout[-300:]
            joined = sorted(spans + check_trace(result.stdout, False))
            assert joined[0][0] == 0 and joined[-1][1] == len(DATA)
            assert all(a[1] == b[0] for a,b in zip(joined,joined[1:]))
        else:
            p = subprocess.run(args, cwd=root, capture_output=True, timeout=90)
            if mode in ("changed", "drip"):
                assert p.returncode == 3 and not (root / "object").exists()
                assert b"RepresentationChanged" in p.stdout
                if mode == "drip":
                    assert time.monotonic() - s.conflict_at < 3
                    print("HTTP-07 canceled incomplete chunk on conflict", flush=True)
                return
            assert p.returncode == 0, (s.errors, p.stdout[-300:], p.stderr)
            spans = check_trace(p.stdout, True)
            if mode == "fixed" and slots > 1:
                assert spans != sorted(spans)
            if mode == "burst":
                # Maximize bytes - rate*time over every contiguous write window.
                sent = 0
                low = float("inf")
                for event in map(json.loads, p.stdout.splitlines()):
                    if event["event"] != "written":
                        continue
                    w = event["write"]
                    allowed = w["elapsed_us"] * (2*M) / 1e6
                    low = min(low, sent - allowed)
                    sent += w["end"] - w["start"]
                    assert sent - allowed - low <= 2*M + 65536, w
                print("API-05 bounded credit after idle", flush=True)
            if mode == "stall":
                tail = sorted(s.windows[slots:])
                assert s.closed.is_set() and tail[0][0] == 6*M and tail[-1][1] == 9*M
                assert all(a[1] == b[0] for a,b in zip(tail, tail[1:]))
            if mode == "adapt":
                assert any(2*M < lo < hi < 9*M for lo, hi in s.windows[slots:]), s.windows
                assert all(2*M < lo < hi <= 9*M for lo, hi in s.windows[slots:]), s.windows
            if mode in ("fixed-slow", "rate"):
                assert len(s.windows) == slots
        assert s.high == slots and not s.errors, (mode,s.high,s.windows,s.errors)
        assert (root / "object").read_bytes() == DATA
        assert not list(root.glob(".ve-*.part"))
        print("HTTP-05 HTTP-07", mode, "peak", s.high, "ranges", len(s.windows), SHA, flush=True)


if __name__ == "__main__":
    if os.name == "nt" and "--console" not in sys.argv:
        info = subprocess.STARTUPINFO()
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = subprocess.SW_HIDE
        child = subprocess.run([sys.executable, "-B", *sys.argv, "--console"],
                               creationflags=subprocess.CREATE_NEW_CONSOLE,
                               startupinfo=info, capture_output=True, timeout=400)
        sys.stdout.buffer.write(child.stdout)
        sys.stderr.buffer.write(child.stderr)
        raise SystemExit(child.returncode)
    for count in (1, 4, 8, 16):
        with tempfile.TemporaryDirectory() as work:
            execute(count, "fixed", Path(work))
    for scenario in ("stall", "changed", "drip", "burst", "fixed-slow", "rate", "adapt", "cancel-fixed", "cancel"):
        with tempfile.TemporaryDirectory() as work:
            execute(3, scenario, Path(work))
