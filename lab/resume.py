"""HTTP recovery tests. Only synthetic data and numeric loopback in a private profile."""
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
from verify import blocks

M = 1024 * 1024
TAG = '"version-a"'
EXE = str(Path(sys.argv[1]).resolve())


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        state = self.server
        raw = self.headers.get("Range")
        state.log.append((raw, self.headers.get("If-Range"), time.time()))
        mode = state.mode
        tag = TAG
        total = len(state.data)
        if isinstance(mode, tuple):
            code, key, value = mode
            self.send_response(code)
            if value:
                self.send_header(key, value)
            self.end_headers()
            return
        if mode == "empty":
            self.send_response(416 if raw else 200)
            if raw:
                self.send_header("Content-Range", "bytes */0")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if mode in ["changed", "ignored-new"]:
            tag = '"version-b"'
        if mode == "weak":
            tag = "W/" + tag
        if mode == "date":
            tag = None
        start = int(raw[6:].split("-")[0]) if raw else 0
        stop = 8 * M if mode == "short" and start == 0 else total
        if mode == "tiny":
            stop = start + 1
        if mode in ["ignored", "ignored-new"]:
            self.send_response(200)
            start = 0
        else:
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{stop - 1}/{total + (mode == 'size')}")
        self.send_header("Content-Length", str(stop - start))
        if tag:
            self.send_header("ETag", tag)
        if mode == "vary":
            self.send_header("Vary", "*")
        self.send_header("Last-Modified", "Tue, 01 Jan 2019 00:00:00 GMT")
        self.end_headers()
        try:
            if mode in ["changed", "ignored-new"]:
                self.wfile.write(bytes([state.data[start] ^ 1]))
                start += 1
            if mode == "truncate":
                return
            if mode != "short" or start == 0:
                self.wfile.write(memoryview(state.data)[start:state.cut or stop])
            if state.hold:
                state.hold.wait(30)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass


def command(server, action=None, task=1):
    source = f"http://127.0.0.1:{server.server_port}/data"
    args = [EXE, "--loopback", str(server.server_port), "--json"]
    if action:
        return [*args, action, str(task)], (source + "\n").encode()
    return [*args, source], b""


def run(server, root, action=None, task=1, code=0, extra=(), source=None):
    args, stdin = command(server, action, task)
    p = subprocess.run([*args, *extra], input=stdin if source is None else source,
                       capture_output=True, cwd=root, timeout=100)
    assert p.returncode == code, (server.mode, action, p.returncode, p.stdout, p.stderr)
    return [json.loads(row) for row in p.stdout.splitlines()]


def cases(s, other, root):
    s.data = b"".join(blocks(8 * M))
    other.data = s.data[:4097]
    s.mode = "empty"
    run(s, root, extra=["-o", "zero"])
    assert (root / "zero").read_bytes() == b"" and [r[0] for r in s.log] == ["bytes=0-", None]
    for i, mode in enumerate(["ignored", "ignored-new", "changed", "size", "weak", "date",
                              "vary", "disk", "no-tag", "ok", (412, "", ""),
                              *[(416, "Content-Range", v) for v in ("bytes */8388608", "bytes */0",
                                                                   "bytes */12", "")]]):
        case = root / str(i)
        case.mkdir()
        s.mode = "date" if mode == "no-tag" else "ok"
        s.cut = 5 * M
        run(s, case, code=3, extra=["--retries", "0"])
        part, = case.glob(".ve-*.part")
        assert part.stat().st_size == 5 * M
        s.cut = None
        s.mode = mode
        before = len(s.log)
        if mode == "disk":
            with part.open("r+b") as f:
                f.write(b"BAD")
        saved = part.read_bytes()
        if mode == "ok":
            run(s, case, "resume", code=2, source=b"")
            run(s, case, "resume", code=3, source=command(s, "resume")[1].replace(b"/data", b"/other"))
            assert len(s.log) == before
        # A truncated body installed a bounded local origin delay.
        time.sleep(1.05)
        if mode == "ok":
            for status in (401, 403, 404, 410):
                s.mode = (status, "", "")
                assert run(s, case, "retry", code=3)[0]["reason"] == "SourceUnavailable"
                assert part.read_bytes() == saved
            assert len(s.log) == before + 4
            before = len(s.log)
            s.mode = mode
        res = run(s, case, "retry", code=0 if mode == "ok" else 3)
        if mode == "disk":
            assert res[-1]["reason"] == "HashMismatch"
        if mode in ("no-tag", "disk"):
            assert len(s.log) == before
        else:
            assert len(s.log) == before + 1 and s.log[-1][:2] == ("bytes=5242880-8388607", TAG)
        if mode == "ok":
            assert res[0]["task"]["id"] == 1 and (case / "data").read_bytes() == s.data
            res = run(s, case, "redownload")
            assert res[0]["task"]["id"] == 2 and (case / "data (1)").read_bytes() == s.data
        else:
            assert not (case / "data").exists() and part.read_bytes() == saved
        if mode == "changed":
            run(s, case, "restart", extra=["-o", "fresh"])
            assert part.read_bytes() == saved
            assert (case / "fresh").read_bytes() == bytes([s.data[0] ^ 1]) + s.data[1:]
    # A shorter valid 206 has several internal checkpoints. The next
    # response fails before its first byte, then a new process fills the gap.
    case = root / "short"
    case.mkdir()
    s.data = b"".join(blocks(12 * M))
    s.mode = "short"
    run(s, case, code=3, extra=["--retries", "0"])
    time.sleep(1.05)
    s.mode = "ok"
    run(s, case, "retry")
    assert s.log[-1][:2] == ("bytes=8388608-12582911", TAG)
    assert (case / "data").read_bytes() == s.data
    # A complete, synced file blocked only by a name is finished locally.
    s.data = s.data[:4097]
    s.mode = "ok"
    conflict = root / "conflict"
    conflict.mkdir()
    (conflict / "data").write_bytes(b"keep")
    run(s, conflict, code=3, extra=["--conflict", "ask"])
    before = len(s.log)
    s.mode = (416, "Content-Range", "bytes */4097")
    run(s, conflict, "resume")
    assert len(s.log) == before and (conflict / "data (1)").read_bytes() == s.data
    assert (conflict / "data").read_bytes() == b"keep"
    # A finite response budget may pause a valid sequence of short ranges.
    s.data = s.data[:17]
    s.mode = "tiny"
    tiny = root / "tiny"
    tiny.mkdir()
    assert run(s, tiny, code=3)[0]["reason"] == "ResponseBudget"
    run(s, tiny, "retry")
    assert s.log[-1][:2] == ("bytes=16-16", TAG)
    assert (tiny / "data").read_bytes() == s.data
    print("API-08 HTTP-03 HTTP-04 passed", flush=True)
    s.mode = (404, "", "")
    before = len(s.log)
    run(s, root, code=3)
    assert len(s.log) == before + 1
    s.mode = "truncate"
    before = len(s.log)
    run(s, root, code=3, extra=["--retries", "2"])
    assert len(s.log) == before + 3
    assert s.log[-2][2] - s.log[-3][2] >= .49 and s.log[-1][2] - s.log[-2][2] >= .99
    time.sleep(4.05)
    for status, delay in [(429, 3), (503, 5), (429, 3600)]:
        s.mode = (status, "Retry-After", str(delay) if status == 429 else formatdate(time.time()+delay, usegmt=True))
        result = run(s, root, code=3)
        deadline = result[0]["retry_after_unix_ms"] / 1000
        assert deadline >= s.log[-1][2] + delay - 1.1
        before = len(s.log)
        run(s, root, code=3)
        run(other, root)
        assert len(s.log) == before
        if delay < 3600:
            s.mode = "ok"
            time.sleep(max(0, deadline - time.time() + .05))
            run(s, root)
            assert s.log[-1][2] >= deadline
    print("HTTP-06 origin isolation and deadlines passed", flush=True)


def crashes(s, work):
    s.data = b"".join(blocks(256 * M))
    digest = hashlib.sha256(s.data).hexdigest()
    s.log.clear()
    s.mode = "ok"
    # Keep an external journal of successful writes, independently of checkpoints.
    journal = []
    written = []
    for i in range(31):
        s.cut = (5 + i * 8) * M
        s.hold = threading.Event()
        args, stdin = command(s, "resume" if i else None)
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        p = subprocess.Popen([*args, "--trace-writes"], cwd=work, creationflags=flags, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdin.write(stdin)
        p.stdin.close()
        try:
            end = None
            write_id = 0
            while end != s.cut:
                line = p.stdout.readline()
                assert line, (i, end, p.poll(), s.log[-1:])
                write = json.loads(line)["write"]
                write_id += 1
                if end is None:
                    end = int(s.log[-1][0][6:].split("-")[0])
                assert write["id"] == 1 and write["write_id"] == write_id
                assert write["start"] == end < write["end"] <= s.cut
                end = write["end"]
                journal.append((i, write_id, write["start"], end))
            assert any(f.stat().st_size == end for f in work.glob(".ve-*.part"))
            written.append(end)
            if i:
                p.kill()
                assert p.wait(timeout=10) != 0
            else:
                p.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
                assert p.wait(timeout=12) == 130
        finally:
            s.hold.set()
            if p.poll() is None:
                p.kill()
                p.wait()
    s.hold = s.cut = None
    run(s, work, "resume")
    assert len(s.log) == 32
    overhead = []
    covered_to = union = 0
    for end, (raw, tag, _) in zip(written, s.log[1:]):
        lo = int(raw[6:].split("-")[0])
        assert tag == TAG and raw.endswith(f"-{len(s.data)-1}") and 0 <= end - lo <= 16 * M
        overhead.append(end - lo)
        union += max(0, end - max(covered_to, lo))
        covered_to = end
    assert union <= 16 * M, union
    assert overhead[0] == 0
    with (work / "data").open("rb") as f:
        sha = hashlib.sha256()
        for block in iter(lambda: f.read(M), b""):
            sha.update(block)
        assert sha.hexdigest() == digest
    print("PERF-04 overlaps", json.dumps(overhead), flush=True)
    print("PERF-04", sys.platform, len(journal), "writes", "30 kills, graceful overlap", overhead[0],
          "max crash overlap", max(overhead), "union", union, "total extra body", sum(overhead), digest, flush=True)


if __name__ == "__main__":
    if os.name == "nt" and "--console" not in sys.argv:
        info = subprocess.STARTUPINFO()
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = subprocess.SW_HIDE
        child = subprocess.run([sys.executable, "-B", *sys.argv, "--console"],
                               creationflags=subprocess.CREATE_NEW_CONSOLE,
                               startupinfo=info, capture_output=True, timeout=600)
        sys.stdout.buffer.write(child.stdout)
        sys.stderr.buffer.write(child.stderr)
        raise SystemExit(child.returncode)
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as a, ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as b:
        for server in (a, b):
            server.log = []
            server.mode = "ok"
            server.cut = server.hold = None
            threading.Thread(target=server.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as work:
            cases(a, b, Path(work))
        with tempfile.TemporaryDirectory() as work:
            crashes(a, Path(work))
        a.shutdown()
        b.shutdown()
