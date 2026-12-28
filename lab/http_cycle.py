"""Exercise an installed voodoo or a local binary using synthetic loopback fixtures."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import concurrent.futures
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

LARGE = 24 * 1024 * 1024
DATA = b"".join(blocks(LARGE))
SMALL = DATA[:4097]
PLAYLIST = b"#EXTM3U\nhttps://external.test/unavailable\n"
calls = []
race = threading.Barrier(2, timeout=15)


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        calls.append((self.path, self.headers.get("Range"), self.headers.get("If-Range")))
        route = self.path.split("?", 1)[0]
        if route in ("/race-a.bin", "/race-b.bin"):
            race.wait()
        if route == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/sample.bin#part")
            self.end_headers()
            return
        if route == "/denied":
            self.send_response(307)
            self.send_header("Location", "http://127.0.0.1:1/unreachable")
            self.end_headers()
            return
        if route == "/large.bin":
            start = int(self.headers["Range"][6:].split("-")[0])
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{LARGE-1}/{LARGE}")
            self.send_header("ETag", '"stable"')
            data = DATA[start:]
        elif route == "/range":
            offset = 0 if self.headers.get("Range") == "bytes=0-" else 1000
            limit = len(SMALL) if offset else 1000
            self.send_response(206)
            self.send_header("ETag", '"alpha"')
            self.send_header("Content-Range", f"bytes {offset}-{limit - 1}/{len(SMALL)}")
            data = SMALL[offset:limit]
        else:
            data = {"/empty": b"", "/large.bin": DATA, "/list.m3u8": PLAYLIST,
                    "/race-b.bin": b"other", "/changed": b"x" + SMALL[1:]}.get(route, SMALL)
            self.send_response(200)
        if route == "/marker":
            self.send_header("Content-Disposition", "attachment; filename=marker.marker")
        if route == "/archive":
            self.send_header("Content-Disposition", "attachment; filename*=UTF-8''sample.tar.xz")
        if route != "/close":
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass


def check(ok, step):
    if not ok:
        raise SystemExit("Failed: " + step)


def run(exe, work, endpoint):
    base = f"http://127.0.0.1:{endpoint}"
    local = ["--loopback", str(endpoint)]
    profile = work / ".voodoo"

    def invoke(*args, code=0, stdin="", machine=False):
        result = subprocess.run([exe, *args], input=stdin, cwd=work, text=True, encoding="utf-8",
                                capture_output=True, timeout=60)
        check(result.returncode == code, f"exit {result.returncode} wanted {code} at {args[:1]} {result.stderr[:100]} {result.stdout[:120]}")
        check("marker" not in result.stderr + result.stdout, "private output")
        if machine:
            return [json.loads(s) for s in result.stdout.splitlines()]
        return result.stdout

    for args in [[], ["--help"], ["--help", "http"], ["--help", "torrent"], ["--version"]]:
        check("voodoo" in invoke(*args) or "torrent" in args, "help")
    for scheme in ["magnet", "ftp", "sftp", "hls", "dash", "unknown"]:
        out = invoke(scheme + "://synthetic.test/path", "--json", code=2, machine=True)
        check(out[0]["reason"] == "Unsupported", "EXT-01")
    for args in [["--typo"], ["--http", base], [base, "-x", "0"], [base, "-x", "17"], [base, "-o", "../escape"],
                 [base + "/private?marker"], [base, "--checksum", "aa"]]:
        invoke(*args, code=2)
    check(not profile.exists() and not calls, "invalid input side effects")
    sha = hashlib.sha256(SMALL).hexdigest()
    result = invoke(base + "/sample.bin", *local, "-x", "4", "-j", "2", "-d", ".",
                    "--checksum", sha, "--json", machine=True)[0]["task"]
    check(result["verified"] and (work / "sample.bin").read_bytes() == SMALL, "verified small")
    check(calls[-1][1] == "bytes=0-", "initial range")
    invoke(base + "/empty", *local)
    check((work / "empty").read_bytes() == b"", "empty")
    invoke(base + "/large.bin", *local, "--checksum", hashlib.sha256(DATA).hexdigest())
    check((work / "large.bin").read_bytes() == DATA, "24 MiB")
    invoke(base + "/changed", *local, "--checksum", sha, code=3)
    check(not (work / "changed").exists(), "HTTP-09")
    invoke(base + "/close", *local, code=3)
    check(not (work / "close").exists(), "unknown end")
    invoke(base + "/close", *local, "--checksum", sha)
    invoke(base + "/range", *local, "--connections", "2", "--jobs", "1")
    check((work / "range").read_bytes() == SMALL and calls[-1][1:] == ("bytes=1000-4096", '"alpha"'), "HTTP-02")
    invoke(base + "/denied", *local, code=3)
    invoke(base + "/redirect", *local)
    check((work / "redirect").read_bytes() == SMALL and calls[-1][1] is None, "HTTP-08")
    for suffix in ("", " (1)", " (3)"):
        (work / f"archive{suffix}.tar.xz").write_bytes(b"keep")
    invoke(base + "/archive", *local, "--out", "archive", "--conflict", "ask", code=3)
    invoke(base + "/archive", *local, "-o", "archive")
    check((work / "archive (2).tar.xz").read_bytes() == SMALL and
          (work / "archive.tar.xz").read_bytes() == b"keep", "FS-02")
    def competing(suffix):
        invoke(base + f"/race-{suffix}.bin", *local, "--profile", "race-" + suffix, "-o", "same")
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(competing, ["a", "b"]))
    check({(work / "same.bin").read_bytes(), (work / "same (1).bin").read_bytes()} == {SMALL, b"other"},
          "FS-02 concurrent publication")
    before = len(calls)
    invoke(base + "/list.m3u8", *local)
    check(len(calls) == before + 1 and (work / "list.m3u8").read_bytes() == PLAYLIST, "EXT-01")
    line = base + "/marker?marker"
    invoke("--http", *local, "-o", "private", stdin=line + "\n")
    check((work / "private").read_bytes() == SMALL, "private name")
    blocked = invoke("--http", *local, "-o", "private", "--conflict", "ask", "--json",
                     stdin=line + "\n", machine=True, code=3)
    check(blocked[0]["event"] == "blocked" and blocked[0]["id"] > 0, "Ask ID")
    batch = json.dumps({"command": "get", "url": line, "out": "copy"}) + '\n{bad\n{"command":"list"}\n'
    events = invoke("batch", *local, "--json", stdin=batch, machine=True, code=2)
    check([e["event"] for e in events[:3]] == ["completed", "error", "snapshot"], "API-07 NDJSON")
    check(any(t["name"] == "archive (2).tar.xz" for t in events[2]["tasks"]), "FS-02 snapshot")
    check(all(b"marker" not in f.read_bytes() for f in profile.rglob("*") if f.is_file()), "SEC-01")
    if os.name in ("posix", "nt"):
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        interrupt = signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
        pipe = subprocess.Popen([exe, "batch"], cwd=work, creationflags=flags, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            pipe.stdin.write(b'{"command":"list"}\n')
            pipe.stdin.flush()
            check(json.loads(pipe.stdout.readline())["event"] == "snapshot", "batch ready")
            pipe.send_signal(interrupt)
            check(pipe.wait(timeout=10) == 130, "interrupt blocked batch")
        finally:
            pipe.stdin.close()
            if pipe.poll() is None:
                pipe.kill()
                pipe.wait()
        for i in range(2):
            process = subprocess.Popen([exe, "--http", *local, "--limit-rate", "32768", "-o", f"stop{i}"],
                                       cwd=work, creationflags=flags, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            process.stdin.write((base + "/large.bin\n").encode())
            process.stdin.close()
            try:
                for _ in range(150):
                    if any(f.stat().st_size >= 8192 for f in work.glob(".ve-*.part")):
                        break
                    time.sleep(.05)
                invoke("list", "--profile", str(profile) + "/.", code=4)
                process.send_signal(interrupt)
                check(process.wait(timeout=15) == 130, "Ctrl+C")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            last = invoke("list", "--json", machine=True)[0]["tasks"][-1]
            check(last["phase"] == "Paused" and last["bytes"] > 0, "paused")
            invoke("resume", str(last["id"]), "--http", *local, "-o", f"stop{i}", stdin=base + "/large.bin\n")
            check(calls[-1][1:] == (f"bytes={last['bytes']}-{LARGE-1}", '"stable"'), "resume range")
            check((work / f"stop{i}").read_bytes() == DATA, "resume")
    damaged = work / "broken"
    damaged.mkdir()
    (damaged / "owner").touch()
    (damaged / "queue.db").write_bytes(b"invalid")
    invoke("list", "--profile", "broken", code=5)
    print("API-07 FS-02 HTTP-01 HTTP-02 HTTP-08 HTTP-09 EXT-01 passed", sys.platform, flush=True)


if __name__ == "__main__":
    # Give Windows its own hidden test console. Interrupt only the child process group.
    if os.name == "nt" and "--own-console" not in sys.argv:
        info = subprocess.STARTUPINFO()
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = subprocess.SW_HIDE
        process = subprocess.run([sys.executable, "-B", *sys.argv, "--own-console"],
                                 creationflags=subprocess.CREATE_NEW_CONSOLE,
                                 startupinfo=info, capture_output=True, timeout=160)
        sys.stdout.buffer.write(process.stdout)
        sys.stderr.buffer.write(process.stderr)
        raise SystemExit(process.returncode)
    if os.name == "nt":
        sys.argv.pop()
    exe = str(Path(sys.argv[1]).resolve()) if sys.argv[1] != "voodoo" else "voodoo"
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server, tempfile.TemporaryDirectory() as tmp:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        run(exe, Path(sys.argv[2]) if len(sys.argv) > 2 else Path(tmp), server.server_port)
        server.shutdown()
