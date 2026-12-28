"""Run the frozen HTTP comparison on local loopback. Write one row per attempt."""
import argparse
from contextlib import ExitStack
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from time import monotonic, sleep

from process_usage import Usage
from profile_http import MIB, PLAN, PLAN_SHA, fixture, origins, require, verify_file

FIELDS = """profile round mode result launch_us publish_us verified_us cpu_us rss handles polls
missed lag_us requests peak disconnects client_written server_sent tail_offset tail_us""".split()
MARKER = b"keep me"


def schedule(smoke=False):
    modes = PLAN["modes"]
    half = PLAN["pairs"] // 2
    for profile in PLAN["profiles"]:
        if smoke and profile["name"] != "single":
            continue
        for index in range(0 if smoke else -PLAN["warmups"], 1 if smoke else PLAN["pairs"]):
            shift = (index % half) % len(modes)
            order = modes[shift:] + modes[:shift]
            for mode in reversed(order) if index >= half else order:
                yield profile, index, mode


def trace(path, size):
    events = [json.loads(line) for line in path.read_bytes().splitlines()]
    chunks = [e["write"] for e in events if e["event"] == "written"]
    require(events[-1]["event"] == "completed" and events[-1]["task"]["verified"]
            and sum(e["event"] == "completed" for e in events) == 1, "completion")
    require(all(c["write_id"] == i for i, c in enumerate(chunks, 1)), "write id")
    cursor = 0
    for chunk in sorted(chunks, key=lambda x: x["start"]):
        require(cursor == chunk["start"] < chunk["end"] <= size, "write coverage")
        cursor = chunk["end"]
    require(cursor == size, "incomplete")
    return cursor


def observe(processes, paths, usage, start, deadline, result):
    tick = PLAN["poll_ms"]/1000
    slot = result["polls"] = result["missed"] = 0
    result["lag_us"] = result["rss"] = result["handles"] = 0
    while True:
        now = monotonic()
        if now >= deadline:
            raise TimeoutError("deadline")
        lag = now - start - slot*tick
        result["lag_us"] = max(result["lag_us"], round(lag*1e6))
        skipped = max(0, int(lag/tick))
        result["missed"] += skipped
        slot += skipped + 1
        result["polls"] += 1
        rss = handles = 0
        for p in processes:
            if p.poll() is None:
                try:
                    size, count = usage.sample(p.pid)
                    rss += size
                    handles += count
                except OSError:
                    if p.poll() is None:
                        raise
        result["rss"] = max(result["rss"], rss)
        result["handles"] = max(result["handles"], handles)
        if "publish_us" not in result and all((d/"out"/"object").is_file() for d in paths):
            result["publish_us"] = round((monotonic()-start)*1e6)
        if all(p.returncode is not None for p in processes):
            break
        sleep(max(0, start+slot*tick-monotonic()))
    require(all(p.returncode == 0 for p in processes), "exit")
    require("publish_us" in result, "no publication")
    result["cpu_us"] = usage.cpu_us()


def attempt(exe, data, digest, profile, index, mode):
    jobs = profile["jobs"]
    split = mode != "one"
    tail = profile["name"] == "tail"
    row = dict(profile=profile["name"], round=index, mode=mode, result="ok")
    with tempfile.TemporaryDirectory() as work, origins(jobs, data, split, tail) as servers:
        paths, processes = [], []
        with ExitStack() as stack:
            usage = Usage()
            stack.callback(usage.close)
            commands = []
            for i, server in enumerate(servers):
                root = Path(work)/str(i)
                paths.append(root)
                (root/"out").mkdir(parents=True)
                (root/"out"/"control").write_bytes(MARKER)
                port = str(server.server_port)
                args = [exe, f"http://127.0.0.1:{port}/object", "--loopback", port,
                        "-d", "out", "--checksum", digest, "--json", "--trace-writes",
                        "--retries", "0", "-x", str(PLAN["parallel"] if split else 1)]
                if mode == "adaptive":
                    args.append("--adaptive")
                commands.append((args, root, stack.enter_context((root/"log").open("wb"))))
            start = monotonic()
            deadline = start + profile["timeout"]
            try:
                for args, root, log in commands:
                    p = subprocess.Popen(args, cwd=root, stdout=log, stderr=subprocess.DEVNULL)
                    processes.append(p)
                    usage.add(p.pid)
                row["launch_us"] = round((monotonic()-start)*1e6)
                observe(processes, paths, usage, start, deadline, row)
                for root in paths:
                    out = root/"out"
                    require(sorted(p.name for p in out.iterdir()) == ["control", "object"], "tree")
                    verify_file(out/"object", digest)
                row["verified_us"] = round((monotonic()-start)*1e6)
                if monotonic() >= deadline:
                    raise TimeoutError("deadline")
                row["client_written"] = sum(trace(d/"log", len(data)) for d in paths)
                if tail:
                    offset, when = servers[0].slow_at
                    row.update(tail_offset=offset, tail_us=round((when-start)*1e6))
            except Exception as error:
                row["result"] = type(error).__name__
                row.pop("verified_us", None)
                print("failed", row["profile"], index, mode, row["result"], flush=True)
            finally:
                for p in processes:
                    if p.poll() is None:
                        p.kill()
                    p.wait(timeout=10)
        for root, p in zip(paths, processes):
            marker = root/"out"/"control"
            if not marker.is_file() or marker.is_symlink() or marker.read_bytes() != MARKER:
                row["result"] = "sentinel-damaged"
            if (p.returncode or row["result"] in {"ValueError", "JSONDecodeError"}) and b'"completed"' in (root/"log").read_bytes():
                row["result"] = "false-completion"
        for server in servers:
            with server.cv:
                if not server.cv.wait_for(lambda: not server.active, 5) or server.errors:
                    row["result"] = "fixture-error"
        row.update(requests=sum(s.requests for s in servers), peak=max(s.peak for s in servers),
                   server_sent=sum(s.sent for s in servers),
                   disconnects=sum(s.disconnects for s in servers))
        if row["result"] == "ok" and row["server_sent"] < row["client_written"]:
            row["result"] = "short-log"
        return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    exe = args.binary.resolve()
    binary = sha256(exe.read_bytes()).hexdigest()
    if not args.smoke:
        require(binary == PLAN["binaries"][sys.platform], "unexpected executable")
        require(not os.environ.get("CI"), "local measurements only")
    bad = 0
    with args.output.open("x", encoding="ascii", newline="") as out:
        print("#", sys.platform, platform.python_version(), PLAN_SHA, binary,
              "smoke" if args.smoke else "full", file=out)
        writer = csv.DictWriter(out, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        data = digest = None
        for profile, index, mode in schedule(args.smoke):
            if data is None or len(data) != profile["mib"] * MIB:
                data, digest = fixture(profile["mib"])
            row = attempt(exe, data, digest, profile, index, mode)
            bad += row["result"] != "ok"
            writer.writerow(row)
            out.flush()
            if mode == "one":
                print(profile["name"], index, bad, "failures", flush=True)
    if bad:
        raise SystemExit(f"{bad} failed attempts")


if __name__ == "__main__":
    main()
