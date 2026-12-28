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


def sample_child(p, usage):
    try:
        return usage.sample(p.pid)
    except OSError:
        # Linux may tear down /proc/<pid>/fd just before waitpid sees exit.
        # Only forgive the last sample for a confirmed exit. Keep observing
        # siblings on a persistent counter failure, but invalidate that row.
        try:
            p.wait(timeout=.01)
        except subprocess.TimeoutExpired:
            return None
        return 0, 0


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
                sample = sample_child(p, usage)
                if sample is None:
                    result["resource_failure"] = True
                    continue
                size, count = sample
                rss += size
                handles += count
        result["rss"] = max(result["rss"], rss)
        result["handles"] = max(result["handles"], handles)
        if "publish_us" not in result and all((d/"out"/"object").is_file() for d in paths):
            result["publish_us"] = round((monotonic()-start)*1e6)
        if all(p.returncode is not None for p in processes):
            break
        sleep(max(0, start+slot*tick-monotonic()))
    result["cpu_us"] = usage.cpu_us()


def check_outputs(paths, codes, digest):
    """Check every output even when a sibling failed or the observer timed out."""
    errors = []
    for root, code in zip(paths, codes, strict=True):
        issues = []
        out = root/"out"
        marker = out/"control"
        try:
            if marker.is_symlink() or marker.read_bytes() != MARKER:
                issues.append("sentinel-damaged")
        except OSError:
            issues.append("sentinel-missing")
        if code:
            issues.append(f"exit-{code}")
            if (out/"object").exists():
                issues.append("unexpected-publication")
        else:
            try:
                require(sorted(p.name for p in out.iterdir()) == ["control", "object"], "tree")
                verify_file(out/"object", digest)
            except (OSError, ValueError):
                issues.append("invalid-output")
        errors.append(issues)
    return errors


def audit(paths, codes, issues, size):
    written = 0
    for root, code, problems in zip(paths, codes, issues, strict=True):
        log = root/"log"
        if code or "invalid-output" in problems:
            for line in log.read_bytes().splitlines():
                try:
                    if json.loads(line).get("event") == "completed":
                        problems.append("false-completion")
                except (ValueError, AttributeError):
                    problems.append("invalid-event")
        if not code:
            try:
                written += trace(log, size)
            except (ValueError, KeyError, TypeError, IndexError):
                problems.append("invalid-trace")
    return written


def attempt(exe, data, digest, profile, index, mode):
    jobs = profile["jobs"]
    split = mode != "one"
    tail = profile["name"] == "tail"
    row = dict(profile=profile["name"], round=index, mode=mode, result="ok")
    with tempfile.TemporaryDirectory() as work, origins(jobs, data, split, tail) as servers:
        paths, processes, errors = [], [], []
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
            except Exception as error:
                errors.append(type(error).__name__)
            finally:
                for p in processes:
                    if p.poll() is None:
                        p.kill()
                    p.wait(timeout=10)
        launched = paths[:len(processes)]
        codes = [p.returncode for p in processes]
        issues = check_outputs(launched, codes, digest)
        row["verified_us"] = round((monotonic()-start)*1e6)
        if monotonic() >= deadline and "TimeoutError" not in errors:
            errors.append("TimeoutError")
        row["client_written"] = audit(launched, codes, issues, len(data))
        errors.extend(f"job{i}-{error}" for i, group in enumerate(issues) for error in group)
        if row.pop("resource_failure", False):
            errors.append("missing-resource-sample")
        if "publish_us" not in row:
            errors.append("no-publication")
        if tail:
            if servers[0].slow_at:
                offset, when = servers[0].slow_at
                row.update(tail_offset=offset, tail_us=round((when-start)*1e6))
            else:
                errors.append("missing-tail")
        for server in servers:
            with server.cv:
                if not server.cv.wait_for(lambda: not server.active, 5) or server.errors:
                    errors.append("fixture-error")
        row.update(requests=sum(s.requests for s in servers), peak=max(s.peak for s in servers),
                   server_sent=sum(s.sent for s in servers),
                   disconnects=sum(s.disconnects for s in servers))
        if row["server_sent"] < row["client_written"]:
            errors.append("short-log")
        if errors:
            row["result"] = "|".join(errors)
            row.pop("verified_us", None)
            print("failed", row["profile"], index, mode, row["result"], flush=True)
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
