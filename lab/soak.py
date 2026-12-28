"""PERF-03. Run outside CI with psutil, one instrumented Rust consumer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile
from time import monotonic, sleep
import psutil
from profile_http import PLAN, PLAN_SHA, fixture, origins, require, verify_file

P = PLAN["soak"]


def os_peak(p, mem):
    if sys.platform == "win32":
        return mem.peak_wset
    # Linux reports the resident high water in KiB.
    try:
        for line in Path(f"/proc/{p.pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) * 1024
    except FileNotFoundError:
        pass
    return None


def verify(stream, root, digest):
    counts = [0] * P["lanes"]
    metrics = None
    for line in stream:
        event = json.loads(line)
        if "parallel" in event:
            metrics = event["parallel"]
            continue
        lane = event["lane"]
        counts[lane] += 1
        require(counts[lane] == event["generation"], "generation mismatch")
        out = root / str(lane) / "output"
        file = out / "object"
        require(list(out.iterdir()) == [file], "unexpected tree")
        verify_file(file, digest)
        file.unlink()
        out.rmdir()
    require(metrics and min(counts) > 0, "missing final report")
    return counts, metrics


def run(exe, smoke):
    require(smoke or not os.environ.get("CI"), "local measurements only")
    data, digest = fixture(P["mib"])
    warm, duration = (0, 3) if smoke else (P["warmup_s"], P["measured_s"])
    end = warm + duration
    samples = []
    with tempfile.TemporaryDirectory() as work, origins(
            P["lanes"], data, rate=P["kib_per_second_per_range"]*1024) as servers:
        command = [exe, str(end), json.dumps(list(bytes.fromhex(digest)))]
        command.extend(str(s.server_port) for s in servers)
        with ThreadPoolExecutor(1) as pool, subprocess.Popen(
                command, cwd=work, stdout=subprocess.PIPE) as child:
            try:
                verifier = pool.submit(verify, child.stdout, Path(work), digest)
                p = psutil.Process(child.pid)
                start = monotonic()
                for s in servers:
                    s.drain = start + end
                tick = P["poll_ms"]/1000
                next_tick = 0
                while child.poll() is None:
                    if verifier.done():
                        verifier.result()
                    elapsed = monotonic() - start
                    require(elapsed < end + 120, "deadline")
                    if elapsed >= end:
                        sleep(.05)
                        continue
                    try:
                        with p.oneshot():
                            m = p.memory_info()
                            handles = p.num_handles() if sys.platform == "win32" else p.num_fds()
                            cpu = p.cpu_times()
                            private = m.private if sys.platform == "win32" else p.memory_full_info().uss
                    except psutil.NoSuchProcess:
                        break
                    samples.append((elapsed, m.rss, private, handles, sum(s.active for s in servers),
                                    os_peak(p, m), cpu.user+cpu.system))
                    if int(elapsed)//60 > int(next_tick*tick)//60 or next_tick % 600 == 0:
                        print("sample", round(elapsed, 2), samples[-1][1:5],
                              [s.requests for s in servers], [s.disconnects for s in servers], flush=True)
                    next_tick = max(next_tick+1, int(elapsed/tick)+1)
                    sleep(max(0, start+next_tick*tick-monotonic()))
                require(child.wait(timeout=10) == 0, "consumer failed")
                counts, metrics = verifier.result(timeout=60)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        remaining = sum(any(lane.iterdir()) for lane in Path(work).iterdir())
        require(remaining == 0, "unfinished lane")
        require(all(not s.errors and s.sent >= n*len(data)
                    for s, n in zip(servers, counts)), "server mismatch")
    rows = [r for r in samples if warm <= r[0] < end]
    width = min(duration/2, 300)
    early = [r[1] for r in rows if r[0] < warm + width]
    late = [r[1] for r in rows if r[0] >= end - width]
    require(early and late and len(rows) > 1, "empty observation window")
    first, last = median(early), median(late)
    gap = max(b[0]-a[0] for a, b in zip(rows, rows[1:]))
    complete = (len(rows) == round(duration/tick) and len(early) == len(late) == round(width/tick)
                and gap <= 2*tick and rows[-1][5] is not None)
    return dict(plan=PLAN_SHA, smoke=smoke, system=sys.platform, psutil=psutil.__version__,
                probe=sha256(exe.read_bytes()).hexdigest(), verified=counts, unfinished_lanes=remaining,
                parallel=metrics, seconds=duration, requests=sum(s.requests for s in servers),
                disconnects=sum(s.disconnects for s in servers),
                extra_sent=sum(s.sent for s in servers)-sum(counts)*len(data), samples=len(rows), missed=round(duration/tick)-len(rows),
                coverage_complete=complete, first_count=len(early), last_count=len(late),
                first=first, last=last, drift=last-first, max_resident=max(r[1] for r in rows),
                peak_os=rows[-1][5], max_private=max(r[2] for r in rows),
                max_handles=max(r[3] for r in rows), final_handles=rows[-1][3],
                max_active=max(r[4] for r in rows), median_active=median(r[4] for r in rows),
                cpu_s=round(rows[-1][6]-rows[0][6], 3),
                max_gap_s=round(gap, 3))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run(args.probe.resolve(), args.smoke), sort_keys=True))
