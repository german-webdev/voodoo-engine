"""Sample the Rust owner and each pinned worker, excluding the observer."""
import os
from pathlib import Path
import sys
from time import monotonic_ns, sleep

from bt_verify import require

from process_usage import Usage

if sys.platform != "win32":
    def child_cpu(owner):
        # The owner has reaped every worker and is waiting for our acknowledgement.
        fields = Path(f"/proc/{owner}/stat").read_text().rsplit(")", 1)[1].split()
        return sum(map(int, fields[11:15])) * 1_000_000 // os.sysconf("SC_CLK_TCK")


def sample(wd, done, times, count, verify, *, markers=("first", "again")):
    usage = Usage()
    seen = set()
    owner = None
    peak = handles = observations = 0
    due = 0
    try:
        while not done.done():
            for label in ("ready", *markers, "finished"):
                if label not in times and (wd/label).exists():
                    times[label] = monotonic_ns()
                    if label == "ready":
                        times["add"] = monotonic_ns()
                        (wd/"add").touch(exist_ok=False)
            now = monotonic_ns()
            if now >= due or "finished" in times:
                due = now + 50_000_000
                for path in wd.glob("active-*"):
                    parent, worker = map(int, path.read_text().split())
                    if owner is None:
                        owner = parent
                        usage.add(owner)
                    require(parent == owner and path.name == f"active-{worker}", "worker identity")
                    if worker not in seen:
                        seen.add(worker)
                        usage.add(worker)
                if owner is not None:
                    rss, opened = usage.sample(owner)
                    for pid in seen:
                        try:
                            resident, current = usage.sample(pid)
                        except (FileNotFoundError, ProcessLookupError):
                            continue
                        except OSError:
                            if not exited(usage, pid):
                                raise
                            continue
                        rss += resident
                        opened += current
                    peak = max(peak, rss)
                    handles = max(handles, opened)
                    observations += 1
                if "finished" in times:
                    require(len(seen) == count and observations > 1 and peak and handles, "resource data")
                    cpu = usage.cpu_us() if sys.platform == "win32" else child_cpu(owner)
                    verify()
                    times["checked"] = monotonic_ns()
                    (wd/"observed").touch(exist_ok=False)
                    return cpu, peak, handles, observations
            sleep(.002)
        raise ValueError("missing trial completion")
    finally:
        usage.close()


def exited(usage, pid):
    if sys.platform != "win32":
        # Linux can revoke access to /proc/PID/fd while tearing down the
        # process, even before its stat entry disappears. Fail on live denial.
        for _ in range(10):
            try:
                state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except (FileNotFoundError, ProcessLookupError):
                return True
            if state in ("X", "Z"):
                return True
            sleep(.005)
        return False
    from process_usage import bind, checked, kernel, c, w
    status = w.DWORD()
    query = bind(kernel, "GetExitCodeProcess", w.BOOL, w.HANDLE, c.POINTER(w.DWORD))
    checked(query(usage.owned[pid], c.byref(status)))
    return status.value != 259
