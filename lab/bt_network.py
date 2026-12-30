"""Independent, exact endpoint observation for the isolated discovery trials."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from bt_isolated import guard
from bt_screen import TRACE
from bt_verify import require
import bt_windows


def target(line):
    v4 = re.search(r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"\)', line)
    v6 = re.search(r'sin6_port=htons\((\d+)\).*inet_pton\(AF_INET6, "([^"]+)"', line)
    require(bool(v4) != bool(v6), "unclassified address")
    match = v4 or v6
    return match[2], int(match[1])


def audit(logs, allowed, ports, processes=0):
    launches = 0
    seen, attached, writes = set(), set(), set()
    utp = ("UDP", "sendto", "127.0.0.1", 19203) in allowed
    bound, listening, accepted = set(), set(), 0
    for lines in logs:
        require(lines and lines[-1] == "+++ exited with 0 +++", "incomplete network trace")
        started = False
        for line in lines:
            if line.startswith("execve("):
                require(not started and line.endswith("= 0"), "unexpected launch")
                started = True
                launches += 1
                continue
            call = line.partition("(")[0]
            if call in ("socket", "getsockname", "getpeername", "setsockopt", "getsockopt",
                        "shutdown", "recvfrom", "recvmsg", "recvmmsg") or line.startswith(("--- ", "+++ ")):
                continue
            if call == "bind":
                require("AF_NETLINK" in line or target(line)[0] in ("127.0.0.1", "::1"),
                        "unexpected bind address")
                tcp = re.match(r'bind\((\d+)<TCP:\[(\d+|127\.0\.0\.1:19300)\]>', line)
                if tcp and target(line) == ("127.0.0.1", 19300) and line.endswith("= 0"):
                    bound.add(tcp.groups())
                continue
            if utp and call in ("listen", "accept", "accept4"):
                # inet_diag can resolve a bound socket between bind and listen,
                # or leave only its inode throughout the trace.
                sock = re.match(r'\w+\((\d+)<TCP:\[(\d+|127\.0\.0\.1:19300)\]>', line)
                require(sock, "unknown listener address")
                fd, address = sock.groups()
                matches = {b for b in bound if b[0] == fd and
                           (address == b[1] or address == "127.0.0.1:19300")}
                require(len(matches) == 1, "listener without exact bind")
                if call == "listen":
                    require(line.endswith("= 0") and not listening, "unexpected listen attempt")
                    listening.update(matches)
                elif " = -1 EAGAIN " not in line:
                    require(matches == listening and re.search(
                        r' = \d+<TCP:\[(?:\d+|127\.0\.0\.1:19300->127\.0\.0\.1:\d+)\]>', line),
                        "unexpected inbound")
                    accepted += 1
                continue
            if call in ("write", "writev") and re.match(r'\w+\(\d+<(?:/|pipe:|anon_inode:)', line):
                continue
            if call in ("sendto", "sendmsg") and "<NETLINK:[" in line and (
                    "nl_pid=0," in line or "NULL, 0)" in line):
                continue
            match = re.match(r'\w+\(\d+<(TCP|UDP)(?:v6)?:\[(.+?)\]>', line)
            require(match and call in ("connect", "sendto", "sendmsg", "write", "writev"),
                    "unclassified network operation "+call)
            proto, addr = match.groups()
            if call == "connect":
                seen.add((proto, "connect", *target(line)))
                if addr.isdecimal() and (" = 0" in line or " = -1 EINPROGRESS" in line):
                    attached.add((proto, addr))
                continue
            if call == "sendto" and "NULL, 0)" not in line or call == "sendmsg" and "msg_name=NULL" not in line:
                seen.add((proto, "sendto", *target(line)))
                continue
            if addr.isdecimal():
                writes.add((proto, addr))
            elif "->" in addr:
                host, port = addr.partition("->")[2].rsplit(":", 1)
                require((proto, "connect", host.strip("[]"), int(port)) in allowed, "unexpected write")
            else:
                require(proto == "TCP" and int(addr.rsplit(":", 1)[1]) in ports,
                        "unobserved source port")
    if utp:
        require(len(listening) == 1 and accepted == 1, "missing inbound probe")
    require(launches == processes, "missing process evidence")
    require(writes <= attached, "unobserved connection")
    require(seen == allowed, "destination mismatch")


def worker_groups(traces, workers):
    """Follow successful process and thread creation, independent of PID ordering."""
    parent, children, streams = {}, [], {}
    for tid, lines in traces.items():
        streams[tid] = []
        for line in lines:
            if not line.startswith(("clone(", "clone3(", "vfork(", "fork(")):
                streams[tid].append(line)
                continue
            if re.search(r" = -1 [A-Z]+ ", line):
                continue
            result = re.search(r" = ([1-9]\d*)$", line)
            require(result, "unclassified creation")
            child = int(result[1])
            require(child in traces and child not in parent, "missing or reused thread")
            parent[child] = tid
            if not re.search(r"\bCLONE_THREAD\b", line):
                children.append(child)
    roots = set(traces)-set(parent)
    require(len(roots) == 1 and len(children) == workers, "missing owner or worker")
    root, = roots
    # The Rust owner prepares the private worker first, then the public worker
    # on the same thread. Neither worker may launch additional processes.
    require(all(parent[c] == root for c in children), "unexpected worker parent")
    roles = {root: 0, **{c: i+1 for i, c in enumerate(children)}}
    groups = [[] for _ in roles]
    for tid, lines in streams.items():
        leader = tid
        visited = set()
        while leader not in roles:
            require(leader not in visited, "thread cycle")
            visited.add(leader)
            leader = parent[leader]
        if tid == leader:
            require(lines and lines[0].startswith("execve("), "missing process start")
        groups[roles[leader]].append(lines)
    return groups


def timed_traces(traces, port, referral):
    """Compare syscall entry times across threads before ordinary trace attribution."""
    first = None
    for lines in traces.values():
        for i, record in enumerate(lines):
            match = re.fullmatch(r"(\d+)\.(\d{6}) +(.+)", record)
            require(match, "missing syscall time")
            line = lines[i] = match[3]
            if line.startswith("connect(") and "sin_port=" in line and target(line) == ("127.0.0.1", port):
                micros = int(match[1])*1_000_000+int(match[2])
                first = micros if first is None else min(first, micros)
    require(len(referral) == 1 and first is not None and first*1000 > referral[0],
            "missing or premature peer attempt")


def observe(cmd, wd, allowed, ports, timeout=60, *, workers=1, by_worker=None, not_before=None):
    if by_worker is not None:
        require(len(by_worker) == workers and set().union(*(s for s, _ in by_worker)) == allowed,
                "worker policy")
    guard()
    if sys.platform == "win32":
        roles = None if by_worker is None else [s for s, _ in by_worker]
        with bt_windows.trace(allowed, workers=workers, roles=roles, not_before=not_before) as client:
            return bt_windows.run(cmd, wd, client, timeout)
    with tempfile.TemporaryDirectory() as logs:
        env = dict(PATH="/usr/bin:/bin", HOME=str(wd), TMPDIR=str(wd),
                   VE_PARENT_NET=os.environ["VE_PARENT_NET"])
        creation = ",clone,clone3,fork,vfork" if by_worker is not None else ""
        result = subprocess.run(["timeout", "-k", "2", str(timeout), "strace", "-ff", "-yy",
                                 *(["-ttt"] if not_before else []),
                                 "-s", "0", "-o", str(Path(logs)/"trace"),
                                 "-e", "trace="+TRACE+",execve,execveat"+creation, *cmd], cwd=wd, env=env, text=True,
                                stdout=subprocess.PIPE, check=True, timeout=timeout+10)
        traces = {int(p.suffix[1:]): p.read_text().splitlines() for p in Path(logs).glob("trace.*")}
        if not_before:
            timed_traces(traces, *not_before)
        if by_worker is None:
            audit(traces.values(), allowed, ports, workers+1)
        else:
            groups = worker_groups(traces, workers)
            for logs, (targets, observed) in zip(groups, [(set(), set()), *by_worker], strict=True):
                audit(logs, targets, observed, 1)
    guard()
    return result.stdout.split()
