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


def observe(cmd, wd, allowed, ports, timeout=60, *, workers=1):
    guard()
    if sys.platform == "win32":
        with bt_windows.trace(allowed, workers=workers) as client:
            return bt_windows.run(cmd, wd, client, timeout)
    with tempfile.TemporaryDirectory() as logs:
        env = dict(PATH="/usr/bin:/bin", HOME=str(wd), TMPDIR=str(wd),
                   VE_PARENT_NET=os.environ["VE_PARENT_NET"])
        result = subprocess.run(["timeout", "-k", "2", str(timeout), "strace", "-ff", "-yy",
                                 "-s", "0", "-o", str(Path(logs)/"trace"),
                                 "-e", "trace="+TRACE+",execve,execveat", *cmd], cwd=wd, env=env, text=True,
                                stdout=subprocess.PIPE, check=True, timeout=timeout+10)
        audit([p.read_text().splitlines() for p in Path(logs).glob("trace.*")], allowed, ports, workers+1)
    guard()
    return result.stdout.split()
