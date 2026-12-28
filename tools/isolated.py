"""SEC-02 / HTTP-08. Run only inside the isolated network created by the launcher."""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def observe(trace, command):
    proc = subprocess.run(
        ["strace", "-f", "-qq", "-e", "trace=%network", "-s", "0", "-o", str(trace), *command],
        check=True, stdout=subprocess.PIPE, text=True, timeout=90,
        env={**os.environ, "VE_ISOLATED": "1", **{
            key: "http://127.0.0.1:1" for stem in ("http_proxy", "https_proxy", "all_proxy")
            for key in (stem, stem.upper())}, "NO_PROXY": "", "no_proxy": ""})
    calls = [s for s in trace.read_text().splitlines()
             if re.search(r"\b(connect|sendto|sendmsg|sendmmsg)\(", s)
             and "sa_family=AF_INET" in s]
    return proc.stdout, calls


def main():
    require(socket.if_nameindex() == [(1, "lo")], "Need a loopback-only network namespace")
    require(os.readlink("/proc/self/ns/net") != os.environ.get("VE_PARENT_NET", os.readlink("/proc/self/ns/net")),
            "Namespace did not change")
    require(len(Path("/proc/net/route").read_text().splitlines()) == 1, "Unexpected route")
    with tempfile.TemporaryDirectory() as tmp:
        trace = Path(tmp) / "trace"
        code = ("import socket,errno,sys; s=socket.socket(); s.settimeout(1); "
                "sys.exit(s.connect_ex(('192.0.2.7', 80)) != errno.ENETUNREACH)")
        _, negative = observe(trace, [sys.executable, "-c", code])
        require(len(negative) == 1 and "192.0.2.7" in negative[0], "Observer missed control")
        output, calls = observe(trace, [sys.argv[1], "--include-ignored", "--nocapture", "--test-threads=1"])
        port = re.search(r"allowed-port=(\d+)", output)
        require(port and "isolated_sockets" in output and "sec02_pin_dns" in output and
                "http08_redirect_scope" in output, "Test evidence missing")
        require(len(calls) == 2 and all("connect(" in s and 'inet_addr("127.0.0.1")' in s
                and f"htons({port.group(1)})" in s for s in calls), "Unexpected destination or retry")
        print("SEC-02 HTTP-08: control observed and blocked, 2 allowed TLS connections, 0 forbidden")


if __name__ == "__main__":
    main()
