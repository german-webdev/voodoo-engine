"""SEC-02 / HTTP-08. Run only inside the isolated network created by the launcher."""
import os
from pathlib import Path
import re
import socket
import struct
import threading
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
    lines = trace.read_text().splitlines()
    require(not any("connect(" in s and "AF_UNIX" in s and "ENOENT" not in s for s in lines),
            "Unexpected local resolver service")
    calls = [s for s in lines
             if re.search(r"\b(connect|sendto|sendmsg|sendmmsg)\(", s)
             and "sa_family=AF_INET" in s]
    return proc.stdout, calls


class Resolver:
    """Answer one synthetic FQDN. Change the answer before the first connect."""
    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 53))
        self.answers = []
        self.bad_query = False

    def serve(self):
        while True:
            data, peer = self.socket.recvfrom(1024)
            question = b"\x05pivot\x04test\x00"
            end = 12 + len(question) + 4
            if (data[12:end-4] != question or data[end-2:end] != b"\0\1" or
                    data[end-4:end-2] not in (b"\0\1", b"\0\x1c")):
                self.bad_query = True
                continue
            answer = b""
            if data[end-4:end-2] == b"\0\1":
                ip = "127.0.0.1" if self.answers else "11.22.33.44"
                self.answers.append(ip)
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(ip)
            head = data[:2] + struct.pack("!HHHHH", 0x8180, 1, bool(answer), 0, 0)
            self.socket.sendto(head + data[12:end] + answer, peer)


def main():
    require(Path("/etc/nsswitch.conf").read_text().strip() == "hosts: dns", "Unexpected NSS policy")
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
        resolver = Resolver()
        threading.Thread(target=resolver.serve, daemon=True).start()
        output, calls = observe(trace, [sys.argv[1], "--include-ignored", "--nocapture", "--test-threads=1"])
        port = re.search(r"allowed-port=(\d+)", output)
        require(port and "isolated_sockets" in output and "sec02_pin_dns" in output and
                "http08_redirect_scope" in output, "Test evidence missing")
        require(not resolver.bad_query and resolver.answers == ["11.22.33.44", "127.0.0.1"],
                "Unexpected DNS activity")
        pivot = re.search(r"pivot-port=(\d+)", output)
        require(pivot, "Missing pivot endpoint")
        dns = [s for s in calls if 'inet_addr("127.0.0.1")' in s and "htons(53)" in s]
        pinned = [s for s in calls if 'inet_addr("11.22.33.44")' in s and
                  f"htons({pivot.group(1)})" in s and "connect(" in s]
        require(len(dns) >= 2 and len(pinned) == 1 and
                calls.index(dns[0]) < calls.index(pinned[0]) < max(i for i, s in enumerate(calls) if s in dns),
                "Expected one pinned connection between DNS lookups")
        calls = [s for s in calls if s not in dns + pinned]
        require(len(calls) == 2 and all("connect(" in s and 'inet_addr("127.0.0.1")' in s
                and f"htons({port.group(1)})" in s for s in calls), "Unexpected destination or retry")
        print("SEC-02 HTTP-08: control observed and blocked, 3 allowed TLS connections, 0 forbidden")


if __name__ == "__main__":
    main()
