"""Independent observation for the disconnected Windows Hyper-V lab only."""
from contextlib import contextmanager
import ctypes as c
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import uuid

from bt_verify import require


class Route(c.Structure):
    """MIB_IPFORWARD_ROW2 on x64, with the unused fields grouped."""
    _fields_ = [("luid", c.c_uint64), ("index", c.c_uint32),
                ("prefix", c.c_byte * 32), ("next_hop", c.c_byte * 28),
                ("suffix", c.c_byte * 32)]


class Table(c.Structure):
    _fields_ = [("count", c.c_uint32), ("first", Route)]


def routes():
    api = c.WinDLL("iphlpapi.dll", winmode=0x800)
    data = c.POINTER(Table)()
    require(api.GetIpForwardTable2(0, c.byref(data)) == 0 and data, "route query")
    try:
        n = data.contents.count
        require(0 < n <= 1024, "route count")
        rows = (Route * n).from_address(c.addressof(data.contents.first))
        return {r.index for r in rows}
    finally:
        api.FreeMibTable(data)


def guard():
    import winreg
    require(os.environ.get("VE_BT_GUEST") == "isolated" and c.sizeof(c.c_void_p) == 8,
            "disconnected guest required")
    version = sys.getwindowsversion()
    require(version.major == 10 and version.product_type == 1 and
            os.environ.get("PROCESSOR_ARCHITECTURE") == "AMD64", "desktop x64 required")
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as bios:
        require(winreg.QueryValueEx(bios, "SystemManufacturer")[0] == "Microsoft Corporation"
                and winreg.QueryValueEx(bios, "SystemProductName")[0] == "Virtual Machine",
                "Hyper-V guest required")
    require(routes() == {1}, "non-loopback route")
    volume = Path(tempfile.gettempdir()).resolve().anchor
    fs = c.create_unicode_buffer(32)
    api = c.WinDLL("kernel32.dll", winmode=0x800)
    require(api.GetDriveTypeW(volume) == 3 and
            api.GetVolumeInformationW(volume, None, 0, None, None, None, fs, len(fs))
            and fs.value == "NTFS", "fixed NTFS required")


def failure(stderr):
    # Return only fixed labels, never a command, guest path or ETW payload.
    reasons = ("PID reuse", "Client exit", "Unexpected pair owner", "Unexpected pair",
               "Unexpected IP activity", "Missing IPv6 destination", "Unexpected listener",
               "Multiple listeners", "Unapproved listener", "Unmatched refusal",
               "Missing socket creation", "Incomplete process trace", "Incomplete pair",
               "Missing probe", "Unexpected worker parent")
    return next((reason for reason in reasons if reason.encode() in stderr), "ETW reader failed")


def observe(records, allowed, negative, workers, roles=None):
    """Require matching process lifetimes, socket attempts and kernel traffic."""
    require(records["children"] == workers and records["exits"] == workers + 1,
            "missing process evidence")
    require(records["refused"] == (len(allowed) if negative else 0), "refusal mismatch")
    if roles is None:
        targets(records["attempts"], records["traffic"], allowed, negative)
        return
    require(not negative and len(roles) == workers and set().union(*roles) == allowed,
            "worker policy")
    # Keep launch order even when the OS assigns non-monotonic process IDs.
    groups = [([], []) for _ in range(workers+1)]
    for column, key in enumerate(("attempts", "traffic")):
        for a, b, c, role in records[key]:
            require(type(role) is int and 0 <= role <= workers, "unknown worker")
            groups[role][column].append((a, b, c))
    for (attempts, traffic), role in zip(groups, [set(), *roles], strict=True):
        targets(attempts, traffic, role, False)


def targets(operations, traffic, allowed, negative):
    expected = {(proto, host, port) for proto, _, host, port in allowed}
    attempts = set()
    for op, protocol, raw in operations:
        address = bytes.fromhex(raw)
        port = int.from_bytes(address[2:4], "big")
        if address[:2] == b"\x17\x00":
            require(len(address) >= 28 and not any(address[24:28]), "invalid IPv6 socket")
            host = socket.inet_ntop(socket.AF_INET6, address[8:24])
        else:
            require(len(address) >= 16 and address[:2] == b"\x02\x00", "unknown address")
            host = socket.inet_ntoa(address[4:8])
        require(op in (1007, 1013, 1018, 1021), "unknown AFD operation")
        require(protocol in (socket.IPPROTO_UDP, socket.IPPROTO_TCP), "unknown transport")
        proto = "UDP" if protocol == socket.IPPROTO_UDP else "TCP"
        operation = "sendto" if op in (1007, 1013) else "connect"
        attempts.add((proto, operation, host, port))
    packets = set()
    for event, ip, port in traffic:
        if event in (26, 28, 58):
            require(type(ip) is str and ip == "::1", "unexpected IPv6 traffic")
            host = ip
        else:
            require(event in (10, 12, 42), "unexpected network operation")
            host = socket.inet_ntoa(ip.to_bytes(4, "little"))
        packets.add(("UDP" if event in (42, 58) else "TCP", host, socket.ntohs(port)))
    require(attempts == allowed, "socket target mismatch")
    require(packets == (set() if negative else expected), "kernel traffic mismatch")


class TraceStats(c.Structure):
    """EVENT_TRACE_PROPERTIES with space for both ETW names on x64."""
    _fields_ = [("size", c.c_uint32), ("wnode_tail", c.c_byte * 44),
                ("settings", c.c_uint32 * 10), ("lost", c.c_uint32),
                ("written", c.c_uint32), ("log_lost", c.c_uint32),
                ("realtime_lost", c.c_uint32), ("thread", c.c_void_p),
                ("file_offset", c.c_uint32), ("name_offset", c.c_uint32),
                ("names", c.c_wchar * 2050)]


def stop(name, logman):
    stats = TraceStats()
    stats.size = c.sizeof(stats)
    stats.name_offset = TraceStats.names.offset
    stats.file_offset = stats.name_offset + 2050
    control = c.WinDLL("advapi32.dll", winmode=0x800).ControlTraceW
    control.argtypes = [c.c_uint64, c.c_wchar_p, c.POINTER(TraceStats), c.c_uint32]
    if control(0, name, c.byref(stats), 1):
        subprocess.run([logman, "stop", name, "-ets"], check=True,
                       stdout=subprocess.DEVNULL, timeout=30)
        raise ValueError("missing trace statistics")
    require(stats.written and not (stats.lost or stats.log_lost or stats.realtime_lost),
            "lost network events")


@contextmanager
def trace(allowed, negative=False, workers=0, roles=None, not_before=None):
    """Start an ephemeral session before the client and drain it after exit."""
    guard()
    system = Path(os.environ["SystemRoot"]) / "System32"
    logman = system / "logman.exe"
    shell = system / "WindowsPowerShell/v1.0/powershell.exe"
    name = "ve31-" + uuid.uuid4().hex
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "network.etl"
        providers = Path(work) / "providers.txt"
        providers.write_text("Microsoft-Windows-Kernel-Process 0x10 5\n"
                             "Microsoft-Windows-Kernel-Network 0xffffffffffffffff 5\n"
                             "Microsoft-Windows-Winsock-AFD 0xffffffffffffffff 5\n",
                             encoding="ascii")
        subprocess.run([logman, "create", "trace", name, "-ets", "-o", path, "-bs", "128",
                        "-nb", "32", "128", "-pf", providers],
                       check=True, stdout=subprocess.DEVNULL, timeout=20)
        client = []
        try:
            yield client
        finally:
            stop(name, logman)
        guard()
        require(len(client) == 1 and path.is_file(), "missing trace")
        reader = Path(__file__).with_name("bt_events.ps1")
        result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command",
                                 reader.read_text(encoding="utf-8")],
                                env=dict(os.environ, VE_ETL=str(path), VE_CLIENT=str(client[0]),
                                         VE_SUPERVISOR=str(os.getpid()),
                                         VE_TIMED_PORT=str(not_before[0]) if not_before else "",
                                         VE_SCOPE="workers" if roles is not None else "",
                                         VE_UTP="probe" if ("UDP", "sendto", "127.0.0.1", 19203)
                                         in allowed else ""),
                                capture_output=True, timeout=300)
        if result.returncode:
            raise ValueError(failure(result.stderr))
        records = json.loads(result.stdout)
        observe(records, allowed, negative, workers, roles)
        if not_before:
            check_attempt(records["firstConnect"], not_before[1])


def check_attempt(ticks, referral):
    # DateTime UTC ticks count 100 ns from 0001-01-01. Reject ties as ambiguous.
    require(type(ticks) is int and len(referral) == 1 and
            (ticks-621355968000000000)*100 > referral[0], "missing or premature peer attempt")


def run(command, cwd, client, timeout):
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, text=True,
                          env=dict(os.environ, TEMP=str(cwd), TMP=str(cwd))) as proc:
        client.append(proc.pid)
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        require(proc.returncode == 0, f"client exit {proc.returncode}")
        return out.split()
