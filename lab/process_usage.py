"""Observe only the CLI children. The CLI has no subprocesses of its own."""
import os
from pathlib import Path
import sys


if sys.platform == "win32":
    import ctypes as c
    from ctypes import wintypes as w

    def bind(library, symbol, result, *args):
        fun = getattr(library, symbol)
        fun.argtypes = args
        fun.restype = result
        return fun

    def checked(value):
        if not value:
            raise c.WinError(c.get_last_error())
        return value

    kernel = c.WinDLL("kernel32", use_last_error=True)
    open_process = bind(kernel, "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
    close_handle = bind(kernel, "CloseHandle", w.BOOL, w.HANDLE)
    times = bind(kernel, "GetProcessTimes", w.BOOL, w.HANDLE, *[c.POINTER(c.c_uint64)]*4)
    handles = bind(kernel, "GetProcessHandleCount", w.BOOL, w.HANDLE, c.POINTER(w.DWORD))

    class Memory(c.Structure):
        _fields_ = [("size", w.DWORD), ("faults", w.DWORD), ("peak", c.c_size_t),
                    ("resident", c.c_size_t), ("other", c.c_size_t * 6)]

    memory = bind(kernel, "K32GetProcessMemoryInfo", w.BOOL, w.HANDLE, c.POINTER(Memory), w.DWORD)

    class Usage:
        def __init__(self):
            self.owned = {}

        def add(self, pid):
            self.owned[pid] = checked(open_process(0x1000, False, pid))

        def sample(self, pid):
            handle = self.owned[pid]
            count, info = w.DWORD(), Memory()
            info.size = c.sizeof(info)
            checked(handles(handle, c.byref(count)))
            checked(memory(handle, c.byref(info), info.size))
            return info.resident, count.value

        def cpu_us(self):
            ticks = 0
            for handle in self.owned.values():
                fields = [c.c_uint64() for _ in range(4)]
                checked(times(handle, *(c.byref(x) for x in fields)))
                ticks += fields[2].value + fields[3].value
            return ticks // 10

        def close(self):
            for handle in self.owned.values():
                checked(close_handle(handle))
else:
    import resource

    def child_time():
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        return usage.ru_utime + usage.ru_stime

    class Usage:
        def __init__(self):
            self.start = child_time()

        def add(self, pid):
            pass

        def sample(self, pid):
            path = Path("/proc") / str(pid)
            pages = int((path / "statm").read_text().split()[1])
            return pages * os.sysconf("SC_PAGE_SIZE"), len(list((path / "fd").iterdir()))

        def cpu_us(self):
            return round((child_time() - self.start) * 1e6)

        def close(self):
            pass
