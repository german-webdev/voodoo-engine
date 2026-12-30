"""Identify the actual worker and owner to the disconnected B-A supervisor."""
import os
from pathlib import Path
import runpy

if __name__ == "__main__":
    pid = os.getpid()
    tmp = Path(f"start-{pid}")
    with tmp.open("x", encoding="ascii") as f:
        print(os.getppid(), pid, file=f)
    tmp.rename(f"active-{pid}")
    runpy.run_path(str(Path(__file__).with_name("bt_worker.py")), run_name="__main__")
