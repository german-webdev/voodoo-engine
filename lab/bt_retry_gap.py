"""Fault injection for the timer-only trial in a disconnected guest."""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bt_worker import Outage, main


class DelayedEviction(Outage):
    def disconnected(self, lt, session, host):
        if self.attempt == 1 and self.verified >= 8 << 20:
            # Let the native thread perform multiple periodic scans while
            # the owner is late consuming the first failed retry.
            start = time.monotonic_ns()
            time.sleep(2.5)
            elapsed = time.monotonic_ns()-start
            with Path("retry-gap").open("x", encoding="ascii") as f:
                print(elapsed, file=f)
        super().disconnected(lt, session, host)


if __name__ == "__main__":
    main(DelayedEviction)
