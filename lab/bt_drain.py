"""Inject loss of piece alerts in one disconnected teardown trial."""
from pathlib import Path
import sys
import weakref

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bt_worker
from bt_strict import check


class Filter:
    def __init__(self, lt, session, pieces, barriers):
        self.lt, self.session = lt, session
        self.pieces, self.barriers = pieces, barriers

    def __getattr__(self, key):
        return getattr(self.session, key)

    def pop_alerts(self):
        kept = []
        for alert in self.session.pop_alerts():
            if isinstance(alert, self.lt.piece_finished_alert):
                self.pieces.add(int(alert.piece_index))
                continue
            if isinstance(alert, self.lt.torrent_paused_alert):
                self.barriers.append("paused")
            elif isinstance(alert, self.lt.cache_flushed_alert) and self.barriers == ["paused"]:
                self.barriers.append("flushed")
            elif isinstance(alert, self.lt.torrent_removed_alert):
                self.barriers.append("removed")
            kept.append(alert)
        return kept


def trial():
    original, respond = bt_worker.open_handle, bt_worker.reply
    refs, barriers, pieces = [], [], set()

    def opened(lt, *args):
        session, handle, indices, count = original(lt, *args)
        refs.extend((weakref.ref(session), weakref.ref(handle)))
        return Filter(lt, session, pieces, barriers), handle, indices, count

    def reply(**fields):
        if "removed" in barriers:
            check(fields == {"retired": 8} and barriers == ["paused", "flushed", "removed"],
                  "missing shutdown barrier")
            check(len(refs) == 2 and all(r() is None for r in refs), "live native wrapper")
            with Path("discarded").open("x", encoding="ascii") as output:
                print(*sorted(pieces), file=output)
            if Path("invalid").exists():
                fields["extra"] = True
        respond(**fields)

    bt_worker.open_handle = opened
    bt_worker.reply = reply
    bt_worker.main()


if __name__ == "__main__":
    trial()
