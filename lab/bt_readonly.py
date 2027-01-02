"""Read-only, outbound seed for a verified single-file TCP lab grant."""
from hashlib import sha256
from pathlib import Path
import socket
import stat
from struct import unpack
from threading import Event, Thread
from time import monotonic

from bt_discovery import family
from bt_isolated import guard
from bt_recheck import recheck
from bt_strict import BLOCK, check
from bt_wire import HEADER, send


class Stopped(ValueError):
    pass


def stamp(path):
    for entry in (*reversed(path.parents), path):
        meta = entry.lstat()
        if (stat.S_ISLNK(meta.st_mode) or
                getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise Stopped("changed")
        if entry == path:
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                raise Stopped("changed")
            signature = (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)
        elif not stat.S_ISDIR(meta.st_mode):
            raise Stopped("changed")
    return signature


class Seed:
    """The owner keeps the libtorrent session paused and its staging lease live."""
    def __init__(self, lt, session, handle, layout, source, root, rate, limits, history=None):
        self.lt, self.session, self.handle = lt, session, handle
        self.source, self.layout = source, layout
        self.rate = rate
        self.seconds, self.ratio = limits
        self.path = Path(root, *layout.files[0].path)
        self.carried = history[1] if history else 0
        self.connected = False
        try:
            self.signature = stamp(self.path)
            self.file_id = sha256(repr(self.signature).encode("ascii")).hexdigest()
            if history is not None and self.file_id != history[2]:
                raise Stopped("changed")
            self.snapshot = self.contents()
            recheck(root, layout, lambda: False)
            self.next_check = 0
            self.check_file()
        except (ValueError, OSError):
            if history is None:
                raise
            self.file_id = history[2]
            self.started = self.end = monotonic()
            self.reason = "changed"
            self.thread = None
            return
        self.stop = Event()
        self.started = monotonic()
        self.end = None
        self.reason = "seeding"
        self.thread = Thread(target=self.run)
        self.thread.start()

    def contents(self):
        with self.path.open("rb") as published:
            data = published.read(self.source.total+1)
            if len(data) != self.source.total:
                raise Stopped("changed")
            return data

    def check_file(self):
        try:
            if stamp(self.path) != self.signature:
                raise Stopped("changed")
            if monotonic() >= self.next_check:
                if self.contents() != self.snapshot:
                    raise Stopped("changed")
                self.next_check = monotonic()+.1
        except OSError:
            raise Stopped("changed") from None

    def elapsed(self):
        return self.carried+int(((self.end or monotonic())-self.started)*1_000_000_000)

    def counters(self):
        # The sender publishes its terminal state after the last counter update.
        reason = self.reason
        return dict(uploaded=self.source.uploaded, elapsed=self.elapsed(), file_id=self.file_id,
                    state=reason, peers=int(self.connected))

    def close(self):
        if self.thread is None:
            return
        self.stop.set()
        self.thread.join(12)
        check(not self.thread.is_alive(), "seed drain")

    def tick(self):
        if self.stop.is_set():
            raise Stopped("manual")
        if self.seconds and self.elapsed() >= self.seconds*1_000_000_000:
            raise Stopped("time")
        if self.ratio and self.source.uploaded*1000 >= self.source.total*self.ratio:
            raise Stopped("ratio")
        self.check_file()

    def piece(self, index):
        self.session.pop_alerts()
        self.handle.read_piece(index)
        deadline = monotonic()+3
        while True:
            self.tick()
            alert = next((a for a in self.session.pop_alerts()
                          if isinstance(a, self.lt.read_piece_alert)), None)
            if alert is not None:
                check(alert.piece == index, "wrong seed piece")
                size = min(self.layout.piece, self.source.total-index*self.layout.piece)
                data = bytes(alert.buffer)
                start = index*self.layout.piece
                check(data == self.snapshot[start:start+size], "seed piece changed")
                return data
            check(monotonic() < deadline, "seed read timeout")
            self.stop.wait(.005)

    def exchange(self, sock):
        def read(n):
            data = bytearray()
            while len(data) < n:
                self.tick()
                try:
                    segment = sock.recv(n-len(data))
                except TimeoutError:
                    continue
                check(segment, "seed connection closed")
                data.extend(segment)
            return bytes(data)

        sock.settimeout(.1)
        sock.sendall(HEADER+bytes(8)+self.source.topic+self.source.client)
        hello = read(68)
        check(hello[:20] == HEADER and hello[28:48] == self.source.topic and
              hello[48:] != self.source.client, "seed handshake")
        self.connected = True
        count = (self.source.total+self.layout.piece-1)//self.layout.piece
        bits = ((1 << count)-1) << (-count % 8)
        send(sock, b"\5"+bits.to_bytes((count+7)//8, "big"))
        unchoked = False
        cached, data = None, None
        due = monotonic()
        idle = 0
        while True:
            idle += 1
            check(idle <= 128, "seed request budget")
            n = int.from_bytes(read(4), "big")
            check(n <= max(13, 1+(count+7)//8), "seed frame")
            msg = read(n)
            if not msg or (msg[:1] == b"\5" and n == 1+(count+7)//8) or (
                    msg[:1] == b"\4" and n == 5):
                continue
            if msg == b"\2" and not unchoked:
                send(sock, b"\1")
                unchoked = True
                continue
            check(unchoked and msg[:1] == b"\6" and n == 13, "seed request")
            index, offset, size = unpack("!III", msg[1:])
            check(index < count and 0 < size <= BLOCK and offset+size <= self.layout.piece and
                  index*self.layout.piece+offset+size <= self.source.total, "seed range")
            if index != cached:
                data = self.piece(index)
                cached = index
            due = max(due, monotonic())+size/self.rate
            while monotonic() < due:
                self.tick()
                self.stop.wait(min(.05, max(0, due-monotonic())))
            self.tick()
            block = data[offset:offset+size]
            try:
                with self.path.open("rb") as published:
                    published.seek(index*self.layout.piece+offset)
                    if published.read(size) != block:
                        raise Stopped("changed")
            except OSError:
                raise Stopped("changed") from None
            self.tick()
            send(sock, b"\7"+msg[1:9]+block)
            idle = 0
            self.source.uploaded += size
            self.tick()

    def run(self):
        reason = "failed"
        try:
            guard()
            self.tick()
            peer = self.source.start(self.source.total)
            self.tick()
            with socket.socket(family(peer[0])) as sock:
                sock.settimeout(1)
                sock.connect(peer)
                try:
                    self.exchange(sock)
                except Stopped as exc:
                    self.end = monotonic()
                    reason = str(exc)
                    sock.shutdown(socket.SHUT_WR)
                    # Drain already queued requests without sending any more data.
                    until = monotonic()+.2
                    while monotonic() < until and sock.recv(4096):
                        pass
        except Stopped as exc:
            reason = str(exc)
        except (ValueError, RuntimeError, OSError):
            pass
        finally:
            self.connected = False
            self.end = self.end or monotonic()
            try:
                self.source.stop(self.source.total)
            except (ValueError, OSError):
                reason = "failed"
            self.reason = reason
