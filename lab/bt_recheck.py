"""Recheck the paused, private lab tree without trusting progress or resume state."""
from hashlib import sha1, sha256
from pathlib import Path

from bt_strict import BLOCK, check


class Pieces:
    def __init__(self, layout):
        self.layout = layout
        self.digest = sha1()
        self.pending = self.offset = 0

    def add(self, data):
        while data and self.layout.v1:
            n = min(len(data), self.layout.piece-self.pending)
            self.digest.update(data[:n])
            self.pending += n
            if self.pending == self.layout.piece:
                self.finish_piece()
            data = data[n:]

    def finish_piece(self):
        check(self.digest.digest() == self.layout.pieces[self.offset:self.offset+20], "v1 data")
        self.offset += 20
        self.pending = 0
        self.digest = sha1()


def push(stack, digest):
    height = 0
    while height in stack:
        digest = sha256(stack.pop(height)+digest).digest()
        height += 1
    stack[height] = digest


def recheck(root, layout, cancelled, pins=None):
    for _ in scan(root, layout, cancelled, pins):
        pass


def scan(root, layout, cancelled, pins=None):
    """Report bytes read, never verified credit. Only exhaustion proves the result."""
    read = 0
    if pins is not None:
        pins.verify()
    pieces = Pieces(layout)
    pads = dict(layout.padding)
    for i, file in enumerate(layout.files):
        if i in pads:
            pieces.add(bytes(pads[i]))
        path = pins.paths[i] if pins is not None else Path(root, *file.path)
        check(path.is_file() and path.stat().st_size == file.size, "disk layout")
        stack = {}
        with path.open("rb") as source:
            for start in range(0, file.size, BLOCK):
                if cancelled():
                    raise InterruptedError
                block = source.read(BLOCK)
                check(len(block) == min(BLOCK, file.size-start), "short read")
                pieces.add(block)
                if file.root:
                    push(stack, sha256(block).digest())
                read += len(block)
                if read // (1 << 20) != (read-len(block)) // (1 << 20):
                    yield read
        if file.root:
            leaves = (file.size+BLOCK-1)//BLOCK
            for _ in range(leaves, 1 << (leaves-1).bit_length()):
                push(stack, bytes(32))
            check(list(stack.values()) == [file.root], "v2 data")
    if len(layout.files) in pads:
        pieces.add(bytes(pads[len(layout.files)]))
    if pieces.pending:
        pieces.finish_piece()
    check(pieces.offset == len(layout.pieces), "incomplete recheck")
    if pins is not None:
        pins.verify()
