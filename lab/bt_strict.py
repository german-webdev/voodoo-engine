"""Offline admission for the lab adapter. No fixture, filesystem or binding imports."""
import base64
from dataclasses import dataclass
from hashlib import sha1, sha256
import re

BLOCK = 16384


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


@dataclass(frozen=True)
class Limits:
    metadata_bytes: int = 16 << 20
    files: int = 100000
    pieces: int = 1 << 20
    path_bytes: int = 1024
    payload_bytes: int = 1 << 40
    nodes: int = 1000000
    depth: int = 64
    trackers: int = 128
    components: int = 32
    expanded_paths: int = 16 << 20


LIMITS = Limits()


class Reader:
    """Canonical bencode with a shared allocation budget and original info span."""
    def __init__(self, data, limits=LIMITS):
        check(type(data) is bytes and len(data) <= limits.metadata_bytes, "input size")
        self.raw = data
        self.pos = 0
        self.remaining = limits.nodes
        self.depth = min(64, limits.depth)
        self.info = None

    def read(self, depth=0):
        self.remaining -= 1
        check(depth < self.depth and self.remaining >= 0 and self.pos < len(self.raw), "budget")
        tag = self.raw[self.pos]
        self.pos += 1
        if tag in (100, 108):  # dictionary or list
            result = {} if tag == 100 else []
            last = None
            while self.raw[self.pos:self.pos+1] != b"e":
                item = self.read(depth+1)
                if tag == 108:
                    result.append(item)
                else:
                    check(type(item) is bytes and (last is None or last < item), "key order")
                    last = item
                    start = self.pos
                    result[item] = self.read(depth+1)
                    if depth == 0 and item == b"info":
                        self.info = self.raw[start:self.pos]
            self.pos += 1
            return result
        integer = tag == 105
        start = self.pos if integer else self.pos-1
        end = self.raw.find(b"e" if integer else b":", start, start+21)
        check(end >= 0, "number length")
        digits = self.raw[start:end]
        check(re.fullmatch(rb"0|-?[1-9][0-9]*", digits), "number")
        n = int(digits)
        self.pos = end+1
        if integer:
            check(-(1 << 63) <= n < 1 << 63, "integer range")
            return n
        check(0 <= n <= len(self.raw)-self.pos, "string length")
        self.pos += n
        return self.raw[end+1:self.pos]

    def finish(self):
        value = self.read()
        check(self.pos == len(self.raw), "trailing data")
        return value


def dictionary(obj, required, optional=()):
    check(type(obj) is dict and set(required) <= obj.keys() <= set(required).union(optional),
          "unsupported or missing fields")


def component(value):
    # Restrict the experiment to portable names. No alternate encodings or short aliases.
    check(type(value) is bytes and 0 < len(value) <= 255 and
          re.fullmatch(rb"[A-Za-z0-9._ -]+", value) and value[-1:] not in (b" ", b".") and
          value.lower() != b".pad" and not re.fullmatch(
              rb"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", value.split(b".")[0].rstrip().upper()),
          "unsafe name")
    return value.decode("ascii")


def length(obj):
    size = obj.get(b"length")
    check(type(size) is int and size >= 0, "file length")
    return size


@dataclass(frozen=True)
class File:
    path: tuple
    size: int
    root: bytes = b""


@dataclass(frozen=True)
class Layout:
    info: bytes
    piece: int
    files: tuple
    private: bool
    v1: bytes
    v2: bytes
    pieces: bytes
    padding: tuple

    def required(self):
        return {f.root: (f.size+self.piece-1)//self.piece
                for f in self.files if f.root and f.size > self.piece}


def geometry(meta, raw, limits=LIMITS):
    v1 = b"pieces" in meta if type(meta) is dict else False
    v2 = b"meta version" in meta if type(meta) is dict else False
    check(v1 or v2, "format")
    keys = [b"name", b"piece length"]
    if v1:
        keys += [b"pieces", b"files" if b"files" in meta else b"length"]
    if v2:
        keys += [b"meta version", b"file tree"]
    dictionary(meta, keys, [b"private"])
    piece = meta[b"piece length"]
    check(type(piece) is int and 0 < piece <= 16 << 20, "piece length")
    check(meta.get(b"private", 0) in (0, 1), "private flag")
    name = component(meta[b"name"])
    old, tree, pads = [], [], []
    total = 0
    if v1:
        if b"files" not in meta:
            total = length(meta)
            old.append(File((name,), total))
        else:
            entries = meta[b"files"]
            check(type(entries) is list and 0 < len(entries) <= limits.files*2, "file count")
            for entry in entries:
                dictionary(entry, [b"length", b"path"], [b"attr"])
                n = length(entry)
                parts = entry[b"path"]
                if b"attr" in entry:
                    check(v2 and entry[b"attr"] == b"p" and n == -total % piece and n and
                          parts == [b".pad", str(n).encode()], "padding")
                    pads.append((len(old), n))
                else:
                    check(type(parts) is list and 0 < len(parts) < limits.components, "path depth")
                    check(not v2 or not n or total % piece == 0, "unaligned file")
                    old.append(File((name, *map(component, parts)), n))
                total += n
        count = (total+piece-1)//piece
        check(0 < count <= limits.pieces and type(meta[b"pieces"]) is bytes and
              len(meta[b"pieces"]) == 20*count, "piece count")
    if v2:
        check(meta[b"meta version"] == 2 and piece >= BLOCK and piece & (piece-1) == 0, "v2")
        roots = {}

        def visit(node, path):
            check(type(node) is dict and node and len(path) <= limits.components, "tree node")
            if b"" in node:
                check(path and len(node) == 1 and len(tree) < limits.files, "leaf")
                props = node[b""]
                dictionary(props, [b"length"], [b"pieces root"])
                n = length(props)
                root = props.get(b"pieces root", b"")
                if n:
                    check(type(root) is bytes and len(root) == 32 and root != bytes(32)
                          and roots.setdefault(root, n) == n, "file root")
                else:
                    check(b"pieces root" not in props, "empty file root")
                tree.append(File(path, n, root))
            else:
                for key, child in node.items():
                    visit(child, (*path, component(key)))

        visit(meta[b"file tree"], ())
        if len(tree) != 1 or len(tree[0].path) != 1:
            tree = [File((name, *f.path), f.size, f.root) for f in tree]
        if v1:
            check(old == [File(f.path, f.size) for f in tree], "hybrid mapping")
        check(sum((f.size+piece-1)//piece for f in tree) <= limits.pieces, "v2 piece count")
    files = tree or old
    check(0 < len(files) <= limits.files and
          0 < sum(f.size for f in files) <= limits.payload_bytes, "payload budget")
    paths = {}
    budget = limits.expanded_paths
    for f in files:
        size = len("/".join(f.path))
        budget -= size
        check(len(f.path) <= limits.components and size <= limits.path_bytes and budget >= 0,
              "path budget")
        node = paths
        for part in f.path:
            check(None not in node, "file as directory")
            spelling, node = node.setdefault(part.lower(), (part, {}))
            check(spelling == part, "case alias")
        check(not node, "duplicate or prefix")
        node[None] = True
    return Layout(raw, piece, tuple(files), bool(meta.get(b"private")),
                  sha1(raw).digest() if v1 else b"", sha256(raw).digest() if v2 else b"",
                  meta.get(b"pieces", b""), tuple(pads))


def blank(piece):
    digest = bytes(32)
    while piece > BLOCK:
        digest = sha256(digest*2).digest()
        piece //= 2
    return digest


def verify_layer(piece, root, count, layer):
    check(type(layer) is bytes and len(layer) == count*32, "layer size")
    level = [layer[i:i+32] for i in range(0, len(layer), 32)]
    level.extend([blank(piece)] * ((1 << (count-1).bit_length()) - count))
    while len(level) > 1:
        level = [sha256(a+b).digest() for a, b in zip(level[::2], level[1::2])]
    check(level[0] == root, "layer mismatch")


@dataclass(frozen=True)
class Admitted:
    raw: bytes
    layout: Layout
    tiers: tuple
    v2_topic: bool = False

    @property
    def identity(self):
        # The ordered file list is completely determined by the canonical info.
        return sha256(self.layout.info + repr(self.tiers).encode("ascii")).digest()


def inspect(raw, limits=LIMITS):
    reader = Reader(raw, limits)
    top = reader.finish()
    dictionary(top, [b"info"], [b"piece layers", b"announce", b"announce-list"])
    layout = geometry(top[b"info"], reader.info, limits)
    required = layout.required()
    layers = top.get(b"piece layers", {})
    check((layout.v2 or b"piece layers" not in top) and type(layers) is dict
          and layers.keys() == required.keys(), "required layers")
    for root, count in required.items():
        verify_layer(layout.piece, root, count, layers[root])
    tiers = top.get(b"announce-list", [[top[b"announce"]]] if b"announce" in top else [])
    check(type(tiers) is list and (tiers or b"announce-list" not in top) and
          all(type(t) is list and t for t in tiers) and
          sum(map(len, tiers)) <= limits.trackers, "tracker count")
    # These are inert manifest entries, never permission to contact an endpoint.
    for tier in tiers:
        for url in tier:
            check(type(url) is bytes and len(url) <= 2048 and
                  re.fullmatch(rb"(?:https?|udp)://[!-~]+", url), "tracker")
    if b"announce" in top:
        check(top[b"announce"] == tiers[0][0], "announce mismatch")
    return Admitted(raw, layout, tuple(map(tuple, tiers)))


def topics(uri):
    check(type(uri) is bytes and len(uri) <= 4096 and uri.startswith(b"magnet:?"), "magnet")
    found = {}
    for pair in uri[8:].split(b"&"):
        match = re.fullmatch(rb"xt=urn:(btih|btmh):([a-zA-Z0-9]+)", pair)
        check(match, "unsupported magnet parameter")
        kind, data = match.groups()
        if kind == b"btmh":
            check(re.fullmatch(rb"1220[0-9A-Fa-f]{64}", data), "btmh")
            digest = bytes.fromhex(data[4:].decode())
        elif re.fullmatch(rb"[a-zA-Z2-7]{32}", data):
            digest = base64.b32decode(data, casefold=True)
        else:
            check(re.fullmatch(rb"[0-9a-fA-F]{40}", data), "btih")
            digest = bytes.fromhex(data.decode())
        check(found.setdefault(kind, digest) == digest, "topic conflict")
    return found


def match_info(raw, requested, limits=LIMITS):
    layout = geometry(Reader(raw, limits).finish(), raw, limits)
    actual = {b"btih": layout.v1, b"btmh": layout.v2}
    check(requested and all(actual.get(k) == v for k, v in requested.items()), "info mismatch")
    return layout
