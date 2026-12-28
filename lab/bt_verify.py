"""Independent reader for the fixed lab corpus, never for untrusted torrents."""
import base64
from hashlib import sha1, sha256
import json
from pathlib import Path
import re
import sys
from urllib.parse import parse_qsl

P = 1 << 18
B = 1 << 14
LAYOUT = {
    "ve-set": [("a.bin", 0, 196608), ("b.bin", 196608, 131072), ("c.bin", 327680, 196608)],
    "ve-edge": [("empty", 0, 0), ("short", 0, 17), ("tail", 0, 524305)],
    "ve-large.bin": [("ve-large.bin", 0, 64 << 20)],
    "ve-meta.bin": [("ve-meta.bin", 0, 256 << 20)],
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(raw, spans=None):
    pos = 0

    def read(depth=0):
        nonlocal pos
        require(depth < 16 and pos < len(raw), "truncated or deep value")
        tag = raw[pos:pos+1]
        pos += 1
        if tag == b"i":
            end = raw.index(b"e", pos)
            digits = raw[pos:end]
            require(re.fullmatch(rb"0|-?[1-9][0-9]{0,18}", digits), "integer")
            pos = end + 1
            return int(digits)
        if tag in (b"d", b"l"):
            value = {} if tag == b"d" else []
            last = None
            while raw[pos:pos+1] != b"e":
                item = read(depth+1)
                if tag == b"l":
                    value.append(item)
                else:
                    require(isinstance(item, bytes) and (last is None or item > last), "key order")
                    last = item
                    start = pos
                    value[item] = read(depth+1)
                    if spans is not None and depth == 0:
                        spans[item] = raw[start:pos]
            pos += 1
            return value
        end = raw.index(b":", pos)
        digits = raw[pos-1:end]
        require(re.fullmatch(rb"0|[1-9][0-9]{0,8}", digits), "string length")
        pos = end+1+int(digits)
        require(pos <= len(raw), "truncated string")
        return raw[end+1:pos]

    result = read()
    require(pos == len(raw), "trailing bytes")
    return result


def reference(data):
    """Descend into subtrees, including incomplete and entirely missing blocks."""
    layer = []

    def node(start, width):
        if width == B:
            return bytes(32) if start >= len(data) else sha256(data[start:start+B]).digest()
        half = width // 2
        digest = sha256(node(start, half) + node(start+half, half)).digest()
        if width == P and len(data) > P and start < len(data):
            layer.append(digest)
        return digest

    root = node(0, 1 << max(14, (len(data)-1).bit_length()))
    return root, b"".join(layer)


def expected(root, name):
    files = {}
    for filename, offset, length in LAYOUT[name]:
        path = root / "payload" / name
        data = (path if filename == name else path / filename).read_bytes()
        require(len(data) == length, "file length")
        for i in range(0, length, 4096):
            index = (i+offset)//4096
            block = sha256(b"VE-FIXTURE-1" + index.to_bytes(8, "little")).digest() * 128
            require(data[i:i+4096] == block[:length-i], "payload")
        files[filename.encode()] = data
    return files


def verify(raw, files, name, kind, private):
    spans = {}
    top = decode(raw, spans)
    meta = top[b"info"]
    v1, v2 = kind != "v2", kind != "v1"
    urls = [b"http://127.0.0.1:19080/announce", b"http://127.0.0.1:19081/announce"]
    require(top[b"announce"] == urls[0] and top[b"announce-list"] == [[u] for u in urls],
            "tracker tiers")
    require(set(top) == {b"announce", b"announce-list", b"info"} |
            ({b"piece layers"} if v2 else set()), "envelope")
    keys = {b"name", b"piece length"}
    require(meta[b"name"] == name.encode() and meta[b"piece length"] == P, "geometry")
    if private:
        keys.add(b"private")
        require(meta.get(b"private") == 1, "private flag")
    report = {"torrent": sha256(raw).hexdigest(), "files": {}, "padding": []}
    for path, data in files.items():
        report["files"][path.decode()] = {"bytes": len(data), "sha256": sha256(data).hexdigest()}
    if v1:
        keys.add(b"pieces")
        if len(files) == 1:
            keys.add(b"length")
            data, = files.values()
            require(meta[b"length"] == len(data), "single file")
        else:
            keys.add(b"files")
            entries = []
            data = bytearray()
            for path, body in files.items():
                if v2 and len(data) % P:
                    n = P - len(data) % P
                    report["padding"].append([len(data), n])
                    entries.append({b"length": n, b"path": [b".pad", b"%d" % n], b"attr": b"p"})
                    data.extend(bytes(n))
                entries.append({b"path": [path], b"length": len(body)})
                data.extend(body)
            require(entries == meta[b"files"], "v1 order or padding")
        pieces = meta[b"pieces"]
        require(len(pieces) == 20*((len(data)+P-1)//P), "piece count")
        for j in range(0, len(pieces), 20):
            start = j//20*P
            require(sha1(data[start:start+P]).digest() == pieces[j:j+20], "v1 piece")
        report["btih"] = sha1(spans[b"info"]).hexdigest()
        if name == "ve-set" and not v2:
            require(report["btih"] == ("66177ea404489956aea8e96a580a6f9d5223b44a" if private else
                                       "54a9eaba5a4629f029a91d67e6fdadce7ee3f3e5"), "v1 reference")
    if v2:
        keys.update([b"file tree", b"meta version"])
        require(meta[b"meta version"] == 2, "version")
        tree, layers = {}, {}
        for path, body in files.items():
            props = {b"length": len(body)}
            tree[path] = {b"": props}
            if body:
                digest, layer = reference(body)
                props[b"pieces root"] = digest
                report["files"][path.decode()].update(root=digest.hex(), layer=layer.hex())
                if layer:
                    layers[digest] = layer
        require(tree == meta[b"file tree"] and layers == top[b"piece layers"], "v2 tree or layers")
        report["btmh"] = "1220" + sha256(spans[b"info"]).hexdigest()
    require(set(meta) == keys, "info fields")
    return report


def magnets(root, base, report):
    topics = [key for key in ("btih", "btmh") if key in report]
    hashed = {}
    choices = {"": topics}
    if "btih" in topics:
        choices["-base32"] = ["btih"]
    if len(topics) == 2:
        choices.update({"-btih": ["btih"], "-btmh": ["btmh"]})
    for suffix, expected_topics in choices.items():
        raw = (root / (base + suffix + ".magnet")).read_bytes()
        hashed[base + suffix + ".magnet"] = sha256(raw).hexdigest()
        require(raw.startswith(b"magnet:?"), "scheme")
        params = parse_qsl(raw[8:].decode("ascii"), strict_parsing=True)
        require(len(params) == len(expected_topics), "topic count")
        for (key, value), expected_kind in zip(params, expected_topics):
            urn, kind, digest = value.split(":")
            if suffix == "-base32":
                digest = base64.b32decode(digest).hex()
            require((key, urn, kind, digest) == ("xt", "urn", expected_kind, report[expected_kind]),
                    "exact topic")
    report["magnets"] = hashed


def inventory(root, full=True):
    result = {}
    for name in LAYOUT:
        if not full and name.endswith(".bin"):
            continue
        files = expected(root, name)
        for kind in (["v1"] if name == "ve-meta.bin" else ["v1", "v2", "hybrid"]):
            for mode in ("open", "private"):
                base = f"{name}-{kind}-{mode}"
                raw = (root / (base + ".torrent")).read_bytes()
                report = verify(raw, files, name, kind, mode == "private")
                magnets(root, base, report)
                result[base] = report
    return json.dumps(result, sort_keys=True, indent=2).encode() + b"\n"


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    record = inventory(folder)
    (folder / "inventory.json").write_bytes(record)
    print("inventory sha256", sha256(record).hexdigest())
