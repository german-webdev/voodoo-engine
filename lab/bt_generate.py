"""Generate synthetic inputs. No network, candidate code or external files."""
import base64
from hashlib import sha1, sha256
from pathlib import Path
import sys

from verify import bencode, blocks

PIECE = 262144
BLOCK = 16384
TRACKERS = [b"http://127.0.0.1:%d/announce" % port for port in (19080, 19081)]


def merkle(data):
    level = [sha256(data[i:i+BLOCK]).digest() for i in range(0, len(data), BLOCK)]
    level.extend([bytes(32)] * ((1 << (len(level)-1).bit_length()) - len(level)))
    layer = b""
    width = BLOCK
    while len(level) > 1:
        if width == PIECE:
            layer = b"".join(level[:(len(data)+PIECE-1)//PIECE])
        level = [sha256(a+b).digest() for a, b in zip(level[::2], level[1::2])]
        width *= 2
    return level[0], layer


def generate(root, name, files, kinds):
    for filename, data in files.items():
        path = root / "payload" / name / filename if len(files) > 1 else root / "payload" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for kind in kinds:
        info = {b"name": name.encode(), b"piece length": PIECE}
        torrent = {b"announce": TRACKERS[0], b"announce-list": [[t] for t in TRACKERS],
                   b"info": info}
        if kind != "v1":
            info[b"meta version"] = 2
            tree = info[b"file tree"] = {}
            layers = torrent[b"piece layers"] = {}
            for filename, data in files.items():
                props = {b"length": len(data)}
                tree[filename.encode()] = {b"": props}
                if data:
                    digest, layer = merkle(data)
                    props[b"pieces root"] = digest
                    if layer:
                        layers[digest] = layer
        if kind != "v2":
            entries, sequence = [], []
            for filename, data in files.items():
                if kind == "hybrid" and sequence and (pad := -len(sequence[-1]) % PIECE):
                    entries.append({b"attr": b"p", b"path": [b".pad", str(pad).encode()],
                                    b"length": pad})
                    sequence.append(bytes(pad))
                entries.append({b"length": len(data), b"path": [filename.encode()]})
                sequence.append(data)
            if len(files) == 1:
                info[b"length"] = len(sequence[0])
            else:
                info[b"files"] = entries
            raw = b"".join(sequence)
            info[b"pieces"] = b"".join(sha1(raw[i:i+PIECE]).digest()
                                       for i in range(0, len(raw), PIECE))
        for mode in ("open", "private"):
            if mode == "private":
                info[b"private"] = 1
            base = f"{name}-{kind}-{mode}"
            (root / (base + ".torrent")).write_bytes(bencode(torrent))
            encoded = bencode(info)
            topics = []
            if kind != "v2":
                digest = sha1(encoded).digest()
                topics.append("urn:btih:" + digest.hex())
            if kind != "v1":
                topics.append("urn:btmh:1220" + sha256(encoded).hexdigest())
            variants = {"": topics}
            if kind != "v2":
                variants["-base32"] = ["urn:btih:" + base64.b32encode(digest).decode()]
            if kind == "hybrid":
                variants.update({"-btih": topics[:1], "-btmh": topics[1:]})
            for suffix, values in variants.items():
                (root / (base + suffix + ".magnet")).write_bytes(
                    ("magnet:?xt=" + "&xt=".join(values)).encode())


def build(root, full=False):
    root.mkdir()
    data = b"".join(blocks(524305))
    kinds = ("v1", "v2", "hybrid")
    generate(root, "ve-set", {"a.bin": data[:196608], "b.bin": data[196608:327680],
                              "c.bin": data[327680:524288]}, kinds)
    generate(root, "ve-edge", {"empty": b"", "short": data[:17], "tail": data}, kinds)
    if full:
        for name, mib, formats in [("ve-large.bin", 64, kinds), ("ve-meta.bin", 256, ("v1",))]:
            generate(root, name, {name: b"".join(blocks(mib << 20))}, formats)


if __name__ == "__main__":
    build(Path(sys.argv[1]), full=True)
