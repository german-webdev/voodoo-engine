"""Offline admission tests. No native dependency or live peer."""
from dataclasses import replace
from hashlib import sha1, sha256
from pathlib import Path
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from bt_adapter import select
from bt_worker import finished, pause_and_flush, remove_and_wait
from bt_admission import check_subset
from bt_generate import build
from bt_recheck import recheck, scan
from bt_strict import LIMITS, Reader, inspect, match_info, topics
from bt_resolve import collect
from bt_verify import B, P, decode, reference
from verify import bencode


@unittest.skipUnless(sys.platform == "linux", "Linux descriptor aliases")
class StoragePins(unittest.TestCase):
    def setUp(self):
        from bt_pins import PinnedFiles
        from bt_strict import File
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()/"grant"
        self.root.mkdir()
        meta = self.root.stat()
        self.lease = [meta.st_dev, meta.st_ino]
        self.outside = self.root.parent/"sentinel"
        self.outside.write_bytes(b"private")
        self.file = self.root/"tree"/"a.bin"
        self.layout = SimpleNamespace(files=[File(("tree", "a.bin"), 16)])
        self.pin = PinnedFiles

    def test_root_swap_before_prepare_and_budget(self):
        from bt_pins import MAX_PINS
        self.root.rename(self.root.with_name("old"))
        self.root.mkdir()
        with self.assertRaisesRegex(ValueError, "lease changed"):
            self.pin(self.root, self.layout, self.lease)
        self.layout.files *= MAX_PINS
        with self.assertRaisesRegex(ValueError, "descriptor budget"):
            self.pin(self.root, self.layout, self.lease)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_reject_existing_aliases_and_special_files(self):
        self.file.parent.symlink_to(self.root.parent)
        with self.assertRaises(OSError):
            self.pin(self.root, self.layout, self.lease)
        self.file.parent.unlink()
        self.file.parent.mkdir()
        for create in (self.file.symlink_to, self.file.hardlink_to, lambda _: os.mkfifo(self.file)):
            create(self.outside)
            with self.assertRaisesRegex(ValueError, "invalid staged file"):
                self.pin(self.root, self.layout, self.lease)
            self.file.unlink()
        self.file.touch()
        with self.assertRaisesRegex(ValueError, "fresh staging"):
            self.pin(self.root, self.layout, self.lease, fresh=True)
        self.assertEqual(self.outside.read_bytes(), b"private")

    def test_alias_lifetime_and_recheck(self):
        pins = self.pin(self.root, self.layout, self.lease)
        self.addCleanup(pins.close)
        path, = pins.paths
        self.assertEqual(pins.configure(SimpleNamespace(), [2]), {2: str(path)})
        extra = self.root.parent/"extra"
        extra.hardlink_to(self.file)
        with self.assertRaisesRegex(ValueError, "file changed"):
            pins.verify()
        extra.unlink()
        old = self.file.with_name("old")
        self.file.rename(old)
        self.file.symlink_to(self.outside)
        path.write_bytes(b"payload")
        self.assertEqual(old.read_bytes(), b"payload")
        self.assertEqual(self.outside.read_bytes(), b"private")
        with self.assertRaisesRegex(ValueError, "name changed"):
            pins.configure(SimpleNamespace(), [2])
        with self.assertRaisesRegex(ValueError, "name changed"):
            recheck(self.root, self.layout, lambda: False, pins)
        pins.close()
        self.assertFalse(path.exists())


class Synchronization(unittest.TestCase):
    def test_removal_requires_a_fresh_alert(self):
        class Removed:
            pass

        lt = SimpleNamespace(torrent_removed_alert=Removed)
        session, handle = Mock(), Mock()
        session.pop_alerts.side_effect = [[Removed()], [], [Removed()]]
        remove_and_wait(lt, session, handle)
        session.remove_torrent.assert_called_once_with(handle)
        self.assertEqual(session.pop_alerts.call_count, 3)
        session.pop_alerts.side_effect = [[Removed()], []]
        with patch("bt_worker.time.monotonic", side_effect=[0, 20]):
            with self.assertRaisesRegex(ValueError, "removal timeout"):
                remove_and_wait(lt, session, handle)

    def test_checking_is_not_completion(self):
        layout = SimpleNamespace(files=[SimpleNamespace(size=17)])
        lt = SimpleNamespace(torrent_flags=SimpleNamespace(paused=4))
        status = SimpleNamespace(flags=0, state=3, checking_files=1,
                                 checking_resume_data=2, is_finished=True)
        for state, paused, size, expected in ((1, False, 17, False), (2, False, 17, False),
                                              (3, True, 17, False), (3, False, 16, False),
                                              (3, False, 17, True)):
            status.state, status.flags = state, 1 | (4 if paused else 0)
            self.assertEqual(finished(lt, status, [size], layout, [0], [0]), expected)

    def test_pause_and_disk_barrier(self):
        class Paused:
            pass

        class Flushed:
            pass

        lt = SimpleNamespace(torrent_paused_alert=Paused, cache_flushed_alert=Flushed,
                             torrent_flags=SimpleNamespace(paused=4))
        session, handle = Mock(), Mock()
        handle.status.return_value = SimpleNamespace(
            flags=5, errc=SimpleNamespace(value=lambda: 0), total_payload_upload=0)
        session.pop_alerts.side_effect = [[Paused()], [Paused()], [Flushed()], [Flushed()]]
        pause_and_flush(lt, session, handle)
        handle.pause.assert_called_once_with()
        handle.flush_cache.assert_called_once_with()
        # Stale notifications must not release a barrier whose own event is missing.
        for events, failure in (([[Paused()], []], "pause timeout"),
                                ([[], [Paused()], [Flushed()], []], "flush timeout")):
            session.pop_alerts.side_effect = events
            with patch("bt_worker.time.monotonic", side_effect=[0, 20, 40]):
                with self.assertRaisesRegex(ValueError, failure):
                    pause_and_flush(lt, session, handle)


class MetadataWindow(unittest.TestCase):
    def test_out_of_order(self):
        data = bytes(range(251))*600
        parts = [data[i:i+B] for i in range(0, len(data), B)]

        def frame(i, body=None):
            h = bencode({b"msg_type": 1, b"piece": i, b"total_size": len(data)})
            return h+(parts[i] if body is None else body)

        requests = []
        replies = iter([7, 7, 3, 0, 6, 5, 1, 4, 2, 0, 9, 8])

        def receive():
            i = next(replies)
            self.assertIn(i, requests)
            self.assertEqual(len(requests), 10 if 2 in seen else 8)
            seen.add(i)
            return frame(i)

        seen = set()
        self.assertEqual(collect(len(data), requests.append, receive), data)
        self.assertEqual(requests, list(range(10)))
        for bad in ([frame(8)], [frame(-1)], [frame(0, b"short")],
                    [frame(1), frame(1, bytes(B))], [frame(0)]*10,
                    [bencode({b"msg_type": 2, b"piece": 1})]):
            with self.assertRaises(ValueError):
                collect(len(data), lambda _: None, iter(bad).__next__)


class Strict(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / "inputs"
        build(cls.root)
        cls.edge = (cls.root / "ve-edge-hybrid-open.torrent").read_bytes()
        cls.uri = (cls.root / "ve-edge-hybrid-open.magnet").read_bytes()

    def test_canonical(self):
        for raw in (b"", b"i1", b"01:a", b"+1:a", b"-1:a", b"1:a0:", b"d1:bi1e1:ai0ee",
                    b"i-0e", b"i01e", b"i+1e", b"i9223372036854775808e", b"l", b"de0:",
                    b"d1:ai0e1:ai0ee", b"di1ei1ee", b"9"*100+b":", b"l"*65+b"e"*65,
                    self.edge[:-1], self.edge + b"\0"):
            with self.assertRaises(ValueError):
                Reader(raw).finish()
        with self.assertRaises(ValueError):
            inspect(bytearray(self.edge))
        with self.assertRaises(ValueError):
            Reader(b"li1ee", replace(LIMITS, nodes=1)).finish()
        self.assertEqual(Reader(b"li1ee", replace(LIMITS, nodes=2, depth=2)).finish(), [1])

    def test_budgets(self):
        exact = dict(metadata_bytes=len(self.edge), files=3, pieces=4, path_bytes=13,
                     components=2, expanded_paths=38, payload_bytes=524322, trackers=2)
        inspect(self.edge, replace(LIMITS, **exact))
        for key, bound in exact.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                inspect(self.edge, replace(LIMITS, **{key: bound-1}))

    def test_invalid_layout(self):
        for fault in ("missing", "extra", "type", "empty", "wrong", "short", "long", "mixed",
                      "negative", "private", "alias", "pad", "pad-name", "root", "empty-root",
                      "leaf", "order", "version", "zero", "power", "hashes", "no-v1", "extra-v1",
                      "tracker", "symlink", "zero-root", "dict"):
            top = decode(self.edge)
            info = top[b"info"]
            tree = info[b"file tree"]
            layers = top[b"piece layers"]
            key, = layers
            actions = {
                "missing": lambda: top.pop(b"piece layers"),
                "extra": lambda: layers.update({bytes(32): layers[key]}),
                "type": lambda: layers.update({key: [layers[key]]}),
                "empty": layers.clear,
                "wrong": lambda: layers.update({key: bytes(96)}),
                "short": lambda: layers.update({key: layers[key][:64]}),
                "long": lambda: layers.update({key: layers[key]+bytes(32)}),
                "mixed": lambda: info.update({b"length": 1}),
                "negative": lambda: info[b"files"][0].update({b"length": -1}),
                "private": lambda: info.update({b"private": 2}),
                "alias": lambda: info.update({b"name.utf-8": b"../name"}),
                "pad": lambda: info[b"files"].pop(2),
                "pad-name": lambda: info[b"files"][2].update({b"path": [b"file"]}),
                "root": lambda: tree[b"tail"][b""].pop(b"pieces root"),
                "empty-root": lambda: tree[b"empty"][b""].update({b"pieces root": key}),
                "leaf": lambda: tree[b"tail"].update({b"nested": tree[b"empty"]}),
                "order": info[b"files"].reverse,
                "version": lambda: info.update({b"meta version": 3}),
                "zero": lambda: info.update({b"piece length": 0}),
                "power": lambda: info.update({b"piece length": P+1}),
                "hashes": lambda: info.update({b"pieces": bytes(79)}),
                "no-v1": lambda: info.pop(b"pieces"),
                "extra-v1": lambda: info.pop(b"meta version"),
                "tracker": lambda: top.update({b"announce-list": [[]]}),
                "symlink": lambda: tree[b"short"][b""].update({b"attr": b"l"}),
                "zero-root": lambda: tree[b"short"][b""].update({b"pieces root": bytes(32)}),
                "dict": lambda: top.update({b"piece layers": []}),
            }
            actions[fault]()
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                inspect(bencode(top))

    def test_paths(self):
        for parts in ([], [b""], [b".."], [b"."], [b"/root"], [b"a\\b"], [b"b.bin"],
                      [b"B.BIN"], [b"b.bin", b"child"], [b"x:ads"], [b"NuL .dat"],
                      [b"COM1"], [b"aux"], [b"x."], [b"y "], [b"\xff"], [b"\0"], [b".pad"]):
            top = decode((self.root / "ve-set-v1-open.torrent").read_bytes())
            top[b"info"][b"files"][0][b"path"] = parts
            with self.subTest(parts=parts), self.assertRaises(ValueError):
                inspect(bencode(top))

    def test_layers_and_shared_roots(self):
        for n in (1, P-1, P, P+1, 2*P, 4*P+3):
            root, layer = reference(b"x"*n)
            leaf = {b"": {b"length": n, b"pieces root": root}}
            top = {b"info": {b"meta version": 2, b"piece length": P, b"name": b"dir",
                             b"file tree": {b"a": leaf, b"b": leaf}}}
            if n > P:
                top[b"piece layers"] = {root: layer}
            admitted = inspect(bencode(top))
            self.assertEqual(len(admitted.layout.files), 2)
            if n <= P:
                top[b"piece layers"] = {}
                self.assertEqual(inspect(bencode(top)).identity, admitted.identity)
                top[b"piece layers"][root] = root
            else:
                del top[b"piece layers"]
            with self.assertRaises(ValueError):
                inspect(bencode(top))

    def test_subset_witness(self):
        files = {b"a": bytes(196608), b"b": bytes(131072), b"c": bytes(196608)}
        for meta, allowed in (({}, {0, 1}), ({b"meta version": 2}, {1})):
            check_subset(meta, files, allowed, False)
            check_subset(meta, files, set(), True)
            for observed in (set(), {0}, {0, 1, 2}):
                with self.assertRaises(ValueError):
                    check_subset(meta, files, observed, False)
            with self.assertRaises(ValueError):
                check_subset(meta, files, {2}, True)

    def test_partial_scan_does_not_authorize_a_result(self):
        layout = inspect(self.edge).layout
        data = bytes(2 << 20)+b"tail"
        hashes = b"".join(sha1(data[i:i+P]).digest() for i in range(0, len(data), P))
        files = (replace(layout.files[0], path=("first",), size=1, root=b""),
                 replace(layout.files[1], path=("second",), size=len(data)-1, root=b""))
        layout = replace(layout, files=files, padding=(), pieces=hashes, piece=P, v2=b"")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root/"first").write_bytes(data[:1])
            (root/"second").write_bytes(data[1:])
            partial = scan(root, layout, lambda: False)
            self.assertEqual(next(partial), (1 << 20)+1)
            partial.close()
            (root/"second").write_bytes(data[1:-1]+b"x")
            retry = scan(root, layout, lambda: False)
            self.assertEqual(next(retry), (1 << 20)+1)
            self.assertEqual(next(retry), (2 << 20)+1)
            with self.assertRaisesRegex(ValueError, "v1 data"):
                next(retry)
            (root/"second").write_bytes(data[1:])
            self.assertEqual(list(scan(root, layout, lambda: False)),
                             [(1 << 20)+1, (2 << 20)+1])

    def test_disk_checks_both_hashes(self):
        layout = inspect(self.edge).layout
        root = self.root / "payload"
        recheck(root, layout, lambda: False)
        with self.assertRaises(InterruptedError):
            recheck(root, layout, lambda: True)
        with self.assertRaisesRegex(ValueError, "v1 data"):
            recheck(root, replace(layout, pieces=bytes(len(layout.pieces))), lambda: False)
        files = (*layout.files[:2], replace(layout.files[2], root=b"x"*32))
        with self.assertRaisesRegex(ValueError, "v2 data"):
            recheck(root, replace(layout, files=files), lambda: False)

    def test_identity(self):
        admitted = inspect(self.edge)
        expected = admitted.layout
        self.assertEqual(expected.v1, sha1(expected.info).digest())
        self.assertEqual(expected.v2, sha256(expected.info).digest())
        for path in self.root.glob("ve-edge-hybrid-open*.magnet"):
            self.assertEqual(match_info(expected.info, topics(path.read_bytes())), expected)
        self.assertEqual(topics(self.uri + b"&" + self.uri[8:]), topics(self.uri))
        for uri in (self.uri[:-1], self.uri + b"&xt=urn:btih:" + b"0"*40,
                    self.uri + b"&x.pe=invalid", self.uri.replace(b"1220", b"1221"),
                    self.uri[:-64]+b"0"*64, self.uri + b"&xt=urn:btmh:1220"+b"1"*64):
            with self.assertRaises(ValueError):
                match_info(expected.info, topics(uri))
        top = decode(self.edge)
        top[b"announce-list"].pop()
        changed = inspect(bencode(top))
        for identity, ids in ((changed.identity, [0]), (admitted.identity, [1, 1]),
                              (admitted.identity, [-1]), (admitted.identity, [3])):
            with self.assertRaises(ValueError):
                select(identity, admitted, ids, [0, 1, 3], 4)
        self.assertEqual(select(admitted.identity, admitted, [2], [0, 1, 3], 4), [0, 0, 0, 4])


if __name__ == "__main__":
    unittest.main()
