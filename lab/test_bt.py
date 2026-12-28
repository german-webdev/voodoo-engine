"""Cross-platform acceptance of the complete synthetic corpus."""
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

from bt_generate import build
from bt_isolated import DESTINATIONS, observe
from bt_verify import decode, expected, inventory, magnets, verify
from verify import bencode


class Corpus(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "inputs"
            build(root, full=True)
            record = inventory(root)
            self.assertEqual(len(list(root.glob("*.torrent"))), 20)
            self.assertEqual(len(list(root.glob("*.magnet"))), 46)
            self.assertEqual(sha256(record).hexdigest(),
                             "a1314ba93a7d2d233bc89fd2e09149f2ae28aa7d0e7dcd42893e123eb03ec09a")

    def test_observer(self):
        def line(protocol, operation, host, port, result="0"):
            return (f'{operation}(3<{protocol}:[123]>, {{sa_family=AF_INET, sin_port=htons({port}), '
                    f'sin_addr=inet_addr("{host}")}}, 16) = {result}\n')

        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "trace"
            for case, allowed in DESTINATIONS.items():
                status = "-1 ENETUNREACH" if case == "negative" else "0"
                trace = "".join(line(*entry, status) for entry in allowed)
                path.write_text(trace)
                observe(path, allowed)
                for bad in ("", trace + line("UDP", "sendto", "127.0.0.1", 53),
                            trace + "unknown\n", trace.replace("TCP", "UDP"),
                            trace + 'sendto(3<TCP:[127.0.0.1:1234->127.0.0.1:53]>, "", 0, 0, NULL, 0) = 0\n'):
                    path.write_text(bad)
                    with self.assertRaises(ValueError):
                        observe(path, allowed)
                if case == "negative":
                    for bad in (trace.replace(status, "0"), trace.replace("sendto", "connect"),
                                trace.replace("UDP", "TCP").replace("sendto", "connect")):
                        path.write_text(bad)
                        with self.assertRaises(ValueError):
                            observe(path, allowed)

    def test_negative_controls(self):
        for raw in (b"i01e", b"i-0e", b"i0ex", b"d1:ai1e1:ai2ee", b"2:x"):
            with self.assertRaises(ValueError):
                decode(raw)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "inputs"
            build(root)
            base = "ve-edge-hybrid-private"
            raw = (root / (base + ".torrent")).read_bytes()
            args = expected(root, "ve-edge"), "ve-edge", "hybrid", True
            report = verify(raw, *args)
            for fault in ("root", "layer", "padding", "pieces", "privacy"):
                top = decode(raw)
                info = top[b"info"]
                if fault == "root":
                    info[b"file tree"][b"tail"][b""][b"pieces root"] = bytes(32)
                if fault == "layer":
                    top[b"piece layers"].clear()
                if fault == "padding":
                    info[b"files"][2][b"length"] -= 1
                if fault == "pieces":
                    info[b"pieces"] = bytes(len(info[b"pieces"]))
                if fault == "privacy":
                    del info[b"private"]
                with self.subTest(fault=fault), self.assertRaises(ValueError):
                    verify(bencode(top), *args)
            magnet = root / (base + ".magnet")
            magnet.write_bytes(magnet.read_bytes()[:-1])
            with self.assertRaises(ValueError):
                magnets(root, base, report)


if __name__ == "__main__":
    unittest.main()
