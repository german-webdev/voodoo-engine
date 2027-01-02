"""Cross-platform acceptance of the complete synthetic corpus."""
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import socket
import unittest

from unittest.mock import MagicMock, Mock, patch

from bt_admission import frames
from bt_generate import build
from bt_windows import observe as observe_windows
from bt_strict import inspect, match_info, topics
from bt_isolated import DESTINATIONS, observe
from bt_screen import observe as observe_candidate
from bt_verify import decode, expected, inventory, magnets, verify
from verify import bencode


class Corpus(unittest.TestCase):
    def test_lease_witness(self):
        from bt_recovery import check_lease
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            check_lease(root, False)
            with self.assertRaises(ValueError):
                check_lease(root, True)
            if os.name == "nt":
                import _winapi as api
                lock = root/".#ve31-lock"
                lock.touch()
                with self.assertRaises(ValueError):
                    check_lease(root, True)
                # Match the NTFS lease's exclusive access and delete-on-close.
                handle = api.CreateFile(str(lock), api.GENERIC_WRITE, 0, 0,
                                        api.OPEN_EXISTING, 0x04000000, 0)
                close = api.CloseHandle
            else:
                import fcntl
                handle = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                close = os.close
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                check_lease(root, True)
                with self.assertRaises(ValueError):
                    check_lease(root, False)
            finally:
                close(handle)
            check_lease(root, False)

    def test_perf_worker_exit(self):
        from bt_perf_watch import exited
        with patch("bt_perf_watch.sys.platform", "linux"), patch("bt_perf_watch.sleep"), \
                patch("bt_perf_watch.Path.read_text") as read:
            read.return_value = "123 (still running) R 1"
            self.assertFalse(exited(None, 123))
            read.side_effect = ["123 (exiting) S 1", "123 (exiting) Z 1"]
            self.assertTrue(exited(None, 123))
            read.side_effect = FileNotFoundError
            self.assertTrue(exited(None, 123))
            read.side_effect = PermissionError
            with self.assertRaises(PermissionError):
                exited(None, 123)

    def test_perf_return_barriers(self):
        from bt_outage import verify_retries
        from bt_perf import report
        self.assertEqual(verify_retries([2, 6, 14, 30]), 4)
        with self.assertRaisesRegex(ValueError, "short retry interval"):
            verify_retries([3.8, 6, 14, 30])
        stamps = dict(launch=1, ready=10, add=100, announce=200, connect=300,
                      payload=400, piece=450, first=6501, available=120_000_000_000)
        for label, delta in zip(("reannounce", "reconnect", "resumed", "piece_back", "again",
                                 "last", "finished", "checked"), range(2, 10)):
            stamps[label] = stamps["available"] + delta*1000
        for drain in (899_999, 900_000, 20_000_000):
            data = (f"phase 0 1 1 2 3 6 10 30000010 60100010 {60100010+drain} "
                    "phase 120000001 1 1 2 3 6 0 0 7 8 poll 1201 1 300").split()
            if drain < 900_000:
                self.assertEqual(report(stamps, data, True, 100, 200, 3, 5)["drain_us"], drain)
            else:
                with self.assertRaisesRegex(ValueError, "stall and release"):
                    report(stamps, data, True, 100, 200, 3, 5)

    def test_long_late_change(self):
        from bt_cycles import BREAKS, NAME, OTHER, verify_trees
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root/"payload").mkdir()
            (root/"payload"/NAME).write_bytes(b"main")
            for epoch in range(1, BREAKS+1):
                queued = root/f"other-{epoch}"
                queued.mkdir()
                (queued/OTHER).write_bytes(b"queued")
            verify_trees(root, b"main", b"queued")
            (queued/OTHER).write_bytes(b"edited")
            with self.assertRaisesRegex(ValueError, "verified bytes"):
                verify_trees(root, b"main", b"queued")
            (queued/OTHER).write_bytes(b"queued")
            (queued/"extra").touch()
            with self.assertRaisesRegex(ValueError, "verified tree"):
                verify_trees(root, b"main", b"queued")

    def test_long_cycle_evidence(self):
        from bt_cycles import offset, report
        from bt_perf import NS, schedule
        self.assertEqual(schedule("long"), [("cycles", 1)])
        self.assertEqual([offset(i)//NS for i in range(1, 7)], list(range(155, 1800, 300)))
        with self.assertRaises(ValueError):
            offset(7)
        times = dict(add=0, finished=1800*NS, checked=1801*NS)
        phases, answer = [], []
        allowed = 0
        for i in range(7):
            lost = offset(i+1) if i < 6 else 1780*NS
            phases.append(dict(allowed=allowed, announce=allowed+10, connect=allowed+20,
                               payload=allowed+30, piece=allowed+40, last=lost-1, lost=lost,
                               sent=set(range(i*512*16384, (i+1)*512*16384 if i < 6 else 64 << 20, 16384))))
            times[f"again-{i+1}" if i else "first-1"] = allowed+NS
            answer.extend(f"phase {allowed//1000} 1 2 3 4 1000000".split())
            if i < 6:
                delta = (lost-allowed)//1000
                answer.extend(str(delta+t) for t in (0, 30000000, 60000000, 60100000))
                phases.append(dict(announce=lost+61*NS, connect=lost+62*NS, payload=lost+63*NS,
                                   piece=lost+64*NS, last=lost+65*NS, sent=set(range(0, 3 << 18, 16384))))
                allowed = lost+120*NS
            else:
                answer.extend("0 0 4000000 5000000".split())
        answer.extend("poll 28300 1 400".split())
        def check():
            return report(answer, times, phases, (100, 200, 3, 5))
        result = check()
        self.assertEqual(result["worst_us"], 1000000)
        self.assertEqual(result["allowed_7_us"], 1775000000)
        self.assertEqual(result["grant_2_us"], 1)
        self.assertEqual(result["stall_1_us"], 30000000)
        answer[12] = "0"
        with self.assertRaisesRegex(ValueError, "owner order"):
            check()
        answer[12] = str(phases[2]["allowed"]//1000)
        times["checked"] = 1799*NS
        with self.assertRaisesRegex(ValueError, "verification order"):
            check()
        times["checked"] = 1801*NS
        times["finished"] -= 1
        with self.assertRaisesRegex(ValueError, "duration"):
            check()
        times["finished"] += 1
        original = phases[1].copy()
        fields = ("announce", "connect", "payload", "piece", "last")
        for seconds, label in enumerate(fields, 1):
            phases[1][label] = phases[0]["lost"]+seconds*NS
        with self.assertRaisesRegex(ValueError, "queue handoff"):
            check()
        phases[1] = original
        phases[1]["last"] = phases[2]["allowed"]
        with self.assertRaisesRegex(ValueError, "queue handoff"):
            check()
        phases[1]["sent"].remove(0)
        with self.assertRaisesRegex(ValueError, "phase evidence"):
            check()

    def test_perf_batches(self):
        from bt_perf import schedule, summarize
        runs = [entry for batch in ("base", "early", "late") for entry in schedule(batch)]
        for mode, seconds in (("torrent", 10), ("magnet", 20), ("return", 15)):
            samples = [n for key, n in runs if key == mode]
            self.assertEqual([n for n in samples if n <= 0], [-1, 0]*(2 if mode == "return" else 1))
            records = [(n, {"first_us": seconds*1_000_000}) for n in samples if n > 0]
            self.assertEqual([n for n, _ in records], list(range(1, 21)))
            self.assertTrue(summarize(records, mode)["within_limit"])
            records[0][1]["first_us"] += 1
            self.assertEqual(summarize(records, mode)["worst_us"], seconds*1_000_000+1)
            self.assertTrue(summarize(records, mode)["within_limit"])
            records[1][1]["first_us"] += 1
            self.assertFalse(summarize(records, mode)["within_limit"])
            for bad in (records[1:], records+[records[0]], records[:-1]+[records[0]]):
                with self.assertRaises(ValueError):
                    summarize(bad, mode)

    def test_perf_clock_includes_observer(self):
        from bt_perf import report
        stamps = dict(launch=1, ready=10, add=100, announce=200, connect=300,
                      payload=400, piece=450, first=6501, last=8000, finished=10000, checked=11000)
        data = "phase 0 1 1 2 3 6 0 0 8 9 poll 14 1 300".split()
        result = report(stamps, data, False, 100, 200, 3, 5)
        self.assertEqual(result["first_us"], 7)
        self.assertEqual(result["verified_us"], 6)
        for changed in (dict(first=390), dict(first=5100), dict(checked=180_000_000_101)):
            with self.assertRaises(ValueError):
                report(dict(stamps, **changed), data, False, 100, 200, 3, 5)

    def test_discovery_consent(self):
        from bt_discovery import Discovery, V4, V6, parse_magnet, peer_list
        url = b"http://127.0.0.1:19082/announce"
        topic = bytes(20)
        magnet = b"magnet:?xt=urn:btih:"+b"a"*40+b"&tr="+url
        self.assertEqual(parse_magnet(magnet, 0)[1], ((url,),))
        for route in ("dht", "seed", "tiers", True):
            with self.assertRaises(ValueError):
                parse_magnet(magnet, route)
        for route in ("tiers", 1, {"fallback": 1}):
            with self.assertRaises(ValueError):
                Discovery(route, topic, ((url, b"http://outside.invalid/announce"),), 1)
        for peer in ([{b"ip": V4.encode(), b"port": 53}], b"short",
                     socket.inet_aton(V4)+b"\x4b\x03"+socket.inet_aton("192.0.2.1")+b"\x4b\x03"):
            with self.assertRaises(ValueError):
                peer_list({b"peers": peer}, V4)
        self.assertEqual(peer_list({b"peers6": bytes(15)+b"\x01\x4b\x03"}, V6), [(V6, 19203)])

    def test_timer_bounds_first_contact_per_port(self):
        from bt_outage import Witness, HOST
        timer = {"ready": 120}
        roles = [(set(), set()) for _ in range(3)]
        events = [(port, event, 0) for port in (19082, 19083)
                  for event in (b"started", b"stopped")]
        with tempfile.TemporaryDirectory() as work, patch("bt_outage.bind") as bind, \
                patch("bt_outage.monotonic") as clock:
            wd = Path(work)
            (wd/"paused").touch()
            tracker = Witness(None, 19082, wd, roles, 0, events, timer)
            peer = Witness(None, 19203, wd, roles, 0, events, timer)
            bind.return_value.accept.return_value = (Mock(), (HOST, 41001))
            for t in (119, 125):
                clock.return_value = t
                with self.assertRaisesRegex(ValueError, "unexpected retry"):
                    tracker.accept()
            clock.return_value = 121
            tracker.accept()
            events.append((19082, b"started", 0))
            clock.return_value = 126
            with self.assertRaisesRegex(ValueError, "unexpected retry"):
                peer.accept()
            clock.return_value = 122
            peer.accept()
            clock.return_value = 140
            tracker.accept()
            self.assertEqual(timer, {"ready": 120, 19082: 1, 19203: 2})
            clock.return_value = 119
            with self.assertRaisesRegex(ValueError, "unexpected retry"):
                tracker.accept()

    def test_scratch_write_limits(self):
        import errno
        from bt_outage import fill
        stream = Mock()
        full = OSError(errno.ENOSPC, "disk full")
        stream.write.side_effect = [65536, full, 4096, full]
        fill(stream)
        self.assertEqual([len(c.args[0]) for c in stream.write.call_args_list],
                         [1 << 20, 1 << 20, 4096, 4096])
        stream.write.side_effect = OSError(errno.EIO, "write failed")
        with self.assertRaises(OSError):
            fill(stream)
        stream.write.side_effect = len
        with self.assertRaisesRegex(ValueError, "limit"):
            fill(stream)

    def test_scratch_requires_separate_empty_bounded_mount(self):
        from bt_outage import scratch_volume
        with tempfile.TemporaryDirectory() as work:
            wd = Path(work).resolve()
            path = wd/"ve-scratch"
            path.mkdir()
            with self.assertRaisesRegex(ValueError, "isolation"):
                scratch_volume(path, wd)
            with patch.object(Path, "is_mount", return_value=True):
                with self.assertRaisesRegex(ValueError, "isolation"):
                    scratch_volume(path, wd)
        scratch = MagicMock()
        scratch.name = "ve-scratch"
        scratch.resolve.return_value = scratch
        scratch.stat.return_value.st_dev = scratch.parent.stat.return_value.st_dev = -1
        with patch("bt_outage.disk_usage") as capacity:
            capacity.return_value.total = 160 << 20
            capacity.return_value.free = 96 << 20
            scratch_volume(scratch, Path.cwd())
            capacity.return_value.total += 1
            with self.assertRaisesRegex(ValueError, "capacity"):
                scratch_volume(scratch, Path.cwd())
            capacity.return_value.total = 160 << 20
            capacity.return_value.free -= 1
            with self.assertRaisesRegex(ValueError, "capacity"):
                scratch_volume(scratch, Path.cwd())
            scratch.iterdir.return_value = [Path("existing")]
            with self.assertRaisesRegex(ValueError, "isolation"):
                scratch_volume(scratch, Path.cwd())

    def test_outage_requires_a_live_socket(self):
        from bt_outage import connected
        peer = Mock()
        peer.recv.side_effect = [b"queued request", b"", ConnectionResetError()]
        with patch("bt_outage.select", return_value=([peer], [], [])):
            with self.assertRaisesRegex(ValueError, "already closed"):
                connected(peer)
            with self.assertRaises(ConnectionResetError):
                connected(peer)
        with patch("bt_outage.select", return_value=([], [], [])):
            connected(peer)
        self.assertEqual(peer.recv.call_count, 3)

    def test_nonproductive_handshakes(self):
        from bt_worker import Outage
        clock = Outage()
        def sample(t, peers=0, offered=False):
            return clock.sample(t, False, peers, 0, 0, offered=offered)
        self.assertEqual(sample(0), "none")
        for t, delay in ((0, 2), (3, 4), (8, 8), (17, 16)):
            sample(t)
            self.assertFalse(clock.probe(t+delay-.01))
            self.assertTrue(clock.probe(t+delay))
            sample(t+delay, 1)
        self.assertEqual(sample(34), "connect_failed")
        self.assertEqual(sample(35, 1), "no_useful_pieces")
        self.assertEqual(sample(36, 1, True), "connected_idle")
        self.assertEqual(clock.sample(37, False, 1, 16, 0), "none")
        self.assertEqual(clock.sample(38, False, 0, 16, 0), "none")
        self.assertTrue(clock.probe(40))

    def test_initial_dispatch_starts_first_retry_delay(self):
        from bt_worker import Outage
        clock = Outage()
        clock.sample(0, False, 0, 0, 0)
        clock.dispatched(1.5)
        self.assertFalse(clock.probe(2))
        self.assertFalse(clock.probe(3.49))
        self.assertTrue(clock.probe(3.5))
        self.assertEqual(clock.sample(30, False, 0, 0, 0), "connect_failed")

    def test_delayed_probe_cannot_shorten_backoff(self):
        from bt_worker import Outage
        clock = Outage()
        clock.sample(0, False, 0, 100, 100)
        self.assertTrue(clock.probe(2))
        clock.dispatched(4.15)
        self.assertFalse(clock.probe(6.15))
        self.assertTrue(clock.probe(8.16))
        self.assertEqual(clock.sample(30, False, 0, 100, 100), "after_progress")
        self.assertEqual(clock.sample(60, False, 0, 100, 100), "waiting_peers")

    def test_native_retry_policy(self):
        from bt_worker import Outage
        clock = Outage()
        native = Mock()
        blocked, allowed = Mock(), Mock()
        native.lt.ip_filter.side_effect = (blocked, allowed)
        clock.arm(native.lt, native.session, native.handle, "127.0.0.1")
        native.session.apply_settings.assert_called_once_with(
            dict(close_redundant_connections=False, min_reconnect_time=120))
        native.handle.set_flags.assert_called_once_with(native.lt.torrent_flags.apply_ip_filter)
        blocked.add_rule.assert_called_once_with("127.0.0.1", "127.0.0.1", 1)
        self.assertEqual([call.args for call in native.session.set_ip_filter.call_args_list],
                         [(blocked,), (allowed,)])
        native.lt.ip_filter.side_effect = (blocked,)
        clock.disconnected(native.lt, native.session, "127.0.0.1")
        self.assertEqual(native.session.set_ip_filter.call_count, 3)
        native.session.set_ip_filter.assert_called_with(blocked)

    def test_outage_clocks(self):
        from bt_worker import Outage
        clock = Outage()
        def sample(t, useful=32, peers=0, checking=False):
            return clock.sample(t, checking, peers, useful, 16)
        self.assertEqual(sample(0), "none")
        self.assertEqual([t for t in range(61) if clock.probe(t)], [2, 6, 14, 30, 60])
        self.assertEqual(sample(29, 16), "none")
        self.assertEqual(sample(30), "after_progress")
        self.assertEqual(sample(59), "after_progress")
        self.assertEqual(sample(60), "waiting_peers")
        self.assertEqual(sample(61, 48, 1), "none")
        self.assertEqual((clock.last_piece, clock.last_block), (0, 61))
        self.assertEqual(sample(121, 48, 1), "after_progress")
        self.assertEqual(sample(122, 48), "after_progress")
        self.assertEqual(sample(182, 48, checking=True), "none")
        self.assertFalse(clock.probe(183))
        self.assertEqual(sample(250, 48), "none")
        self.assertEqual(sample(310, 48), "waiting_peers")

    def test_single_tracker_empty_refresh(self):
        from bt_discovery import Discovery, V4
        tiers = ((b"http://127.0.0.1:19082/announce",),)
        with patch("bt_discovery.guard"), patch("bt_discovery.monotonic", return_value=10) as clock:
            source = Discovery(0, bytes(20), tiers, 42)
            source.announce = Mock(return_value=([], 5))
            with self.assertRaisesRegex(ValueError, "empty tracker"):
                source.start()
            source.stop()
            self.assertIsNone(source.start(wait_empty=True))
            self.assertIsNone(source.refresh_failed(0))
            self.assertEqual(source.announce.call_count, 3)
            clock.return_value = 15
            source.announce.side_effect = ValueError("tracker refusal")
            with self.assertRaisesRegex(ValueError, "tracker refusal"):
                source.refresh_failed(0)
            source.announce.side_effect = None
            source.stop()
            self.assertIsNone(source.start(wait_empty=True))
            source.announce.return_value = ([(V4, 19204)], 1)
            clock.return_value = 20
            self.assertFalse(source.refresh_failed(0))
            self.assertEqual(source.candidates, [(V4, 19204)])
            clock.return_value = 60
            self.assertIsNone(source.refresh_failed(0))
            source.stop()
            self.assertFalse(source.candidates)

    def test_early_connection_fails_before_handshake(self):
        from bt_policy import hello
        listener, conn = Mock(), MagicMock()
        listener.accept.return_value = conn, None
        with patch("bt_policy.monotonic", return_value=9.9), patch("bt_policy.take") as read:
            with self.assertRaisesRegex(ValueError, "resume before pause"):
                with hello(listener, bytes(20), False, earliest=10):
                    self.fail("early connection")
            read.assert_not_called()
            conn.__exit__.assert_called_once()

    def test_paused_clock_and_replaced_result(self):
        from bt_readonly import Seed, Stopped
        seed = Seed.__new__(Seed)
        seed.stop = Mock()
        seed.stop.is_set.return_value = False
        seed.carried, seed.started, seed.end = 750_000_000, 20, None
        seed.seconds, seed.ratio = 2, 0
        with patch("bt_readonly.monotonic", return_value=21.25):
            with self.assertRaisesRegex(Stopped, "time"):
                seed.tick()
        seed.end = 21.25
        with patch("bt_readonly.monotonic", return_value=80):
            self.assertEqual(seed.elapsed(), 2_000_000_000)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            (root/"result").write_bytes(b"abc")
            layout = Mock(files=[Mock(path=("result",))])
            source = Mock(total=3)
            stopped = Seed(None, None, None, layout, source, root, 65536, (2, 0), [3, 5, "0"*64])
            stopped.close()
            self.assertEqual(stopped.counters()["state"], "changed")
            self.assertEqual(stopped.elapsed(), 5)
            source.start.assert_not_called()

    def test_linux_module_identity(self):
        from bt_worker import linux312_pin
        self.assertIsNone(linux312_pin("other.so"))
        self.assertIsNone(linux312_pin("../libtorrent.so"))
        self.assertEqual(linux312_pin("__init__.cpython-312-x86_64-linux-gnu.so"),
                         "444a6fe94c784d019efbdb7b3e84f6522231f6585777073ab2a801b2267e7db5")
        self.assertEqual(linux312_pin("libtorrent.so"),
                         "ead69db4cdadd4d963e6c70875c7111655e91233ba59b0d2bccb697dd4b6d66e")

    def test_windows_module_identity(self):
        from bt_worker import windows_pin
        self.assertIsNone(windows_pin("other.pyd"))
        self.assertIsNone(windows_pin("../libtorrent.pyd"))
        self.assertEqual(windows_pin("__init__.cp313-win_amd64.pyd"),
                         "685dd66d501205b33e6aa70006e49ef8582e572ff0fec9fdf578216958d98ad7")
        self.assertEqual(windows_pin("libtorrent.pyd"),
                         "41af8a1b7ae612d1ba04fd3ac8be57371e9f68e996d9991a41792e235ee10faf")

    def test_worker_count(self):
        from bt_network import audit
        trace = ['execve("/test", [], []) = 0', "+++ exited with 0 +++"]
        audit([trace]*3, set(), set(), 3)
        with self.assertRaisesRegex(ValueError, "missing process evidence"):
            audit([trace]*2, set(), set(), 3)
        with self.assertRaisesRegex(ValueError, "unexpected launch"):
            audit([trace[:1]+trace], set(), set(), 2)

    def test_read_only_snapshot(self):
        from bt_readonly import Seed, Stopped, stamp
        with tempfile.TemporaryDirectory() as work:
            path = Path(work).resolve()/"published"
            path.write_bytes(b"abc")
            seed = Seed.__new__(Seed)
            seed.path = path
            seed.signature = stamp(path)
            seed.source = Mock(total=3)
            seed.snapshot = b"abc"
            seed.next_check = 0
            seed.check_file()
            path.write_bytes(b"xyz")
            # Exercise content detection even with indistinguishable metadata.
            seed.signature = stamp(path)
            seed.next_check = 0
            with self.assertRaisesRegex(Stopped, "changed"):
                seed.check_file()
            self.assertEqual(path.read_bytes(), b"xyz")

    def test_pex_packet(self):
        from bt_exchange import referrals
        from bt_wire import compact, HOST
        origin = (HOST, 19203)
        added = compact(19204)
        self.assertEqual(referrals(bencode({b"added": added}), HOST, origin), [(HOST, 19204)])
        for packet in ({}, {b"added": added+b"\0"}, {b"added": added*2},
                       {b"added": added, b"dropped": added}, {b"added": compact(19203)},
                       {b"added": added+compact(19200)}, {b"added": added, b"added.f": b""},
                       {b"added": added, b"dropped": compact(19200)},
                       {b"added": added, b"added6": b""}, {b"added": added*700}):
            with self.assertRaises(ValueError):
                referrals(bencode(packet), HOST, origin)

    def test_empty_private_tracker_waits_for_refresh(self):
        from bt_discovery import Discovery, V4, V6, peer_list
        from bt_wire import compact
        for empty in (b"", []):
            self.assertEqual(peer_list({b"peers": empty}, V4), [])
            self.assertEqual(peer_list({b"peers6": empty}, V6), [])
        tiers = ((b"udp://127.0.0.1:19080/announce", b"udp://127.0.0.1:19082/announce"),)
        pair = Discovery({"private": [0, 1]}, bytes(20), tiers, 1)
        empty = (60).to_bytes(4, "big")+bytes(8)
        responses = [bytes(8), empty, bytes(8), empty+compact(19203), bytes(8), empty]
        with patch("bt_discovery.guard"), patch("bt_discovery.socket.socket") as sockets, \
                patch("bt_discovery.udp_call", side_effect=responses):
            self.assertIsNone(pair.start())
            self.assertIsNone(pair.refresh_failed(0))
            pair.refresh = 0
            self.assertIs(pair.refresh_failed(0), False)
            self.assertEqual(pair.candidates, [(V4, 19203)])
            pair.refresh = 0
            self.assertIs(pair.refresh_failed(0), False)
            self.assertEqual(pair.candidates, [])
            self.assertEqual(pair.active, pair.targets[0])
            self.assertEqual(len(pair.targets), 2)
            calls = sockets.return_value.__enter__.return_value.connect.call_args_list
            self.assertEqual([call.args for call in calls], [((V4, 19080),)]*3)

    def test_private_rotation_and_pex_cache(self):
        from bt_discovery import Discovery, V4
        tiers = ((b"http://127.0.0.1:19080/announce", b"http://127.0.0.1:19082/announce"),)
        for route in ({"private": [0, 0]}, {"private": [0, 2]}, {"private": [0, True]},
                      {"private": [1]}, {"pex": False}, {"pex": 2}):
            with self.assertRaises(ValueError):
                Discovery(route, bytes(20), tiers, 1)
        p1, p2 = (V4, 19203), (V4, 19204)
        pair = Discovery({"private": [0, 1]}, bytes(20), tiers, 1)
        with patch("bt_discovery.guard"), patch.object(pair, "announce",
                side_effect=[([p1, p2], 1), OSError(), OSError(), ([p2], 1), OSError()]):
            self.assertEqual(pair.start(), p1)
            self.assertFalse(pair.refresh_failed(0))
            pair.refresh = 0
            self.assertTrue(pair.refresh_failed(0))
            pair.retire_tracker(0)
            self.assertEqual(pair.candidates, [])
            self.assertEqual(pair.start(), p2)
            with self.assertRaises(ValueError):
                pair.retire_tracker(0)
        source = Discovery({"pex": 0}, bytes(20), tiers, 1)
        with patch("bt_discovery.guard"), patch.object(source, "announce", return_value=([p1], 1)), \
                patch("bt_exchange.exchange", return_value=[p2]) as exchange:
            self.assertEqual(source.start(), p2)
            source.stop()
            self.assertEqual(source.start(), p2)
            exchange.assert_called_once()

    def test_direct_seed_requires_its_own_grant(self):
        from bt_discovery import Dht, Discovery, V4, V6, peer_list
        for host, family in ((V4, socket.AF_INET), (V6, socket.AF_INET6)):
            direct = socket.inet_pton(family, host)+(19200).to_bytes(2, "big")
            for peers in (direct, [{b"ip": host.encode(), b"port": 19200}]):
                with self.assertRaises(ValueError):
                    peer_list({b"peers": peers}, host)
        dht = Dht()
        reply = {b"values": [socket.inet_aton(V4)+(19200).to_bytes(2, "big")], b"token": b"yes"}
        with patch("bt_discovery.socket.socket"), patch.object(dht, "query", return_value=reply) as query:
            with self.assertRaises(ValueError):
                dht.lookup(bytes(20))
            self.assertEqual(query.call_count, 1)
        with patch("bt_discovery.guard"):
            self.assertEqual(Discovery("seed", bytes(20), (), 1).start(), (V4, 19200))

    def test_stopped_failure_preserves_disclosure_and_cancel(self):
        from bt_resolve import resolve, PrivateConflict
        uri = b"magnet:?xt=urn:btih:"+b"a"*40+b"&tr=http://127.0.0.1:19082/announce"
        for cleanup in (ValueError, OSError):
            for failure in (PrivateConflict, InterruptedError, None):
                with patch("bt_resolve.guard"), patch("bt_resolve.socket.socket"), \
                        patch("bt_resolve.Discovery") as discover, patch("bt_resolve.replace"), \
                        patch("bt_resolve.exchange", side_effect=failure):
                    source = discover.return_value
                    source.start.return_value = ("127.0.0.1", 19203)
                    source.stop.side_effect = cleanup("cleanup")
                    with self.assertRaises(failure or cleanup) as error:
                        resolve(uri, lambda: False, route=0)
                    self.assertIs(type(error.exception), failure or cleanup)
                    source.stop.assert_called_once_with()

    def test_dht_cache_and_consent(self):
        from bt_discovery import Dht, Discovery, V4
        url = b"http://127.0.0.1:19082/announce"
        topic = bytes(20)
        for last in (None, b"broken", ("192.0.2.1", 19102), 53, 19102):
            dht = Dht()
            dht.last = last
            reply = {b"values": [socket.inet_aton(V4)+b"\x4b\x03"]}
            with patch("bt_discovery.socket.socket"), patch.object(dht, "query", return_value=reply) as query:
                self.assertEqual(dht.lookup(topic), (V4, 19203))
                self.assertEqual(query.call_count, 1)
                self.assertEqual(query.call_args.args[1], 19102 if last == 19102 else 19100)
        with self.assertRaises(ValueError):
            Discovery({"fallback": 1}, topic, ((url,),), 1)
        with self.assertRaises(ValueError):
            Discovery({"fallback": 0}, topic, ((b"http://[::1]:19082/announce",),), 1)
        self.assertEqual(Discovery("dht", topic, ((url,),), 1).targets, [])

    def test_linux_worker_attribution(self):
        from bt_network import audit, worker_groups
        start = 'execve("/test", [], []) = 0'
        end = "+++ exited with 0 +++"
        def connect(port):
            return (f'connect(5<TCPv6:[10]>, {{sa_family=AF_INET6, sin6_port=htons({port}), '
                    'inet_pton(AF_INET6, "::1", &sin6_addr)}, 28) = 0')
        tasks = {8: [start, "vfork() = 25", "clone(flags=SIGCHLD) = 4", end],
                 4: [start, connect(19203), end],
                 25: [start, "clone3({flags=CLONE_THREAD|CLONE_VM}, 88) = 12", end],
                 12: [connect(19204), end]}
        owner, private, public = worker_groups(tasks, 2)
        audit(owner, set(), set(), 1)
        approved = {("TCP", "connect", "::1", 19204)}
        audit(private, approved, set(), 1)
        audit(public, {("TCP", "connect", "::1", 19203)}, set(), 1)
        crossed = tasks | {12: [connect(19204), connect(19203), end]}
        with self.assertRaisesRegex(ValueError, "destination mismatch"):
            audit(worker_groups(crossed, 2)[1], approved, set(), 1)
        for bad in (tasks | {5: [end]}, tasks | {8: [start, "fork() = 25", end]},
                    tasks | {25: [start, "vfork() = 12", end]},
                    tasks | {4: [start, "clone(flags=CLONE_THREAD) = 12", end]}):
            with self.assertRaises(ValueError):
                worker_groups(bad, 2)

    def test_discovery_observer(self):
        from bt_network import audit
        end = "+++ exited with 0 +++"
        trace = ('connect(5<TCPv6:[10]>, {sa_family=AF_INET6, sin6_port=htons(19082), '
                 'inet_pton(AF_INET6, "::1", &sin6_addr)}, 28) = 0')
        expected = {("TCP", "connect", "::1", 19082)}
        audit([[trace, end]], expected, set())
        for extra in (trace.replace("::1", "::2"), trace.replace("19082", "53"),
                      "listen(5<TCP:[10]>, 5) = 0", "write(8<TCP:[11]>, ..., 1) = 1",
                      "accept(5<TCP:[127.0.0.1:19300]>, NULL, NULL) = -1 EAGAIN (retry)"):
            with self.assertRaises(ValueError):
                audit([[trace, extra, end]], expected, set())

    def test_transport_listener(self):
        from bt_network import audit
        allowed = {("UDP", "sendto", "127.0.0.1", 19203)}
        local = 'sin_port=htons(19300), sin_addr=inet_addr("127.0.0.1")'
        for name in ("123", "127.0.0.1:19300"):
            lines = [f"bind(9<TCP:[123]>, {{{local}}}, 16) = 0",
                     f"listen(9<TCP:[{name}]>, 5) = 0",
                     f"accept(9<TCP:[{name}]>, NULL, NULL) = 10<TCP:[456]>",
                     'sendto(11<UDP:[789]>, ..., 20, 0, {'+local.replace("19300", "19203")+'}, 16) = 20',
                     "+++ exited with 0 +++"]
            audit([lines], allowed, set())
            for i, old, new in ((0, "19300", "19301"), (1, "9<", "8<"), (2, name, "222")):
                bad = lines.copy()
                bad[i] = bad[i].replace(old, new)
                with self.assertRaises(ValueError):
                    audit([bad], allowed, set())

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "inputs"
            build(root, full=True)
            record = inventory(root)
            for path in root.glob("*.torrent"):
                layout = inspect(path.read_bytes()).layout
                for magnet in root.glob(path.stem+"*.magnet"):
                    self.assertEqual(match_info(layout.info, topics(magnet.read_bytes())), layout)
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

    def test_connected_socket_lifetime(self):
        connect = ('71 connect(5<UDP:[127.0.0.1:31000]>, {sa_family=AF_INET, '
                   'sin_port=htons(19201), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n')
        send = '71 sendto(5<UDP:[84]>, "", 20, 0, NULL, 0) = 20\n'
        allowed = {("UDP", "connect", "127.0.0.1", 19201)}
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "trace"
            path.write_text(connect + send)
            observe(path, allowed)
            for bad in (send.replace("71 ", "72 "), send.replace("UDP", "TCP"),
                        send.replace("84", "127.0.0.1:31000->127.0.0.1:53"),
                        send.replace("84", "127.0.0.1:31001"),
                        send + send.replace("84", "85"),
                        "71 close(5<UDP:[84]>) = 0\n" + send, "71 dup2(7, 5) = 5\n" + send):
                path.write_text(connect + bad)
                with self.assertRaises(ValueError):
                    observe(path, allowed)

    def test_wire_frame_boundary(self):
        def read(*chunks):
            sock = Mock()
            sock.recv.side_effect = chunks
            return frames(sock, events)

        block = b"\0\0\0\1\6"
        events = []
        with patch("sys.platform", "win32"):
            peer = Mock()
            peer.recv.side_effect = [block, ConnectionResetError]
            stream = frames(peer, events, reset_after="extensions")
            self.assertEqual(next(stream), b"\6")
            events.append("extensions")
            self.assertEqual(list(stream), [])
            stream = read(block[:2], block[2:]+block, ConnectionResetError)
            self.assertEqual(next(stream), b"\6")
            events.append("block")
            self.assertEqual(list(stream), [b"\6"])
            with self.assertRaises(ConnectionResetError):
                list(read(ConnectionResetError))
            for part in (block[:1], block[:4]):
                stream = read(block+part, ConnectionResetError)
                next(stream)
                events.append("block")
                with self.assertRaises(ConnectionResetError):
                    next(stream)
                with self.assertRaises(ValueError):
                    list(read(part, b""))
            with self.assertRaises(ValueError):
                list(read(b"\0\1\0\1"))

    def test_pressure_keeps_nonzero_native_upload_frozen(self):
        from bt_worker import serve
        from types import SimpleNamespace
        block = 16384
        admitted = Mock(v2_topic=False, tiers=[])
        admitted.layout = SimpleNamespace(v1=bytes(20), private=False, piece=block,
                                          files=[SimpleNamespace(size=3*block, path=["file"])])
        source = Mock(private_pair=False, targets=[], uploaded=0, total=3*block)
        source.start.return_value = ("127.0.0.1", 19203)
        lt, session, handle = Mock(), Mock(), Mock()
        # Explicit pause retires the uploading handle. Shutdown also
        # retires the new paused handle that has no upload authority.
        lt.torrent_removed_alert = SimpleNamespace
        session.pop_alerts.side_effect = [[], [SimpleNamespace()], [], [SimpleNamespace()]]
        lt.torrent_flags.paused = 1
        status = handle.status.return_value
        status.errc.value.return_value = 0
        status.flags, status.num_peers, status.is_finished = 0, 0, False
        status.total_payload_upload = block
        handle.get_file_priorities.return_value = [1]
        handle.have_piece.return_value = False
        handle.piece_priority.return_value = 0
        handle.file_progress.return_value = [block]

        def drain(*args):
            status.flags = lt.torrent_flags.paused
            return status.total_payload_upload

        sample = dict(op="sample", files=[0])
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            meta = root.stat()
            commands = [dict(op="prepare", root=root, route=0, transport="tcp", rate=block, carry=None,
                             lease=[meta.st_dev, meta.st_ino]),
                        dict(op="run", files=[0], identity=[]), sample, sample,
                        dict(op="pause"), dict(op="shutdown")]
            with (patch("bt_worker.binding", return_value=lt),
                  patch("bt_worker.Discovery", return_value=source),
                  patch("bt_worker.open_handle", return_value=(session, handle, [0], 1)),
                  patch("bt_worker.select", return_value=[1]),
                  patch("bt_worker.disk_usage", side_effect=[Mock(free=block), Mock(free=0)]),
                  patch("bt_worker.pause_and_flush", side_effect=drain) as pause,
                  patch("bt_worker.receive", side_effect=commands),
                  patch("bt_worker.reply") as replies):
                serve(admitted)
        pause.assert_called_once()
        self.assertEqual(session.remove_torrent.call_count, 2)
        self.assertEqual(status.total_payload_upload, block)
        self.assertEqual([call.kwargs for call in replies.call_args_list if "stall" in call.kwargs],
                         [dict(verified=block, peers=0, uploaded=block, done=False, stall="local_limited")]*2)
        self.assertEqual(source.uploaded, block)

    def test_carried_upload(self):
        from bt_worker import carried_upload
        staging = "a"*64
        self.assertEqual(carried_upload([16384, staging], staging), 16384)
        for bad in ([16384, "b"*64], [True, staging], [-1, staging], [1 << 64, staging],
                    [0], [1, staging, 3], {}):
            with self.assertRaises(ValueError):
                carried_upload(bad, staging)

    def test_referral_times(self):
        from bt_network import timed_traces
        from bt_windows import check_attempt
        epoch = 621355968000000000
        marker = [2_000_000_000]
        call = 'connect(4<TCP:[9]>, {sin_port=htons(19203), sin_addr=inet_addr("127.0.0.1")}, 16) = 0'
        late = "2.000001 "+call
        traces = {4: [late], 7: ["1.000000 "+call.replace("19203", "19082")]}
        timed_traces(traces, 19203, marker)
        self.assertEqual(traces[4], [call])
        check_attempt(epoch+20_000_001, marker)
        for missing in ([], marker*2):
            with self.assertRaises(ValueError):
                timed_traces({4: [late]}, 19203, missing)
            with self.assertRaises(ValueError):
                check_attempt(epoch+20_000_001, missing)
        for early in ("1.999999 "+call, "2.000000 "+call, call):
            with self.assertRaises(ValueError):
                timed_traces({4: [late], 8: [early]}, 19203, marker)
        with self.assertRaises(ValueError):
            timed_traces({4: [late]}, 19204, marker)
        for ticks in (0, epoch+19_999_999, epoch+20_000_000):
            with self.assertRaises(ValueError):
                check_attempt(ticks, marker)

    def test_windows_failure_labels(self):
        from bt_windows import failure
        self.assertEqual(failure(b"detail: Missing socket creation ..."), "Missing socket creation")
        self.assertEqual(failure(b"Unexpected pair owner"), "Unexpected pair owner")
        self.assertEqual(failure(b"sensitive detail"), "ETW reader failed")

    def test_windows_worker_attribution(self):
        host = "127.0.0.1"
        def connect(port, role):
            raw = b"\x02\0"+port.to_bytes(2, "big")+socket.inet_aton(host)+bytes(8)
            return 1018, 6, raw.hex(), role
        def packet(port, role):
            return 12, int.from_bytes(socket.inet_aton(host), "little"), socket.htons(port), role
        roles = [{("TCP", "connect", host, port)} for port in (19204, 19203)]
        allowed = set.union(*roles)
        attempts = [connect(19204, 1), connect(19203, 2)]
        traffic = [packet(19204, 1), packet(19203, 2)]
        report = dict(refused=0, children=2, exits=3, attempts=attempts, traffic=traffic)
        observe_windows(report, allowed, False, 2, roles)
        for role in (0, 1, 3, -1):
            for extra in (dict(attempts=attempts+[connect(19203, role)]),
                          dict(traffic=traffic+[packet(19203, role)])):
                with self.assertRaises(ValueError):
                    observe_windows(report | extra, allowed, False, 2, roles)

    def test_windows_observer(self):
        def target(ip, port):
            return (b"\x02\x00" + port.to_bytes(2, "big") + socket.inet_aton(ip) + bytes(8)).hex()

        host = "127.0.0.1"
        allowed = {("TCP", "connect", host, 19200)}
        tcp = (1018, 6, target(host, 19200))
        packet = (12, int.from_bytes(socket.inet_aton(host), "little"), socket.htons(19200))
        report = dict(refused=0, children=1, exits=2, attempts=[tcp], traffic=[packet])
        observe_windows(report, allowed, False, 1)
        for override in (dict(exits=1), dict(children=2), dict(traffic=[]),
                         dict(attempts=[]), dict(attempts=[(1007, 6, tcp[2])]),
                         dict(attempts=[tcp, (1018, 6, target(host, 53))]),
                         dict(traffic=[packet, (42, *packet[1:])]),
                         dict(traffic=[packet, (28, *packet[1:])])):
            with self.assertRaises(ValueError):
                observe_windows(report | override, allowed, False, 1)
        udp = {("UDP", "connect", host, 19200)}
        udp_report = dict(report, attempts=[(1018, 17, tcp[2])], traffic=[(42, *packet[1:])])
        observe_windows(udp_report, udp, False, 1)
        for changed in [(1018, 6, tcp[2]), (1007, 17, tcp[2]), (1018, 0, tcp[2])]:
            with self.assertRaises(ValueError):
                observe_windows(dict(udp_report, attempts=[changed]), udp, False, 1)
        refused = [(1018, 6, target("192.0.2.1", 19200)), (1007, 17, target("192.0.2.1", 19100))]
        negative = dict(refused=2, children=0, exits=1, attempts=refused, traffic=[])
        observe_windows(negative, DESTINATIONS["negative"], True, 0)
        for bad in (dict(refused=1), dict(traffic=[packet]), dict(attempts=refused[:1]),
                    dict(attempts=[(1018, 6, address) for _, _, address in refused])):
            with self.assertRaises(ValueError):
                observe_windows(negative | bad, DESTINATIONS["negative"], True, 0)

    def test_candidate_observer(self):
        connect = ('connect(5<TCP:[44]>, {sa_family=AF_INET, sin_port=htons(19200), '
                   'sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS')
        write = 'writev(5<TCP:[127.0.0.1:32100->127.0.0.1:19200]>, [], 1) = 1'
        exit_ok = "+++ exited with 0 +++"
        observe_candidate([exit_ok], False)
        observe_candidate([connect, write, exit_ok], True)
        inode = 'writev(5<TCP:[44]>, [], 1) = 1'
        observe_candidate([inode, connect, exit_ok], True)
        bound = write.replace("->127.0.0.1:19200", "")
        observe_candidate([connect, bound, exit_ok], True, {32100})
        message = 'sendmsg(5<TCP:[127.0.0.1:32100]>, {msg_name=NULL, msg_iov=[]}, 0) = 1'
        observe_candidate([connect, message, exit_ok], True, {32100})
        for bad in (message.replace("NULL", "{sa_family=AF_INET}"),
                    message.replace("32100", "32101")):
            with self.assertRaises(ValueError):
                observe_candidate([connect, bad, exit_ok], True, {32100})
        for bad in (bound, inode.replace("44", "45"), inode.replace("TCP", "UDP"),
                    'sendto(5<TCP:[44]>, "", 0, 0, {sa_family=AF_INET}, 16) = 0',
                    connect.replace("19200", "53"), connect.replace("127.0.0.1", "192.0.2.1"),
                    write.replace("19200", "53"), write.replace("TCP", "UDP"),
                    'sendmsg(5<UDP:[44]>, {msg_name=NULL}, 0) = 1',
                    'sendto(5<UNIX:[44]>, "", 0, 0, NULL, 0) = 0',
                    'socket(AF_PACKET, SOCK_RAW, 0) = 5', 'listen(5, 1) = 0',
                    'sendmmsg(5, [], 0, 0) = 0', 'io_uring_setup(1, {}) = 5',
                    'sendfile(5, 6, NULL, 1) = 1', 'splice(5, NULL, 6, NULL, 1, 0) = 1'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                observe_candidate([connect, bad, exit_ok], True)
        for trace, peer in (([connect], True), ([exit_ok], True), ([connect, exit_ok], False)):
            with self.assertRaises(ValueError):
                observe_candidate(trace, peer)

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
