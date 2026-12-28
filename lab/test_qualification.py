"""Correctness tests only. No timing thresholds on shared runners."""
from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest

from profile_http import MIB, PLAN, verify_file
from qualify import MARKER, audit, check_outputs, sample_child, schedule, trace
from subprocess import TimeoutExpired
from unittest.mock import Mock
from hashlib import sha256
from report_http import load, paired, rank, summarize, validate


class Qualification(unittest.TestCase):
    def test_published_series(self):
        root = Path(__file__).resolve().parents[1]/"docs"/"http"
        for name, system, failures, splits in [
            ("windows", "win32", 0, 7),
            ("ubuntu-wsl-first", "linux", 13, None),
            ("ubuntu-wsl", "linux", 0, 0),
        ]:
            with self.subTest(name=name):
                platform, _, rows = load(root/(name+".csv"))
                self.assertEqual(platform, system)
                self.assertEqual(len(rows), 384)
                self.assertEqual(sum(r["result"] != "ok" for r in rows), failures)
                if failures:
                    for p in PLAN["profiles"]:
                        self.assertEqual(summarize(rows, p)["comparison"], "blocked")
                else:
                    tail = [r for r in rows if r["profile"] == "tail" and r["mode"] == "adaptive"
                            and int(r["round"]) >= 0]
                    self.assertEqual(sum(r["requests"] > 9 for r in tail), splits)
        samples = json.loads((root/"overlaps.json").read_text())
        for key, p95, total in [("windows", 394834, 6192601), ("ubuntu_wsl", 418041, 6796895)]:
            clean, *crashes = samples[key]
            self.assertEqual((clean, len(crashes), rank(crashes, .95), sum(crashes)),
                             (0, 30, p95, total))
            self.assertLessEqual(max(crashes), PLAN["gates"]["crash_overlap_mib"] * MIB)

    def test_schedule(self):
        slots = list(schedule())
        profiles = PLAN["profiles"]
        self.assertEqual(len(slots), len(profiles)*32*3)
        for p in profiles:
            rows = [(i, m) for profile, i, m in slots if profile == p]
            self.assertEqual(Counter(m for i, m in rows if i < 0), dict.fromkeys(PLAN["modes"], 2))
            measured = [m for i, m in rows if i >= 0]
            self.assertEqual(len(measured), 90)
            for column in range(3):
                self.assertEqual(Counter(measured[column::3]), dict.fromkeys(PLAN["modes"], 10))
            for start in range(0, 45, 3):
                self.assertEqual(measured[start:start+3], measured[start+45:start+48][::-1])

    def test_paired_statistics(self):
        self.assertEqual(rank(range(1, 31), .95), 29)
        self.assertEqual(rank(range(1, 31), .99), 30)
        self.assertEqual(paired(range(1, 31), range(2, 61, 2), 100, 777), [[2, 2], [2, 2]])
        self.assertRaises(ValueError, paired, [1], [1, 2], 100, 777)

    def test_failed_or_malformed(self):
        profile = PLAN["profiles"][0]
        row = dict(profile="single", round="0", mode="one", result="TimeoutError")
        self.assertEqual(summarize([row], profile)["comparison"], "blocked")
        self.assertRaises(ValueError, validate, row, profile, 1, "one")
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"invalid"
            path.write_text("# win32 3.13 wrong wrong smoke\n")
            self.assertRaises(ValueError, load, path)
            self.assertRaises(ValueError, verify_file, path, PLAN["fixtures_mib"]["25"])

    def test_process_teardown_race(self):
        child, usage = Mock(pid=31), Mock()
        usage.sample.side_effect = PermissionError()
        child.wait.return_value = 0
        self.assertEqual(sample_child(child, usage), (0, 0))
        child.wait.assert_called_once_with(timeout=.01)
        child.wait.side_effect = TimeoutExpired("probe", .01)
        self.assertIsNone(sample_child(child, usage))
        child.kill.assert_not_called()

    def test_concurrent_exit_is_per_job(self):
        with tempfile.TemporaryDirectory() as work:
            jobs = [Path(work)/str(i) for i in range(2)]
            for root in jobs:
                (root/"out").mkdir(parents=True)
                (root/"out"/"control").write_bytes(MARKER)
            (jobs[0]/"out"/"object").write_bytes(b"ok")
            (jobs[0]/"log").write_text(
                '{"event":"written","write":{"write_id":1,"start":0,"end":2}}\n'
                '{"event":"completed","task":{"verified":true}}\n')
            (jobs[1]/"log").write_text('{"event":"blocked","detail":"completed"}\n')
            codes = [0, 3]
            issues = check_outputs(jobs, codes, sha256(b"ok").hexdigest())
            self.assertEqual(audit(jobs, codes, issues, 2), 2)
            self.assertEqual(issues, [[], ["exit-3"]])
            (jobs[1]/"log").write_text('{"event":"completed"}\n')
            (jobs[1]/"out"/"control").write_bytes(b"changed")
            issues = check_outputs(jobs, codes, sha256(b"ok").hexdigest())
            audit(jobs, codes, issues, 2)
            self.assertEqual(issues, [[], ["sentinel-damaged", "exit-3", "false-completion"]])

    def test_coverage_and_terminal_event(self):
        def written(i, start, end):
            return {"event": "written", "write": {"write_id": i, "start": start, "end": end}}
        final = {"event": "completed", "task": {"verified": True}}
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"trace"

            def check(events):
                path.write_text("\n".join(map(json.dumps, events)))
                return trace(path, 2*MIB)
            chunks = [written(1, MIB, 2*MIB), written(2, 0, MIB)]
            self.assertEqual(check(chunks+[final]), 2*MIB)
            self.assertRaises(ValueError, check, chunks+[final, final])
            self.assertRaises(ValueError, check, [chunks[0], final])
            self.assertRaises(ValueError, check, [chunks[0], written(2, 0, MIB+1), final])
            self.assertRaises(ValueError, check, chunks)


if __name__ == "__main__":
    unittest.main()
