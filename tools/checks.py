"""Read event data as data. No shell evaluation of PR titles or bodies."""
import json
import os
from pathlib import Path
import re
import sys
import unittest

GRAMMAR = re.compile(
    r"(feat|fix|perf|refactor|test|docs|style|build|ci|chore|revert)"
    r"(\([a-z][a-z0-9-]*\))?(!)?: [a-z][ -~]*"
)
REQUIRED = {"metadata", "quality", "windows-msvc", "ubuntu-24", "android-arm64"}


def metadata(title, body, push=False):
    if push:
        title = re.sub(r" \(#\d+\)$", "", title)
    match = GRAMMAR.fullmatch(title)
    if (not match or len(title) > 72 or "  " in title or
            not title[-1].isalnum() or not re.search(r": [a-z]{2,}\b", title)):
        raise ValueError("Use an English Conventional Commit subject of at most 72 characters")
    if not re.search(r"(?im)^(refs|closes|fixes|resolves) #[1-9]\d*\b", body):
        raise ValueError("Add a Refs #number line")
    migration = re.search(r"(?m)^BREAKING CHANGE: \S.*$", body)
    if bool(match[3]) != bool(migration):
        raise ValueError("Pair ! with a BREAKING CHANGE footer and migration guidance")


def gate(event, results):
    if event not in {"pull_request", "push"}:
        raise ValueError("Unexpected event")
    expected = REQUIRED | ({"ubuntu-22"} if event == "push" else set())
    for name in sorted(expected):
        job = results.get(name, {})
        if job.get("result") != "success" or job.get("outputs", {}).get("verified") != "yes":
            raise ValueError("Required evidence missing or unsuccessful for " + name)


class Rules(unittest.TestCase):
    def test_title(self):
        for bad in ["fix stuff", "Feat(core): Add queue", "fix(IO): avoid races",
                    "fix: avoid  races", "fix: изменить", "docs: update docs.",
                    "fix: fail\n", "feat: " + "x" * 67, "fix: bad\tdata", "ci: "]:
            with self.assertRaises(ValueError):
                metadata(bad, "Refs #4")
        metadata("feat(queue): restore paused tasks", "Refs #4")
        metadata("ci: validate the Windows build (#718)", "Refs #7", True)
        with self.assertRaises(ValueError):
            metadata("feat(api)!: change the profile handle", "Refs #2")
        metadata("feat(api)!: change the profile handle",
                 "Refs #2\nBREAKING CHANGE: Pass the new handle")
        with self.assertRaises(ValueError):
            metadata("docs: explain recovery", "missing issue")

    def test_aggregate(self):
        ok = {"result": "success", "outputs": {"verified": "yes"}}
        jobs = {name: ok for name in REQUIRED}
        gate("pull_request", jobs)
        with self.assertRaises(ValueError):
            gate("push", jobs)
        gate("push", dict(jobs, **{"ubuntu-22": ok}))
        for name in REQUIRED:
            rest = {k:v for k,v in jobs.items() if k != name}
            with self.assertRaises(ValueError):
                gate("pull_request", rest)
            for status in ("failure", "skipped", "cancelled", "success"):
                with self.assertRaises(ValueError):
                    gate("pull_request", {**rest, name: {"result": status, "outputs": {} if status == "success" else ok["outputs"]}})


if __name__ == "__main__":
    if sys.argv[1:] == ["metadata"]:
        payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        if os.environ["GITHUB_EVENT_NAME"] == "pull_request":
            pr = payload["pull_request"]
            metadata(pr["title"], pr.get("body") or "")
        else:
            title, _, body = payload["head_commit"]["message"].partition("\n")
            metadata(title, body, True)
    elif sys.argv[1:] == ["gate"]:
        gate(os.environ["GITHUB_EVENT_NAME"], json.loads(os.environ["JOB_RESULTS"]))
    else:
        unittest.main()
