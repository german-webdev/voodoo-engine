"""Reproduce the local HTTP statistics. Never infer parity from these observations."""
import argparse
import csv
import json
from math import ceil
from pathlib import Path
from random import Random
from statistics import median

from profile_http import MIB, PLAN, PLAN_SHA, require
from qualify import FIELDS, schedule


def rank(values, fraction):
    return sorted(values)[ceil(len(values)*fraction)-1]


def paired(reference, candidate, draws, seed):
    require(len(reference) == len(candidate) == PLAN["pairs"], "incomplete pairs")
    rng = Random(seed)
    n = len(reference)
    ratios = [[], []]
    for _ in range(draws):
        indices = [rng.randrange(n) for _ in range(n)]
        a = sorted(reference[i] for i in indices)
        b = sorted(candidate[i] for i in indices)
        ratios[0].append(median(b)/median(a))
        ratios[1].append(b[ceil(.95*n)-1]/a[ceil(.95*n)-1])
    return [[round(rank(r, p), 4) for p in (.025, .975)] for r in ratios]


def validate(row, profile, index, mode):
    require((row["profile"], row["round"], row["mode"]) == (profile["name"], str(index), mode),
            "attempt order mismatch")
    if row["result"] != "ok":
        require(bool(row["result"]), "missing outcome")
        return row
    size = profile["mib"] * MIB * profile["jobs"]
    for field in FIELDS[4:]:
        if field.startswith("tail_") and profile["name"] != "tail":
            require(row[field] == "", "unexpected tail")
            continue
        row[field] = int(row[field])
        require(row[field] >= 0, "negative metric")
    require(row["server_sent"] >= row["client_written"] == size, "payload mismatch")
    require(row["launch_us"] <= row["publish_us"] <= row["verified_us"] < profile["timeout"]*1e6,
            "invalid timing")
    require(row["requests"] >= profile["jobs"] and row["peak"] >= 1 and row["polls"] > 0,
            "invalid observations")
    if profile["name"] == "tail":
        require(3*size//4 <= row["tail_offset"] < size and row["tail_us"] <= row["verified_us"],
                "invalid tail intervention")
    return row


def load(path):
    with path.open(encoding="ascii", newline="") as stream:
        mark, system, version, plan, executable, kind = stream.readline().split()
        require(mark == "#" and plan == PLAN_SHA and executable == PLAN["binaries"][system]
                and kind == "full", "unmatched plan, executable or run type")
        reader = csv.DictReader(stream)
        require(reader.fieldnames == FIELDS, "schema mismatch")
        attempts = [validate(row, *slot) for row, slot in zip(reader, schedule(), strict=True)]
    return system, version, attempts


def summarize(attempts, profile):
    rows = [r for r in attempts if r["profile"] == profile["name"]]
    failures = [r for r in rows if r["result"] != "ok"]
    if failures:
        return {"attempts": len(rows), "failures": len(failures), "comparison": "blocked"}
    size = profile["jobs"] * profile["mib"]
    result, times = {}, {}
    for mode in PLAN["modes"]:
        measured = [r for r in rows if r["mode"] == mode and int(r["round"]) >= 0]
        require(len(measured) == PLAN["pairs"], "incomplete series")
        times[mode] = [r["verified_us"] for r in measured]
        t = times[mode]
        cpu = median(r["cpu_us"] for r in measured)
        result[mode] = dict(
            n=len(measured), failures=0, median_us=median(t), p95_us=rank(t, .95),
            publish_p95_us=rank([r["publish_us"] for r in measured], .95),
            launch_median_us=median(r["launch_us"] for r in measured),
            mib_s=round(1e6*size/median(t), 3), cpu_us=cpu, cpu_s_gib=round(cpu*1024/(1e6*size), 3),
            max_rss=max(r["rss"] for r in measured), max_handles=max(r["handles"] for r in measured),
            peak_per_origin=max(r["peak"] for r in measured),
            max_extra=max(r["server_sent"] - r["client_written"] for r in measured),
            reassigned_attempts=sum(r["requests"] > profile["jobs"] * (1+PLAN["parallel"])
                                    for r in measured) if mode == "adaptive" else None,
            missed_polls=sum(r["missed"] for r in measured), max_lag_us=max(r["lag_us"] for r in measured))
    for base, other in [("one", "fixed"), ("fixed", "adaptive")]:
        result[f"{other}/{base}"] = paired(times[base], times[other], PLAN["bootstrap"], PLAN["seed"])
    return result


def report(path):
    system, version, attempts = load(path)
    return dict(system=system, python=version, attempts=len(attempts),
                failures=sum(r["result"] != "ok" for r in attempts),
                profiles={p["name"]: summarize(attempts, p) for p in PLAN["profiles"]},
                parity="unmeasured", adaptive="off")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    result = report(parser.parse_args().input)
    print(json.dumps(result, indent=2))
    if result["failures"]:
        raise SystemExit(1)
