"""Validate a run.py recording and print TSV medians; no external packages."""
from collections import defaultdict
import json
from pathlib import Path
from statistics import median
import sys

METRICS = ("P50_us", "P95_us", "P99_us", "kops_s", "CPU_us", "cores",
           "RSS_warm_MiB", "RSS_end_MiB", "anon_end_MiB", "RSS_peak_MiB",
           "threads", "load_ms", "first_us")


def metrics(r):
    h, lat = r["hot"], r["hot"]["latency"]
    return [lat["p50_us"], lat["p95_us"], lat["p99_us"], h["ops_s"]/1000, h["cpu_us"], h["cores"],
            r["warm"]["rss_kib"]/1024, r["after"]["rss_kib"]/1024, r["after"]["anon_kib"]/1024,
            r["after"]["peak_rss_kib"]/1024, r["after"]["threads"], r["load_us"]/1000, r["first_us"]]


def summarize(path):
    meta, *rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    groups, phases, stress = defaultdict(dict), defaultdict(dict), defaultdict(dict)
    assert meta["type"] == "environment"
    for r in rows:
        if r["type"] == "chain":
            key = r["case"], r["lanes"], r["variant"], r["backend"]
            assert r["hot"]["count"] == meta["count"] and r["round"] not in groups[key]
            groups[key][r["round"]] = metrics(r)
        elif r["type"] == "phases":
            for name in ["clock", "instance", "encode", "decode", "offload", "inline", "worker"]:
                key = r["case"], r["variant"], name
                assert r[name]["count"] == meta["micro"] and r["round"] not in phases[key]
                phases[key][r["round"]] = [r[name]["latency"]["p50_us"], r[name]["latency"]["p99_us"]]
        else:
            assert r["type"] == "stress" and r["round"] not in stress[r["variant"]]
            assert sum(b["count"] for b in r["sustained"]) == meta["stress"]
            assert r["burst"]["accepted"] + r["burst"]["rejected"] == meta["stress"]
            assert r["state_checks"] == r["faults_per_kind"]*4
            stress[r["variant"]][r["round"]] = r
    assert set(stress) == {"default", "small"}
    assert len(groups) == (48 if meta["ref"] else 36) and len(phases) == 42
    for group in [*groups.values(), *phases.values(), *stress.values()]:
        assert set(group) == set(range(1, meta["rounds"] + 1))
    return groups, phases, stress


def medians(group):
    return [median(a) for a in zip(*group.values())]


if __name__ == "__main__":
    groups, phases, stress = summarize(sys.argv[1])
    print("case", "lanes", "variant", "backend", *METRICS, sep="\t")
    for key in sorted(groups):
        print(*key, *(round(v, 3) for v in medians(groups[key])), sep="\t")
    print("case", "variant", "stage", "P50_us", "P99_us", sep="\t")
    for key in sorted(phases):
        print(*key, *(round(v, 3) for v in medians(phases[key])), sep="\t")
    print("stack", "round", "sustained_kops_s", "burst_accepted", "burst_rejected", "isolation_checks", "recovery_ok", sep="\t")
    for kind, trials in stress.items():
        for i, r in trials.items():
            batches = r["sustained"]
            rate = sum(x["count"] for x in batches) / sum(x["wall_ms"] for x in batches)
            print(kind, i, round(rate, 3), r["burst"]["accepted"], r["burst"]["rejected"],
                  r["state_checks"], r["recovery"]["count"], sep="\t")
