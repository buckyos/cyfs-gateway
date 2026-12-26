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
    workers = meta.get("workers")
    for r in rows:
        if r["type"] == "chain":
            key = r["case"], r["lanes"], r["variant"], r["backend"]
            assert r["hot"]["count"] == meta["count"] and r["round"] not in groups[key]
            groups[key][r["round"]] = metrics(r)
        elif r["type"] == "phases":
            for name in ["clock", "instance", "encode", "decode", "dispatch" if workers else "offload", "inline", "worker"]:
                key = r["case"], r["variant"], name
                assert r[name]["count"] == meta["micro"] and r["round"] not in phases[key]
                phases[key][r["round"]] = [r[name]["latency"]["p50_us"], r[name]["latency"]["p99_us"]]
        else:
            assert r["type"] == "stress" and r["round"] not in stress[r["variant"]]
            assert [b["count"] for b in r["sustained"]] == [meta["stress"] // 8] * 8
            assert r["burst"]["accepted"] + r["burst"]["rejected"] == r["burst"]["count"] == meta["stress"]
            assert r["state_checks"] == r["faults_per_kind"]*4 == meta["stress"] // 8
            assert len(r["snapshots"]) == 12 and r["recovery"]["count"] == 1024
            if workers:
                assert r["companion"]["count"] > 0
            stress[r["variant"]][r["round"]] = r
    stacks = {"default", "small"}
    if workers:
        assert set(stress) == {f"{stack}/{mode}" for mode in workers for stack in stacks}
        assert set(groups) == {(case, lanes, stack, mode) for stack in stacks for mode in workers
                               for case in ("short", "rules", "long") for lanes in (1, 4)}
        assert len(phases) == 7 * len(stress)
    else:
        assert set(stress) == stacks
        assert len(groups) == (48 if meta["ref"] else 36) and len(phases) == 42
    for group in [*groups.values(), *phases.values(), *stress.values()]:
        assert set(group) == set(range(1, meta["rounds"] + 1))
    return groups, phases, stress


def medians(group):
    return [median(a) for a in zip(*group.values())]


def sustained_rate(row):
    batches = row["sustained"]
    return sum(x["count"] for x in batches) / sum(x["wall_ms"] for x in batches)


def stress_summary(trials):
    rows = trials.values()
    rates = [sustained_rate(r) for r in rows]
    # All eight sustained batches have equal counts. Burst ops_s also counts
    # rejections, so report only admitted latency and the two totals there.
    summary = {
        "sustained_kops_s": median(rates),
        "min_kops_s": min(rates),
        "max_kops_s": max(rates),
        "CPU_us": median(sum(b["cpu_us"] for b in r["sustained"]) / 8 for r in rows),
        "RSS_warm_MiB": median(r["snapshots"][0]["rss_kib"] / 1024 for r in rows),
        "RSS_sustained_MiB": median(r["snapshots"][8]["rss_kib"] / 1024 for r in rows),
        "RSS_end_MiB": median(r["snapshots"][-1]["rss_kib"] / 1024 for r in rows),
        "total_accepted": sum(r["burst"]["accepted"] for r in rows),
        "total_rejected": sum(r["burst"]["rejected"] for r in rows),
        "accepted_P99_us": median(r["burst"]["accepted_latency"]["p99_us"] for r in rows),
    }
    if "companion" in next(iter(rows)):
        summary["companion_P99_us"] = median(r["companion"]["latency"]["p99_us"] for r in rows)
    return summary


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
            print(kind, i, round(sustained_rate(r), 3), r["burst"]["accepted"], r["burst"]["rejected"],
                  r["state_checks"], r["recovery"]["count"], sep="\t")
    summaries = {kind: stress_summary(trials) for kind, trials in stress.items()}
    print("stack", *next(iter(summaries.values())), sep="\t")
    for kind, result in summaries.items():
        print(kind, *(round(v, 3) for v in result.values()), sep="\t")
