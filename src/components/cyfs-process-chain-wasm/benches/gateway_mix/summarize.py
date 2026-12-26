#!/usr/bin/env python3
"""Validate one complete experiment and compare dispatch policies."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median

from run import CASES, matrix


def validate(meta, rows):
    if meta["schema"] != 1 or meta["rounds"] < 1 or meta["seconds"] < 1:
        raise ValueError("invalid metadata")
    selected = {name: tuple(modes) for name, modes in meta["cases"].items()}
    if selected not in (CASES, {"overload": CASES["overload"]}):
        raise ValueError("unknown test matrix")
    expected = {(turn, scenario, mode): rates
                for turn, scenario, mode, rates in matrix(meta["rounds"], meta["overload_rps"], selected)}
    for row in rows:
        key = (row["round"], row["scenario"], row["mode"])
        rates = expected.pop(key, None)
        if rates is None or rates != row["rps"] or set(row["roles"]) != {k for k, v in rates.items() if v}:
            raise ValueError(f"unexpected, duplicate or mismatched case {key}")
        for role, s in row["roles"].items():
            counts = [s[name] for name in ("ok", "global", "group", "worker_timeout")]
            if min(counts) < 0 or sum(counts) != s["requests"] or s["requests"] != rates[role] * meta["seconds"]:
                raise ValueError(f"wrong counts for {key} {role}")
            if s["worker_timeout"] or not s["ok"] or (role == "native" and s["ok"] != s["requests"]):
                raise ValueError(f"timeout, no successes or native failure in {key} {role}")
            if row["mode"] == "fifo" and s["group"]:
                raise ValueError(f"unconfigured group in {key}")
            if len(s["ok_us"]) != 3 or sorted(s["ok_us"]) != s["ok_us"]:
                raise ValueError(f"invalid percentiles for {key} {role}")
    if expected:
        raise ValueError(f"missing {len(expected)} cases")


def summarize(meta, rows):
    validate(meta, rows)
    buckets = defaultdict(list)
    for row in rows:
        buckets[row["scenario"], row["mode"]].append(row)
    for scenario, modes in meta["cases"].items():
        for mode in modes:
            batch = buckets[scenario, mode]
            result = {
                "scenario": scenario, "mode": mode,
                "cpu": round(median(r["cpu_cores"] for r in batch), 3),
                "peak_mib": round(median(r["rss_kib"][1] for r in batch) / 1024, 2),
            }
            for role in batch[0]["roles"]:
                samples = [r["roles"][role] for r in batch]
                total = sum(s["requests"] for s in samples)
                ok = sum(s["ok"] for s in samples)
                p99s = [s["ok_us"][2] for s in samples]
                result[role] = {
                    "requests": total, "ok": ok,
                    "reject_pct": round(100 * (total - ok) / total, 3),
                    "ok_rps": round(ok / (len(batch) * meta["seconds"]), 2),
                    "ok_ms": [round(median(s["ok_us"][i] for s in samples) / 1000, 4)
                              for i in range(3)],
                    "p99_range_ms": [min(p99s) / 1000, max(p99s) / 1000],
                    "scheduled_p99_ms": round(median(s["scheduled_ok_p99_us"] for s in samples) / 1000, 4),
                }
            yield result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    with args.file.open() as f:
        meta = json.loads(next(f))
        rows = [json.loads(line) for line in f]
    results = list(summarize(meta, rows))
    if args.json:
        print(json.dumps(results))
        return
    print("case mode | native P99 ms | normal P99 ms, reject % | slow P99 ms, reject %, ok/s | CPU cores | peak MiB")
    for r in results:
        n, s = r["normal"], r.get("slow")
        slow = "-" if not s else f"{s['ok_ms'][2]:.3f} {s['reject_pct']:.2f} {s['ok_rps']:.1f}"
        print(f"{r['scenario']:8} {r['mode']:8} | {r['native']['ok_ms'][2]:.3f} | "
              f"{n['ok_ms'][2]:.3f} {n['reject_pct']:5.2f} | {slow:21} | {r['cpu']:.3f} | {r['peak_mib']:.2f}")
    samples = [s for r in rows for s in r["roles"].values()]
    print(f"{len(rows)} cases, {sum(s['requests'] for s in samples)} measured requests, "
          f"worst send-lag p99 {max(s['send_lag_p99_us'] for s in samples)} us")


if __name__ == "__main__":
    main()
