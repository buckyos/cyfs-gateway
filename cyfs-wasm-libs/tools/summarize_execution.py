"""Validate Worker/Inline matrices with optional fallback. Compare matched turns to Worker."""
import argparse
from collections import Counter
import json
from pathlib import Path
from statistics import median


FALLBACK = "inline_or_worker"


def official_successes(row):
    # Control snapshots span both warm-up and timed calls.
    return sum(item["ok"] + item["warmup"].get("ok", 0)
               for role, item in row["roles"].items() if role in ("net", "rollout"))


def read(path):
    meta, *rows = map(json.loads, path.read_text(encoding="utf8").splitlines())
    # The first run preceded the configurable --inflight option.
    meta.setdefault("inflight", 8)
    if (meta["modes"] not in (["worker", "inline"], ["worker", "inline", FALLBACK])
            or min(meta["rounds"], meta["seconds"]) < 1):
        raise ValueError("expected paired Worker/Inline measurements")
    expected = {(scenario, turn, mode) for scenario in meta["rates"]
                for turn in range(1, meta["rounds"] + 1)
                for mode in (["worker"] if scenario == "idle" else meta["modes"])}
    for row in rows:
        key = row["scenario"], row["turn"], row["mode"]
        if key not in expected:
            raise ValueError(f"unexpected or duplicate trial {key}")
        expected.remove(key)
        rates = meta["rates"][key[0]]
        if rates.keys() != row["roles"].keys():
            raise ValueError(f"{key}: role mismatch")
        for role, rate in rates.items():
            item = row["roles"][role]
            if (item["requests"] != rate * meta["seconds"] or item["worker_timeout"]
                    or not 0 < item["ok"] <= item["requests"]
                    or item["ok"] + sum(item["reasons"].values()) != item["requests"]
                    or item["ok"] + item["global"] + item["group"] != item["requests"]
                    or sum(item["warmup"].values()) != rate
                    or (role == "native" and item["reasons"])):
                raise ValueError(f"{key}: inconsistent {role} counts")
        if row["mode"] == FALLBACK:
            counts = row.get("inline_fallbacks", {})
            queued = sum(counts.values())
            if (counts.keys() != {"group_running", "group_backlog"} or min(counts.values()) < 0
                    or queued > official_successes(row)
                    or queued != row["timers"]["official"]["queue_count"]
                    or any(item[field].get(code, 0) for item in row["roles"].values()
                           for field in ("warmup", "reasons") for code in counts)):
                raise ValueError(f"{key}: inconsistent fallback counts")
    if expected:
        raise ValueError(f"missing trials {sorted(expected)}")
    return meta, rows


def summarize(meta, rows):
    for scenario in meta["rates"]:
        worker = {r["turn"]: r for r in rows if r["scenario"] == scenario and r["mode"] == "worker"}
        for mode in (["worker"] if scenario == "idle" else meta["modes"]):
            sample = [r for r in rows if r["scenario"] == scenario and r["mode"] == mode]
            duration = meta["seconds"] * len(sample)
            result = dict(scenario=scenario, mode=mode, roles={})
            for role in sample[0]["roles"]:
                items = [r["roles"][role] for r in sample]
                success = sum(i["ok"] for i in items)
                requests = sum(i["requests"] for i in items)
                p99 = [i["ok_us"][2] for i in items]
                result["roles"][role] = dict(
                    success=success, requests=requests, rps=round(success / duration, 2),
                    reject_pct=round((1 - success / requests) * 100, 4),
                    reasons=sum((Counter(i["reasons"]) for i in items), Counter()),
                    p50=median(i["ok_us"][0] for i in items), p99=median(p99),
                    p99_range=[min(p99), max(p99)],
                    scheduled=median(i["scheduled_ok_p99_us"] for i in items),
                    lag=median(i["send_lag_p99_us"] for i in items))
                if mode != "worker":
                    # A difference of two marginal medians can disagree with
                    # the paired change, especially when only one round is noisy.
                    diffs = [r["roles"][role]["ok_us"][2] - worker[r["turn"]]["roles"][role]["ok_us"][2]
                             for r in sample]
                    result["roles"][role].update(paired_p99_delta_us=round(median(diffs), 2),
                                                 lower_p99_rounds=sum(d < 0 for d in diffs))
            result.update(
                cores=median(r["cpu_cores"] for r in sample),
                rss_mib=median(r["rss_kib"] for r in sample) / 1024,
                max_overlap=max(r["overlap"][1] for r in sample),
                overlap_p99=median(r["overlap"][0] for r in sample),
                max_spill_ms=max(r["spill_ms"] for r in sample))
            official = [v for k, v in result["roles"].items() if k in ("net", "rollout")]
            if official:
                attempted = sum(v["requests"] for v in official)
                ok = sum(v["success"] for v in official)
                result["official"] = dict(requests=attempted, success=ok, rps=round(ok / duration, 2),
                                          reject_pct=round(100 * (attempted - ok) / attempted, 4))
            if mode == FALLBACK:
                counts = {k: sum(r["inline_fallbacks"][k] for r in sample)
                          for k in ("group_running", "group_backlog")}
                accepted = sum(official_successes(r) for r in sample)
                result.update(inline_fallbacks=counts, official_ok_with_warmup=accepted,
                              fallback_pct=round(100 * sum(counts.values()) / accepted, 4) if accepted else None)
            for group in ["official", "other"]:
                for metric in ["queue_wait_us", "execution_us"]:
                    values = [r["timers"][group][metric] for r in sample]
                    measured = [v for v in values if v is not None]
                    result[f"{group}_{metric}"] = median(measured) if measured else None
            yield result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    summary = list(summarize(*read(args.samples)))
    if args.json:
        print(json.dumps(summary))
    else:
        print("scenario mode cores rss_MiB conn_p99 role ok/s reject% p50_us p99_us scheduled_p99_us paired_delta_us official_fallback%")
        for s in summary:
            for role, item in s["roles"].items():
                print(s["scenario"], s["mode"], round(s["cores"], 3), round(s["rss_mib"], 2),
                      s["overlap_p99"], role, item["rps"], item["reject_pct"],
                      round(item["p50"], 1), round(item["p99"], 1), round(item["scheduled"], 1),
                      item.get("paired_p99_delta_us", "-"), s.get("fallback_pct", "-"))
