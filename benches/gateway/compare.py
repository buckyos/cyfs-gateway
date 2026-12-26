#!/usr/bin/env python3
"""Compare complete gateway processes on loopback. See README.md for experimental limits."""
import argparse
from collections import Counter
import csv
from dataclasses import dataclass
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import statistics
import subprocess
import tempfile
import time

from debug_cases import check_pairs, debug_cases
from tcp_cases import verify_tcp
from fixtures import HOST, IP, candidate, check, lab, verify


@dataclass(frozen=True)
class Scenario:
    name: str
    port: str
    path: str
    size: int
    h2: bool = False
    rps: int = 0
    fresh: bool = False

    @property
    def redirect(self):
        return self.port in ("rules", "rules_h2")


SCENARIOS = [
    Scenario("static1k", "web", "/index.html", 1024),
    Scenario("static4k", "web", "/payload.bin", 4096),
    Scenario("proxy", "web", "/proxy/payload", 1024),
    Scenario("stream", "stream", "/index.html", 1024),
    Scenario("tls1k", "secure", "/index.html", 1024),
    Scenario("h2_static", "web_h2", "/index.html", 1024, h2=True),
    Scenario("fixed", "rules", "/fixed", 0),
    Scenario("dynamic", "rules", "/dynamic", 0),
    Scenario("captures", "rules", "/api/n1/p1/data?q=1", 0),
    Scenario("h2_dynamic", "rules_h2", "/dynamic", 0, h2=True),
    Scenario("fresh_1k", "web", "/index.html", 1024, fresh=True),
    Scenario("reuse_1k", "web", "/index.html", 1024, rps=125),
    Scenario("h1_paced", "rules", "/api/n1/p1/data?q=1", 0, rps=500),
]
ORDER = [
    ("base", "new", "nginx"), ("nginx", "new", "base"),
    ("new", "nginx", "base"), ("base", "nginx", "new"),
    ("nginx", "base", "new"), ("new", "base", "nginx"),
]


def cpu_ticks(pid):
    # Sum live process totals, including nginx workers and Tokio background threads.
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    ticks = 0
    for process in [pid, *children]:
        fields = Path(f"/proc/{process}/stat").read_text().rsplit(")", 1)[1].split()
        ticks += int(fields[11]) + int(fields[12])
    return ticks


def percentile(hist, quantile):
    rank = math.ceil(sum(hist.values()) * quantile)
    for value, count in sorted(hist.items()):
        rank -= count
        if rank <= 0:
            return value
    raise ValueError("empty histogram")


def parse_load(output, samples, count, sc):
    proto = "h2" if sc.h2 else "http/1.1"
    check(f"Application protocol: {proto}\n" in output, f"expected {proto}")
    totals = re.search(r"requests: (\d+) total, (\d+) started, (\d+) done, (\d+) succeeded, "
                       r"(\d+) failed, (\d+) errored, (\d+) timeout", output)
    check(totals and list(map(int, totals.groups())) == [count] * 4 + [0] * 3,
          f"request failures in {sc.name}: {output[-1000:]}")
    data = re.search(r"\((\d+)\) data", output)
    check(data and int(data[1]) == sc.size * count, f"unexpected bytes for {sc.name}: {output[-850:]}")
    rate = re.search(r"finished in .*?, ([0-9.]+) req/s", output)
    check(rate and float(rate[1]) > 0, "missing throughput")
    histogram = Counter()
    status = 302 if sc.redirect else 200
    for line in samples:
        _, code, elapsed, *_ = line.split()
        check(int(code) == status and int(elapsed) >= 0, f"bad sample: {line}")
        histogram[int(elapsed)] += 1
    check(sum(histogram.values()) == count, "missing or repeated latency samples")
    return float(rate[1]), histogram


def load_plan(args, sc):
    count = args.requests
    if sc.name in ("proxy", "h1_paced"):
        count = max(256, count // 2)
    clients, streams = (12, 4) if sc.h2 else (48, 1)
    if sc.name == "h1_paced":
        clients = 32
    if sc.fresh or sc.name == "reuse_1k":
        count, clients = min(count, 2048), 8
    # h2load divides clients and requests independently across its threads.
    # An uneven split distorts paced loads (8 clients / 3 threads yields ~750, not 1000 RPS).
    available = len(args.load_cpus.split(","))
    threads = max(t for t in range(1, min(available, clients) + 1)
                  if clients % t == 0 and (not sc.fresh or 10 % t == 0))
    return count, clients, streams, threads


def child_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def busy_pct(cpu_seconds, workers, count, rate):
    return round(100 * cpu_seconds * rate / (workers * count), 2)


def measure(args, child, ports, sc, number, name, origin_pid):
    count, clients, streams, threads = load_plan(args, sc)
    secure = sc.port in ("secure", "web_h2", "rules_h2")
    uri = ("https" if secure else "http") + "://" + HOST + sc.path
    cmd = [args.h2load, "-t", str(threads), "-m", str(streams), "-N", "5",
           "--connect-to=" + IP + ":" + str(ports[sc.port]), "--alpn-list=h2" if sc.h2 else "--h1"]
    cmd = ["taskset", "-c", args.load_cpus, *cmd]
    warm = min(4096, count)
    warmup = subprocess.run([*cmd, "-c", str(clients), "-n", str(warm), uri], timeout=30, check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    check(f"{warm} succeeded, 0 failed, 0 errored, 0 timeout" in warmup.stdout, warmup.stdout[-1000:])
    if sc.fresh:
        # One request per client, starting 10 clients every 10 ms.
        cmd.extend(["-c", str(count), "-r", "10", "--rate-period=10ms"])
    else:
        cmd.extend(["-c", str(clients)])
    if sc.rps:
        cmd.append("--rps=" + str(sc.rps))
    label = f"{number:02}-{name}-{sc.name}"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "samples.tsv"  # h2load appends. Every window needs a fresh path.
        origin_start = cpu_ticks(origin_pid)
        start = cpu_ticks(child.pid)
        stamp = time.time()
        client_start = child_cpu()
        run = subprocess.run([*cmd, "-n", str(count), "--log-file=" + str(path), uri],
                             timeout=max(45, 15 + count // 3000), capture_output=True, text=True)
        spent = cpu_ticks(child.pid) - start
        origin_ticks = cpu_ticks(origin_pid) - origin_start
        load_s = child_cpu() - client_start
        (args.out / (label + ".log")).write_text(run.stdout + run.stderr)
        run.check_returncode()
        with path.open() as src:
            rate, hist = parse_load(run.stdout, src, count, sc)
        if args.samples:
            with path.open("rb") as src, gzip.open(args.out / (label + ".tsv.gz"), "wb", 1) as dst:
                shutil.copyfileobj(src, dst)
    with gzip.open(args.out / (label + ".json.gz"), "wt", compresslevel=1) as dst:
        json.dump(sorted(hist.items()), dst)
    return dict(round=number, version=name, case=sc.name, start=stamp, requests=count, rps=rate,
                clients=count if sc.fresh else clients, streams=streams, threads=threads,
                client_busy_pct=busy_pct(load_s, threads, count, rate), origin_ticks=origin_ticks,
                origin_busy_pct=busy_pct(origin_ticks / os.sysconf("SC_CLK_TCK"),
                                         len(args.origin_cpus.split(",")), count, rate),
                p50_us=percentile(hist, .5), p99_us=percentile(hist, .99),
                p999_us=percentile(hist, .999), max_us=max(hist), cpu_ticks=spent,
                cpu_us=round(spent * 1e6 / os.sysconf("SC_CLK_TCK") / count, 4))


def equal_volume(rows):
    """Time to complete an equal number of requests per scenario, run sequentially."""
    groups = (("shared", [s.name for s in SCENARIOS if not s.redirect and not s.fresh and not s.rps]),
              ("rules", [s.name for s in SCENARIOS if s.redirect and not s.rps]))
    groups += (("all", groups[0][1] + groups[1][1]),)
    lookup = {(r["case"], r["version"], int(r["round"])): float(r["rps"]) for r in rows}
    for group, cases in groups:
        if not set(cases) <= {r["case"] for r in rows}:
            continue
        for i in sorted({int(r["round"]) for r in rows}):
            versions = ("base", "new", "nginx") if group == "shared" else ("base", "new")
            rates = {v: statistics.harmonic_mean(lookup[c, v, i] for c in cases) for v in versions}
            yield dict(group=group, round=i, base=rates["base"], new=rates["new"],
                       nginx=rates.get("nginx"), paired_pct=100 * (rates["new"] / rates["base"] - 1))


def analyze(out):
    with (out / "windows.csv").open() as f:
        data = list(csv.DictReader(f))
    meta = json.loads((out / "run.json").read_text())
    check(meta["rounds"] > 0, "correctness-only run has no timing data")
    check(set(meta["cases"]) == {r["case"] for r in data} <= {s.name for s in SCENARIOS},
          "unknown, missing or unexpected scenario")
    summary = []
    for sc in SCENARIOS:
        if sc.name not in meta["cases"]:
            continue
        rows = [r for r in data if r["case"] == sc.name]
        versions = ["base", "new"] if sc.redirect else ["base", "new", "nginx"]
        expected = {(k, str(i)) for k in versions for i in range(1, meta["rounds"] + 1)}
        check(len(rows) == len(expected) and {(r["version"], r["round"]) for r in rows} == expected,
              f"incomplete {sc.name}")
        for r in rows:
            label = f"{int(r['round']):02}-{r['version']}-{sc.name}"
            with gzip.open(out / (label + ".json.gz"), "rt") as f:
                hist = dict(json.load(f))
            if meta.get("samples"):
                with gzip.open(out / (label + ".tsv.gz"), "rt") as src:
                    rate, raw = parse_load((out / (label + ".log")).read_text(), src, int(r["requests"]), sc)
                check(raw == hist and rate == float(r["rps"]), f"raw data mismatch in {label}")
            check(sum(hist.values()) == int(r["requests"]), f"missing samples in {label}")
            for key, q in [("p50_us", .5), ("p99_us", .99), ("p999_us", .999), ("max_us", 1)]:
                check(percentile(hist, q) == int(r[key]), f"bad {key} in {label}")
        metrics = ["rps", "p50_us", "p99_us", "p999_us", "max_us", "cpu_us", "client_busy_pct"]
        if "origin_busy_pct" in rows[0]:
            metrics.append("origin_busy_pct")
        for key in metrics:
            values = {v: [float(r[key]) for r in sorted(rows, key=lambda a: int(a["round"]))
                          if r["version"] == v] for v in versions}
            medians = {v: round(statistics.median(a), 3) for v, a in values.items()}
            ratios = [100 * (y / x - 1) for x, y in zip(values["base"], values["new"]) if x]
            gains = sum(x > 0 if key == "rps" else x < 0 for x in ratios)
            if key == "origin_busy_pct":
                gains = None  # A busy shared origin can cap both candidates.
            change = round(statistics.median(ratios), 2) if len(ratios) == meta["rounds"] else None
            summary.append(dict(case=sc.name, metric=key, base=medians["base"], new=medians["new"],
                                nginx=medians.get("nginx"), paired_pct=change, improved=gains))
    with (out / "summary.csv").open("w") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary[0]))
        writer.writeheader()
        writer.writerows(summary)
    with (out / "equal-volume.csv").open("w") as f:
        writer = csv.DictWriter(f, fieldnames=["group", "round", "base", "new", "nginx", "paired_pct"])
        writer.writeheader()
        writer.writerows(equal_volume(data))
    print(len(data), "windows,", sum(int(r["requests"]) for r in data), "requests", flush=True)


def run(args):
    args.out.mkdir(parents=True, exist_ok=False)
    cases = [s for s in SCENARIOS if s.name in args.cases]
    meta = dict(rounds=args.rounds, requests=args.requests, samples=args.samples,
                cases=[s.name for s in cases],
                server=args.server_cpus, load=args.load_cpus, origin=args.origin_cpus,
                kernel=platform.release(), clock_ticks=os.sysconf("SC_CLK_TCK"))
    for key in ("base", "new", "nginx", "h2load"):
        with open(getattr(args, key), "rb") as f:
            meta[key] = hashlib.file_digest(f, "sha256").hexdigest()
    (args.out / "run.json").write_text(json.dumps(meta, indent=2))
    with tempfile.TemporaryDirectory() as directory, (args.out / "windows.csv").open("w") as f:
        root = Path(directory)
        for name in ("base", "new"):
            cli = debug_cases(getattr(args, name), root / ("debug-" + name))
            (args.out / f"{name}-cli.json").write_text(json.dumps(cli, indent=2))
            print(name, len(cli), "CLI checks passed", flush=True)
            pairs = check_pairs(getattr(args, name), root / ("pairs-" + name))
            (args.out / f"{name}-pairs.json").write_text(json.dumps(pairs, indent=2))
            print(name, len(pairs), "CLI pairs passed", flush=True)
        for tag in ("cli", "pairs"):
            check((args.out / f"base-{tag}.json").read_bytes() == (args.out / f"new-{tag}.json").read_bytes(),
                  f"debug {tag} mismatch")
        verify_tcp(args, root / "tcp")
        with lab(args, root) as (ports, origin_pid):
            reference = None
            for name in ORDER[0]:
                with candidate(args, root, ports, name, 0):
                    results = verify(root, ports, name)
                    (args.out / f"{name}-checks.json").write_text(json.dumps(results, indent=2))
                    print(name, len(results), "checks passed", flush=True)
                    if name == "base":
                        reference = results
                    if name == "new":
                        check(results == reference, "response mismatch, compare *-checks.json")
            if not args.rounds:
                return
            writer = None
            for i in range(args.rounds):
                for name in ORDER[i % len(ORDER)]:
                    tests = [s for s in cases if name != "nginx" or not s.redirect]
                    if not tests:
                        continue
                    with candidate(args, root, ports, name, i + 1) as child:
                        for sc in (tests if i % 2 == 0 else tests[::-1]):
                            row = measure(args, child, ports, sc, i + 1, name, origin_pid)
                            if writer is None:
                                writer = csv.DictWriter(f, fieldnames=list(row))
                                writer.writeheader()
                            writer.writerow(row)
                            f.flush()
                            print(i + 1, name, sc.name, row["rps"], row["p999_us"], flush=True)
    analyze(args.out)


def validate_cpus(parser, args):
    used = set()
    for cpus in (args.server_cpus, args.load_cpus, args.origin_cpus):
        for item in cpus.split(","):
            if not item.isdecimal() or int(item) in used or int(item) not in os.sched_getaffinity(0):
                parser.error("supply disjoint comma-separated CPU numbers available on this host")
            used.add(int(item))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--analyze", action="store_true")
    parser.add_argument("--base", type=Path)
    parser.add_argument("--new", type=Path)
    parser.add_argument("--nginx", default="nginx")
    parser.add_argument("--h2load", default="h2load")
    parser.add_argument("--stream-module", type=Path)
    parser.add_argument("--rounds", default=6, type=int, help="0 for correctness checks only")
    parser.add_argument("--requests", default=65536, type=int)
    parser.add_argument("--cases", choices=[s.name for s in SCENARIOS], nargs="+",
                        default=[s.name for s in SCENARIOS])
    parser.add_argument("--server-cpus", default="0,1,2,3")
    parser.add_argument("--load-cpus", default="4,5,6")
    parser.add_argument("--origin-cpus", default="7")
    parser.add_argument("--samples", action="store_true")
    args = parser.parse_args()
    if args.analyze:
        return args
    if args.rounds < 0 or args.requests < 256:
        parser.error("need nonnegative rounds and at least 256 requests")
    validate_cpus(parser, args)
    for key in ("base", "new", "nginx", "h2load"):
        cmd = getattr(args, key)
        path = cmd if isinstance(cmd, Path) else shutil.which(cmd)
        if not path or not Path(path).is_file() or not os.access(path, os.X_OK):
            parser.error(f"missing executable --{key}")
        setattr(args, key, Path(path).resolve())
    if args.stream_module:
        args.stream_module = args.stream_module.resolve(strict=True)
    return args


if __name__ == "__main__":
    options = parse_args()
    if options.analyze:
        analyze(options.out)
    else:
        run(options)
