#!/usr/bin/env python3
"""Paired, scheduled binary TCP echo tests. See README.md for the clock boundaries."""
import argparse
from collections import Counter
from contextlib import nullcontext
import csv
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time

from compare import child_cpu, cpu_ticks, validate_cpus
from fixtures import IP, check, free_ports, hook, process

ARMS = ("direct", "base", "new", "nginx")
PHASES = ("steady", "burst", "recovery")
SLOW_NS = 2_000_000
STREAK = 8


def order(i):
    # A balanced Latin square. Each ordered pair is adjacent once per four rounds.
    return [ARMS[(i + n) % 4] for n in (0, 1, 3, 2)]


def validate_plan(meta):
    for key in ("clients", "count", "normal", "burst", "rounds"):
        check(type(meta[key]) is int and meta[key] > 0, f"expected positive integer {key}")
    check(meta["burst"] > meta["normal"], "burst must exceed normal")
    check(meta["count"] % meta["clients"] == 0 and meta["count"] >= STREAK * meta["clients"],
          f"need an equal allocation of at least {STREAK} frames per connection in each phase")


def summarize(samples, meta):
    """Check the client clock and frame sequence independently, then count per phase."""
    count, clients = meta["count"], meta["clients"]
    rates = [meta["normal"], meta["burst"], meta["normal"]]
    starts = [0, count * 10**9 // rates[0]]
    starts.append(starts[1] + count * 10**9 // rates[1])
    events = [[] for _ in PHASES]
    previous = [0] * clients
    expected = list(range(clients))
    check(samples.readline().strip() == "client,index,due_ns,sent_ns,done_ns", "bad timing header")
    for line in samples:
        client, index, due, sent, done = map(int, line.split(","))
        check(0 <= client < clients and index == expected[client] and index < 3 * count,
              "duplicate, reordered or unexpected frame")
        phase, seq = divmod(index, count)
        check(due == starts[phase] + seq * 10**9 // rates[phase], "wrong schedule")
        check(max(due, previous[client]) <= sent <= done, "invalid or overlapping frame times")
        previous[client] = done
        expected[client] += clients
        events[phase].append((client, due, sent, done))
    results = []
    for i, frames in enumerate(events):
        check(len(frames) == count, "missing frames")
        waits, wire, total = [], [], []
        slow = longest = 0
        streaks = [0] * clients
        recovered = {}
        for client, due, sent, done in frames:
            waits.append(sent - due)
            wire.append(done - sent)
            total.append(done - due)
            if done - due > SLOW_NS:
                slow += 1
                streaks[client] = max(0, streaks[client]) + 1
                longest = max(longest, streaks[client])
            else:
                streaks[client] = min(0, streaks[client]) - 1
                if streaks[client] == -STREAK:
                    recovered.setdefault(client, done)
        worst = sorted(frames, key=lambda r: r[3] - r[1], reverse=True)[:math.ceil(count / 1000)]
        top = max(Counter(row[0] for row in worst).values())
        row = dict(phase=PHASES[i], frames=count, target=rates[i], slow=slow, longest=longest,
                   worst_client_pct=round(100 * top / len(worst), 2))
        for name, times in (("wait", waits), ("rtt", wire), ("total", total)):
            times.sort()
            for label, q in (("p50", .5), ("p99", .99), ("p999", .999), ("max", 1)):
                row[f"{name}_{label}_us"] = times[math.ceil(count * q) - 1] / 1000
        row["recovery_ms"] = None
        if i == 2 and len(recovered) == clients:
            row["recovery_ms"] = (max(recovered.values()) - starts[2]) / 1e6
        results.append(row)
    return results


def endpoint(args, root, ports, name, i):
    if name == "direct":
        return nullcontext(None)
    directory = root / f"{i}-{name}"
    directory.mkdir()
    workers = len(args.server_cpus.split(","))
    env = dict(os.environ, BUCKYOS_ROOT=str(directory), BUCKY_LOG="off", RUST_LOG="off",
               TOKIO_WORKER_THREADS=str(workers))
    addr, target = f"{IP}:{ports['server']}", f"{IP}:{ports['origin']}"
    if name == "nginx":
        module = f'load_module "{args.stream_module}";' if args.stream_module else ""
        config = directory / "nginx.conf"
        config.write_text(f"""{module}
daemon off;
worker_processes {workers};
pid nginx.pid;
error_log error.log warn;
events {{ worker_connections 4096; }}
stream {{ server {{ listen {addr}; proxy_pass {target}; }} }}
""")
        cmd = [args.nginx, "-e", "stderr", "-p", str(directory) + "/", "-c", config]
    else:
        config = directory / "config.yaml"
        command = (f'forward "tcp:///{target}";' if args.forward else f'return "forward tcp:///{target}";')
        config.write_text(json.dumps({"stacks": {
            "__control_server__": {"bind": f"{IP}:{ports['control']}"},
            "relay": {"protocol": "tcp", "bind": addr, "hook_point": hook(command)},
        }}))
        cmd = [getattr(args, name), "--config_file", config]
    return process(cmd, directory, args.server_cpus, env, [ports["server"]])


def write_csv(path, rows):
    with path.open("w") as f:
        writer = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
        writer.writeheader()
        writer.writerows(rows)


def analyze(out):
    meta = json.loads((out / "run.json").read_text())
    validate_plan(meta)
    rows = []
    for i in range(meta["rounds"]):
        for arm in order(i):
            with gzip.open(out / f"{i+1:02}-{arm}.csv.gz", "rt") as f:
                for result in summarize(f, meta):
                    rows.append(dict(round=i+1, arm=arm, **result))
    write_csv(out / "windows.csv", rows)
    summary = []
    for phase in PHASES:
        for key in rows[0]:
            if key in ("round", "arm", "phase", "frames", "target"):
                continue
            if key == "recovery_ms" and phase != "recovery":
                continue
            columns = {name: [r[key] for r in rows if r["phase"] == phase and r["arm"] == name]
                       for name in ARMS}
            pairs = [(a, b) for a, b in zip(columns["base"], columns["new"])
                     if a is not None and b is not None]
            delta = [100 * (b / a - 1) for a, b in pairs if a]
            change = round(statistics.median(delta), 2) if len(delta) == meta["rounds"] else None
            values = {}
            for name, col in columns.items():
                valid = [x for x in col if x is not None]
                values[name] = round(statistics.median(valid), 3) if valid else None
                if key == "recovery_ms":
                    values[name + "_recovered"] = len(valid)
            summary.append(dict(phase=phase, metric=key, **values, paired_pct=change,
                                lower=sum(b < a for a, b in pairs), pairs=len(pairs)))
    write_csv(out / "summary.csv", summary)
    print(len(rows), "phases,", sum(r["frames"] for r in rows), "verified frames")


def run(args):
    args.out.mkdir(parents=True)
    meta = vars(args).copy()
    for key in ["base", "new", "driver", "nginx", "stream_module"]:
        path = getattr(args, key)
        if path:
            with open(path, "rb") as f:
                meta[key] = hashlib.file_digest(f, "sha256").hexdigest()
    del meta["out"]
    (args.out / "run.json").write_text(json.dumps(meta, indent=2))
    usage = []
    ports = free_ports(["server", "origin", "control"])
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with process([args.driver, "echo", str(ports["origin"])], root / "origin",
                     args.origin_cpus, os.environ.copy(), [ports["origin"]]) as origin:
            for i in range(args.rounds):
                for name in order(i):
                    port = ports["origin" if name == "direct" else "server"]
                    cmd = ["taskset", "-c", args.load_cpus, args.driver, "load", str(port),
                           *map(str, [args.clients, args.count, args.normal, args.burst])]
                    with endpoint(args, root, ports, name, i) as server:
                        before = cpu_ticks(origin.pid)
                        server_start = cpu_ticks(server.pid) if server else None
                        client_start = child_cpu()
                        stamp = time.time()
                        then = time.monotonic()
                        with (root / "frames.csv").open("wb") as f:
                            subprocess.run(cmd, check=True, stdout=f, timeout=60 + 6 * args.count / args.normal)
                        duration = time.monotonic() - then
                        ticks = cpu_ticks(origin.pid) - before
                        load_time = child_cpu() - client_start
                        clock = os.sysconf("SC_CLK_TCK")
                        server_time = (cpu_ticks(server.pid) - server_start) / clock if server else None

                        def busy(seconds, cpus):
                            return round(100 * seconds / duration / len(cpus.split(",")), 2)

                        usage.append(dict(round=i+1, arm=name, start=stamp, seconds=duration,
                                          origin_busy_pct=busy(ticks / clock, args.origin_cpus),
                                          client_busy_pct=busy(load_time, args.load_cpus),
                                          server_busy_pct=busy(server_time, args.server_cpus) if server else None))
                    with (root / "frames.csv").open("rb") as src, \
                            gzip.open(args.out / f"{i+1:02}-{name}.csv.gz", "wb", 1) as dst:
                        shutil.copyfileobj(src, dst)
                    print(i+1, name, round(duration, 2), flush=True)
    write_csv(args.out / "usage.csv", usage)
    analyze(args.out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--analyze", action="store_true")
    parser.add_argument("--base", type=Path)
    parser.add_argument("--new", type=Path)
    parser.add_argument("--driver", type=Path)
    parser.add_argument("--nginx", default="nginx")
    parser.add_argument("--stream-module", type=Path)
    parser.add_argument("--server-cpus", default="0,1,2,3")
    parser.add_argument("--load-cpus", default="4,5")
    parser.add_argument("--origin-cpus", default="6,7")
    parser.add_argument("--clients", type=int, default=16)
    parser.add_argument("--count", type=int, default=32768, help="frames per phase")
    parser.add_argument("--normal", type=int, default=24000)
    parser.add_argument("--burst", type=int, default=96000)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--forward", action="store_true", help="use forward instead of returning a decision")
    args = parser.parse_args()
    if args.analyze:
        analyze(args.out)
    else:
        validate_cpus(parser, args)
        try:
            validate_plan(vars(args))
        except RuntimeError as exc:
            parser.error(str(exc))
        args.nginx = shutil.which(args.nginx)
        for k in ("nginx", "driver", "base", "new"):
            v = getattr(args, k)
            if not v or not os.access(v, os.X_OK):
                parser.error(f"missing executable --{k}")
            setattr(args, k, Path(v).resolve())
        if args.stream_module:
            args.stream_module = args.stream_module.resolve(strict=True)
        run(args)
