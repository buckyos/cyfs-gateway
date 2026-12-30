"""Fixed-rate, mixed HTTP traffic on a real Gateway. Requires Linux and the offline packages."""
import argparse
from collections import Counter
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPResponse
import heapq
import json
import math
import multiprocessing
import os
from pathlib import Path
import platform
import random
import select
import socket
import tempfile
import time

from bench_gateway import DIST, NET, ROLLOUT, load_artifacts
from gateway import ADDRESS, probe
from manifest import require
from traffic import NS, snapshot, stats, wait_until
from verify_metrics import monitored_gateway


# The existing fixture probes /native, /api/items and /score on each fresh gateway.
ROUTES = {"native": ("/native", "native"), "other": ("/api/items", "normal"),
          "net": ("/net", "net"), "rollout": ("/score", "slow")}
SENTINELS = {"native": 600, "other": 600}
RATES = {
    "idle": SENTINELS,
    "net": {"net": 1200},
    "rollout": {"rollout": 1200},
    "steady": dict(SENTINELS, net=3200, rollout=3200),
    "burst": dict(SENTINELS, net=1600, rollout=1600),
    "large": dict(SENTINELS, net=1600, rollout=1600),
    "large_burst": dict(SENTINELS, net=1600, rollout=1600),
}
DEFAULT_CASES = list(RATES)
# Opt in separately. At this rate, check client lag and spill before interpreting the run.
RATES.update(large_dense=dict(SENTINELS, net=3200, rollout=3200),
             large_dense_burst=dict(SENTINELS, net=3200, rollout=3200))
ERRORS = {"group_inflight": 429, "group_running": 429, "group_backlog": 429, "global_concurrency": 503}
MODES = ("worker", "inline")
FALLBACK = "inline_or_worker"


def mode_order(modes, turn):
    # Rotate first place, then reverse. Six turns cover all orders of three
    # treatments. The original two-mode runs alternate as before.
    if len(modes) < 3:
        return modes if turn % 2 else modes[::-1]
    cycle, start = divmod(turn - 1, len(modes))
    order = modes[start:] + modes[:start]
    return order if cycle % 2 == 0 else order[::-1]


def configure(cfg, modules, functions, scenario, mode, slots, inflight=8):
    # A separate binding of the same binary keeps the control route on its own
    # quota. It always runs on the same dedicated pool as the Worker treatment.
    control = dict(modules["rollout"], resource_group="other")
    bindings = {name: dict(binding, execution=mode) for name, binding in functions.items()}
    bindings["control_bucket"] = {"module": "control", "export": "bucket_v1", "execution": "worker"}
    cfg.update(function_modules=dict(modules, control=control), functions=bindings,
               function_concurrency=inflight + 4, function_worker_threads=slots,
               function_resource_groups={
                   "official": {"max_inflight": inflight, "max_running": slots, "weight": 1},
                   "other": {"max_inflight": 4, "max_running": 2, "weight": 1},
               })
    net, rollout = NET, ROLLOUT
    if scenario.startswith("large"):
        rules = [{"cidr": f"2001:db8:{i:x}::/48", "label": f"zone-{i}"} for i in range(30)]
        rules += [{"cidr": "0.0.0.0/0", "label": "default"}, {"cidr": "127.0.0.0/8", "label": "local"}]
        variants = [{"name": f"v{i}", "weight": 300 if i < 31 else 700} for i in range(32)]
        net = f'eq $(net.ip_classify $REQ.source_ip {json.dumps(rules)}) "local"'
        rollout = f'eq $(rollout.variant "checkout-v2" $REQ.host {json.dumps(variants)}) "v19"'
    cfg["servers"]["routes"]["hook_point"]["main"]["blocks"]["route"]["block"] = f"""
        eq $REQ.path "/native" && return "redirect /ok/native 302";
        eq $REQ.path "/api/items" && eq $(control_bucket "checkout-v2" $REQ.host) 5808 && return "redirect /ok/normal 302";
        eq $REQ.path "/net" && {net} && return "redirect /ok/net 302";
        eq $REQ.path "/score" && {rollout} && return "redirect /ok/slow 302";
        return "error 422 unexpected";
    """


def request(conn, role):
    path, target = ROUTES[role]
    conn.request("GET", path, headers={"Host": "shop.example.org"})
    response = conn.getresponse()
    return classify(response, role, target)


def classify(response, role, target):
    body = response.read()
    code = response.getheader("X-Cyfs-Function-Error")
    if response.status == 302 and not code and response.getheader("Location") == f"/ok/{target}":
        return "ok"
    if (role != "native" and ERRORS.get(code) == response.status
            and response.getheader("Cache-Control") == "no-store" and json.loads(body) == {"error": code}):
        return code
    raise RuntimeError(f"{role}: unexpected HTTP {response.status}, {code}, {body[:200]!r}")


def connections(scenario, role):
    return 8 if role in SENTINELS or scenario in ("net", "rollout") else 32


def schedule(scenario, role, index, seconds, turn):
    rate = RATES[scenario][role]
    count = connections(scenario, role)
    rng = random.Random(turn * 1000 + list(ROUTES).index(role) * 100 + index)
    for slot in range(index, (seconds + 1) * rate, count):
        if scenario.endswith("burst") and role not in SENTINELS:
            # 32 connections per library, one request per connection per burst.
            offset = slot // count * (NS * count // rate)
        else:
            offset = int((slot + rng.random()) * NS / rate)
        yield offset - NS


def lane(port, cpu, start, scenario, role, indices, seconds, turn):
    # Multiplex connections instead of waking 64 processes on each burst.
    # One outstanding request per socket, each retains its own absolute clock.
    os.sched_setaffinity(0, [cpu])
    warmup = Counter()
    samples = []
    path, target = ROUTES[role]
    payload = f"GET {path} HTTP/1.1\r\nHost: shop.example.org\r\nAccept-Encoding: identity\r\n\r\n".encode()
    schedules, pending, ready = {}, {}, []
    with ExitStack() as stack:
        for i in indices:
            sock = stack.enter_context(socket.create_connection((ADDRESS, port), timeout=5))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            times = schedule(scenario, role, i, seconds, turn)
            schedules[sock] = times
            heapq.heappush(ready, (start + next(times), i, sock))
        while ready or pending:
            now = time.monotonic_ns()
            while ready and ready[0][0] <= now:
                due, i, sock = heapq.heappop(ready)
                pending[sock] = (time.monotonic_ns(), due, i)
                sock.sendall(payload)
            if not pending:
                wait_until(ready[0][0])
                continue
            timeout = max(0, (ready[0][0] - time.monotonic_ns()) / NS) if ready else 5
            readable, _, _ = select.select(list(pending), [], [], timeout)
            if not readable and not ready:
                raise TimeoutError(f"{role} missing HTTP response")
            for sock in readable:
                sent, due, i = pending.pop(sock)
                with HTTPResponse(sock) as response:
                    response.begin()
                    result = classify(response, role, target)
                elapsed = time.monotonic_ns() - sent
                if due < start:
                    warmup[result] += 1
                else:
                    samples.append((result, sent - due, elapsed, sent - start))
                offset = next(schedules[sock], None)
                if offset is not None:
                    heapq.heappush(ready, (start + offset, i, sock))
    return role, warmup, samples


def overlap(samples):
    # In-flight at each actual send, including the new request. Client view,
    # including socket and scheduler time, not a count of running Wasm guests.
    active, counts = [], []
    for sent, elapsed in sorted((sent, rtt) for _, _, rtt, sent in samples):
        while active and active[0] <= sent:
            heapq.heappop(active)
        heapq.heappush(active, sent + elapsed)
        counts.append(len(active))
    return [sorted(counts)[math.ceil(.99 * len(counts)) - 1], max(counts)]


def measure(pool, server, port, scenario, turn, args, clients):
    rates = RATES[scenario]
    start = time.monotonic_ns() + NS + 250_000_000
    jobs = []
    for role in rates:
        count = connections(scenario, role)
        cpus = clients[:1] if role in SENTINELS else clients[1:1 + count]
        for i, cpu in enumerate(cpus):
            jobs.append((port, cpu, start, scenario, role, range(i, count, len(cpus)), args.seconds, turn))
    responses = pool.starmap_async(lane, jobs, chunksize=1)
    wait_until(start)
    before, ticks, peak = snapshot(server.pid)
    finish = start + args.seconds * NS
    while True:
        wait_until(min(finish, time.monotonic_ns() + 50_000_000))
        end, used, rss = snapshot(server.pid)
        peak = max(peak, rss)
        if end >= finish:
            break
    results = responses.get(timeout=10)
    all_samples = [s for _, _, batch in results for s in batch]
    spill = max(sent + rtt for _, _, rtt, sent in all_samples) - args.seconds * NS
    row = dict(scenario=scenario, turn=turn, rss_kib=peak, roles={}, overlap=overlap(all_samples),
               spill_ms=round(max(spill, 0) / 1e6, 2), window_ms=round((end - before) / 1e6, 2),
               cpu_cores=round((used - ticks) * NS / os.sysconf("SC_CLK_TCK") / (end - before), 5))
    for role, rate in rates.items():
        warm = sum((w for r, w, _ in results if r == role), Counter())
        require(warm.total() == rate, f"{role} warmup count")
        samples = [s for r, _, batch in results if r == role for s in batch]
        counts = Counter(s[0] for s in samples)
        normalized = [(k.split("_")[0], lag, rtt) for k, lag, rtt, _ in samples]
        summary = stats(normalized, rate * args.seconds)
        summary.update(warmup=warm, reasons={k: v for k, v in counts.items() if k != "ok"})
        row["roles"][role] = summary
    return row


def reconcile(before, after, row):
    """Include warmup for control counters. Reject missing/wrong-mode executions."""
    require(before["runtime_id"] == after["runtime_id"], "unexpected runtime change")
    groups = {"official": Counter(), "other": Counter()}
    for role, data in row["roles"].items():
        if role != "native":
            counts = groups["other" if role == "other" else "official"]
            counts.update(data["warmup"])
            counts.update(data["reasons"])
            counts["ok"] += data["ok"]
    def fallbacks(name):
        a, b = [s["totals"] if name == "totals" else s["groups"][name] for s in (before, after)]
        counts = {k: v - a.get("inline_fallbacks", {})[k] for k, v in b.get("inline_fallbacks", {}).items()}
        require(all(n >= 0 for n in counts.values()), f"{name}: fallback counter reset")
        return counts

    rerouted = fallbacks("official")
    require(not any(fallbacks("other").values()) and rerouted == fallbacks("totals"),
            "unexpected fallback outside official group")
    if row["mode"] == FALLBACK:
        require(rerouted.keys() == {"group_running", "group_backlog"}
                and sum(rerouted.values()) <= groups["official"]["ok"]
                and not any(groups["official"][code] for code in rerouted), "invalid fallback dispatch")
        row["inline_fallbacks"] = rerouted
    else:
        require(not any(rerouted.values()), "unexpected fallback for strict mode")
    timers = {}
    waits_by_group = {"other": groups["other"]["ok"],
                      "official": groups["official"]["ok"] if row["mode"] == "worker" else sum(rerouted.values())}
    waits_by_group["totals"] = sum(waits_by_group.values())
    for name, expected in [*groups.items(), ("totals", sum(groups.values(), Counter()))]:
        a, b = [s["totals"] if name == "totals" else s["groups"][name] for s in (before, after)]
        observed = Counter(ok=b["successes"] - a["successes"])
        for field in ("rejections", "failures"):
            observed.update({k: v - a[field][k] for k, v in b[field].items()})
        require(observed == expected and b["calls"] - a["calls"] == expected.total()
                and not any(b[key] for key in ("inflight", "running", "queued")),
                f"{name}: HTTP {expected} vs host {observed}")
        waits = waits_by_group[name]
        timers[name] = {"queue_count": waits}
        for key, count in (("queue_wait", waits), ("execution", expected["ok"])):
            delta = b[key]["total_ns"] - a[key]["total_ns"]
            require(b[key]["count"] - a[key]["count"] == count and (delta > 0) == bool(count),
                    f"{name}: unexpected {key} timing")
            timers[name][key + "_us"] = round(delta / count / 1000, 2) if count else None
    return timers


def trial(args, pool, clients, directory, modules, functions, turn, scenario, mode):
    def customize(cfg):
        configure(cfg, modules, functions, scenario, mode, args.slots, args.inflight)

    with monitored_gateway(args.gateway, directory, "fifo", customize) as (proc, port, metrics, _):
        with closing(HTTPConnection(ADDRESS, port, timeout=5)) as conn:
            require(request(conn, "net") == "ok", "net failed startup probe")
        before = metrics()
        row = measure(pool, proc, port, scenario, turn, args, clients)
        row["mode"] = mode
        row["timers"] = reconcile(before, metrics(), row)
        probe(proc, port)
        with closing(HTTPConnection(ADDRESS, port, timeout=5)) as conn:
            require(request(conn, "net") == "ok", "net failed recovery probe")
    return row


def run(args, directory, output):
    modules, functions, sha = load_artifacts(args.gateway, args.dist, directory)
    cpus = sorted(os.sched_getaffinity(0))
    require(len(cpus) >= 6, "need at least six logical CPUs for split client and gateway sets")
    clients, server = cpus[:len(cpus)//2], cpus[len(cpus)//2:]
    scenarios = args.cases or DEFAULT_CASES
    treatments = MODES + (FALLBACK,) if args.with_fallback else MODES
    meta = dict(utc=datetime.now(timezone.utc).isoformat(timespec="seconds"), kernel=platform.release(),
                clients=clients, gateway=server, python=platform.python_version(), sha256=sha,
                rounds=args.rounds, seconds=args.seconds, slots=args.slots, inflight=args.inflight,
                rates={s: RATES[s] for s in scenarios}, modes=treatments)
    print(json.dumps(meta), file=output, flush=True)
    size = 2 * len(clients)
    try:
        os.sched_setaffinity(0, clients)
        with multiprocessing.get_context("fork").Pool(size) as pool:
            os.sched_setaffinity(0, server)
            for turn in range(1, args.rounds + 1):
                order = list(scenarios)
                random.Random(turn).shuffle(order)
                for scenario in order:
                    modes = ("worker",) if scenario == "idle" else treatments
                    for mode in mode_order(modes, turn):
                        row = trial(args, pool, clients, directory, modules, functions, turn, scenario, mode)
                        print(json.dumps(row), file=output, flush=True)
                        print(turn, scenario, mode, row["cpu_cores"], {
                            r: (b["ok_us"][2], b["requests"] - b["ok"], b["send_lag_p99_us"])
                            for r, b in row["roles"].items()
                        }, flush=True)
    finally:
        os.sched_setaffinity(0, cpus)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--dist", type=Path, default=DIST)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--seconds", type=int, default=3)
    parser.add_argument("--slots", type=int, choices=(2, 4), default=2)
    parser.add_argument("--inflight", type=int, choices=(8, 64), default=8)
    parser.add_argument("--with-fallback", action="store_true",
                        help="also run inline_or_worker (six rounds balance all execution orders)")
    parser.add_argument("--cases", choices=RATES, nargs="+")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.gateway = args.gateway.resolve()
    if args.rounds <= 0 or args.seconds <= 0 or args.cases and len(args.cases) != len(set(args.cases)):
        parser.error("require positive rounds and seconds, distinct cases")
    with args.out.open("x") as out, tempfile.TemporaryDirectory(prefix="pc-execution-") as work:
        run(args, Path(work), out)
