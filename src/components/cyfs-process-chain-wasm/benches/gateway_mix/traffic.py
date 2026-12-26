"""Fixed arrival timetable. One persistent HTTP/1.1 connection per client."""
from collections import Counter
from http.client import HTTPConnection
import math
import os
from pathlib import Path
import random
import time

from gateway import ADDRESS, PATHS, request

LANES = {"native": 8, "normal": 8, "slow": 32}
NS = 1_000_000_000


def wait_until(deadline):
    remaining = deadline - time.monotonic_ns()
    if remaining > 0:
        time.sleep(remaining / NS)


def lane(role, index, rate, burst, port, start, seconds, seed):
    # Same schedule across modes. Jitter within each slot avoids phase locking
    # fast probes to the bursts. A late sender keeps its original deadline.
    rng = random.Random(seed * 1000 + list(PATHS).index(role) * 100 + index)
    conn = HTTPConnection(ADDRESS, port, timeout=3)
    samples = []
    try:
        conn.connect()
        for slot in range(index, (seconds + 1) * rate, LANES[role]):
            if burst:
                offset = slot // 16 * 100_000_000  # 16 at once every 100 ms
            else:
                offset = int((slot + rng.random()) * NS / rate)
            due = start - NS + offset
            wait_until(due)
            sent = time.monotonic_ns()
            result = request(conn, role)
            end = time.monotonic_ns()
            if slot >= rate:  # exclude one second of mixed warm-up
                samples.append((result, sent - due, end - sent))
        return role, samples
    finally:
        conn.close()


def quantile(values, p):
    # Nearest rank, from nanoseconds to microseconds.
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[math.ceil(len(ordered) * p / 100) - 1] / 1000, 1)


def stats(samples, expected):
    if not samples or len(samples) != expected:
        raise ValueError(f"sample count {len(samples)} != {expected}")
    counts = Counter(outcome for outcome, _, _ in samples)
    ok = [rtt for outcome, _, rtt in samples if outcome == "ok"]
    rejects = [rtt for outcome, _, rtt in samples if outcome in ("global", "group")]
    scheduled = [lag + rtt for outcome, lag, rtt in samples if outcome == "ok"]
    lags = [lag for _, lag, _ in samples]
    return {
        "requests": len(samples), "ok": counts["ok"], "global": counts["global"],
        "group": counts["group"], "worker_timeout": counts["worker_timeout"],
        "ok_us": [quantile(ok, p) for p in (50, 95, 99)],
        "rejected_p99_us": quantile(rejects, 99),
        "scheduled_ok_p99_us": quantile(scheduled, 99),
        "send_lag_p99_us": quantile(lags, 99), "send_lag_max_us": quantile(lags, 100),
    }


def snapshot(pid):
    proc = Path("/proc") / str(pid)
    # Fields 14 and 15, counting from field 3 after the parenthesized name.
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    pages = int((proc / "statm").read_text().split()[1])
    return time.monotonic_ns(), ticks, pages * os.sysconf("SC_PAGE_SIZE") // 1024


def measure(pool, proc, port, rates, burst, seconds, seed):
    start = time.monotonic_ns() + NS + 250_000_000
    jobs = [(role, index, rate, role == "slow" and burst, port, start, seconds, seed)
            for role, rate in rates.items() if rate for index in range(LANES[role])]
    responses = pool.starmap_async(lane, jobs, chunksize=1)
    wait_until(start)
    before, ticks, initial = snapshot(proc.pid)
    peak = initial
    finish = start + seconds * NS
    while True:
        wait_until(min(finish, time.monotonic_ns() + 50_000_000))
        after, used, rss = snapshot(proc.pid)
        peak = max(peak, rss)
        if after >= finish:
            break
    rows = responses.get(timeout=8)
    elapsed = (after - before) / NS
    cpu = (used - ticks) / os.sysconf("SC_CLK_TCK")
    roles = {}
    for role, rate in rates.items():
        if rate:
            samples = [s for name, batch in rows if role == name for s in batch]
            roles[role] = stats(samples, seconds * rate)
    return {"roles": roles, "cpu_cores": round(cpu / elapsed, 4),
            "window_ms": round(elapsed * 1000, 2), "rss_kib": [initial, peak, rss]}
