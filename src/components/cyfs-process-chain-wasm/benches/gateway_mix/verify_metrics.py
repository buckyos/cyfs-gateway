"""Exercise authenticated metrics and reconcile them against actual HTTP outcomes."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection
import json
import os
import secrets
import socket
import subprocess
import tempfile
from threading import Barrier
import time

from gateway import ADDRESS, gateway, request
from run import TARGET


def burst(port):
    clients = 24
    ready = Barrier(clients, timeout=10)

    def run(_):
        with closing(HTTPConnection(ADDRESS, port, timeout=5)) as conn:
            conn.connect()
            ready.wait()
            return Counter(request(conn, "slow", require_codes=True) for _ in range(12))

    with ThreadPoolExecutor(max_workers=clients) as pool:
        return sum(pool.map(run, range(clients)), Counter())


def verify_delta(before, after, group, expected):
    if before["runtime_id"] != after["runtime_id"]:
        raise RuntimeError("runtime changed during sampling")
    for name in ("totals", group):
        a = before["totals"] if name == "totals" else before["groups"][name]
        b = after["totals"] if name == "totals" else after["groups"][name]
        observed = Counter(ok=b["successes"] - a["successes"])
        for field in ("rejections", "failures"):
            observed.update({k: value - a[field][k] for k, value in b[field].items()})
        if (observed != expected or b["calls"] - a["calls"] != expected.total()
                or b["inflight"] or b["queued"] or b["running"]):
            raise RuntimeError(f"{name}: {observed} vs {expected}, final counters={b}")
        admitted = expected.total() - expected["global_concurrency"] - expected["group_inflight"]
        dropped = b["dropped_before_start"] - a["dropped_before_start"]
        if dropped > expected["worker_timeout"]:
            raise RuntimeError(f"{name}: unexpected drops {dropped}")
        for field, count in (("queue_wait", admitted), ("execution", admitted - dropped)):
            timer = b[field]
            if (timer["count"] - a[field]["count"] != count
                    or len(timer["buckets"]) != len(after["bucket_upper_us"])
                    or sorted(timer["buckets"]) != timer["buckets"]
                    or timer["buckets"][-1] > timer["count"]
                    or (count and timer["total_ns"] <= a[field]["total_ns"])):
                raise RuntimeError(f"{name}: invalid {field} distribution {timer}")


def add_failure_routes(cfg):
    # Reuse the slow plugin with independent limits. The isolated group has
    # one running slot, so a burst can time out before or during execution.
    route = cfg["servers"]["routes"]["hook_point"]["main"]["blocks"]["route"]
    for name, limits in (("starved", {"fuel": 1}),
                         ("deadline", {"fuel": 20_000_000, "worker_timeout_ms": 1})):
        cfg["function_modules"][name] = dict(cfg["function_modules"]["slow"], limits=limits)
        cfg["functions"][name] = {"module": name, "export": "score"}
        route["block"] = (
            f'eq $REQ.path "/{name}" && call {name} $REQ.path && return "redirect /done 302";\n'
            + route["block"]
        )


def verify_failures(port, snapshot, before):
    def probe(path):
        with closing(HTTPConnection(ADDRESS, port, timeout=5)) as conn:
            conn.request("GET", path, headers={"Host": "shop.example.org"})
            response = conn.getresponse()
            body = response.read()
            if path == "/deadline" and response.status == 302 and response.getheader("Location") == "/done":
                return "ok"
            status, key = (500, "fuel_exhausted") if path == "/starved" else (504, "worker_timeout")
            if (response.status != status or response.getheader("X-Cyfs-Function-Error") != key
                    or response.getheader("Cache-Control") != "no-store"
                    or json.loads(body) != {"error": key}):
                raise RuntimeError(f"{path} returned {response.status}, {body[:200]!r}")
            return key

    outcomes = Counter([probe("/starved")])
    ready = Barrier(4, timeout=5)

    def deadline(_):
        ready.wait()
        return probe("/deadline")

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes.update(pool.map(deadline, range(4)))
    timeouts = outcomes["worker_timeout"]
    if not timeouts:
        raise RuntimeError("scoring burst did not reach the 1 ms worker timeout")
    # A 504 may precede the task releasing its running slot.
    end = time.monotonic() + 5
    while True:
        after = snapshot()
        if not after["totals"]["inflight"]:
            break
        if time.monotonic() >= end:
            raise RuntimeError("timed-out worker did not release capacity")
        time.sleep(0.01)
    verify_delta(before, after, "slow", outcomes)
    print(f"isolated: 1 fuel_exhausted, {timeouts} worker_timeout, control counters match")


@contextmanager
def monitored_gateway(binary, guests, mode, customize=None):
    """Start an isolated gateway with authenticated metrics for an HTTP experiment."""
    password = secrets.token_hex(16)
    with socket.socket() as sock:
        sock.bind((ADDRESS, 0))
        control = sock.getsockname()[1]

    def configure(cfg):
        cfg.update(user_name="tester", password=password)
        cfg["stacks"]["__control_server__"]["bind"] = f"{ADDRESS}:{control}"
        if customize is not None:
            customize(cfg)

    with gateway(binary, guests, mode, configure=configure) as (server, port), tempfile.TemporaryDirectory() as tmp:
        # Separate client root. Never read the server's local management keys.
        env = dict(os.environ, BUCKYOS_ROOT=tmp, HOME=tmp, TMPDIR=tmp, BUCKY_LOG="off")

        def cli(*args, check=True):
            proc = subprocess.run([binary, *args, "--server", f"http://{ADDRESS}:{control}"],
                                  env=env, cwd=tmp, capture_output=True, text=True, timeout=10)
            if check and proc.returncode:
                details = (proc.stderr or proc.stdout).replace(password, "[redacted]")
                raise RuntimeError(f"{args[0]} exited {proc.returncode}: {details}")
            return proc

        if cli("function-metrics", check=False).returncode == 0:
            raise RuntimeError("metrics must require authentication")
        cli("login", "-u", "tester", "-p", password)

        def snapshot():
            result = json.loads(cli("function-metrics").stdout)
            if result["version"] != 1 or result["wasm"] is None:
                raise RuntimeError("missing Wasm metrics or unsupported snapshot version")
            return result["wasm"]

        yield server, port, snapshot, cli


def verify(mode):
    binary = (TARGET / "release/cyfs_gateway").resolve()
    guests = (TARGET / "guest/wasm32-unknown-unknown/release/examples").resolve()
    customize = add_failure_routes if mode == "isolated" else None
    with monitored_gateway(binary, guests, mode, customize) as (_, port, snapshot, cli):
        before = snapshot()
        counts = burst(port)
        after = snapshot()
        group = "default" if mode == "fifo" else "slow"
        key = "global_concurrency" if mode == "fifo" else "group_inflight"
        rejected = counts["global" if mode == "fifo" else "group"]
        if not rejected or not counts["ok"] or counts.total() != counts["ok"] + rejected:
            raise RuntimeError(f"need both success and rejection, got {counts}")
        verify_delta(before, after, group, Counter({"ok": counts["ok"], key: rejected}))
        print(f"{mode}: {counts['ok']} completed, {rejected} {key}, control counters match")
        if mode == "isolated":
            verify_failures(port, snapshot, after)
            cli("reload")
            fresh = snapshot()
            if fresh["runtime_id"] == after["runtime_id"] or fresh["totals"]["calls"]:
                raise RuntimeError("reload did not switch to a new collector")
            with closing(HTTPConnection(ADDRESS, port, timeout=5)) as conn:
                if request(conn, "normal") != "ok":
                    raise RuntimeError("normal request failed after reload")
            verify_delta(fresh, snapshot(), "normal", Counter(ok=1))
            print("reload: fresh counters, new request recorded")


if __name__ == "__main__":
    for policy in ["fifo", "isolated"]:
        verify(policy)
