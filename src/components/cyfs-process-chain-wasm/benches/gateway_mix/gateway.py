"""Isolated, loopback-only fixture using the real cyfs_gateway binary."""
from contextlib import contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


ADDRESS = "127.0.0.1"
PATHS = {"native": "/native", "normal": "/api/items", "slow": "/score"}
# Same global admission, threads, compiled guests and chain in every case.
# Values are (slow max_running, normal weight). Both groups can queue 4 calls.
MODES = {"fifo": None, "quota": (2, 1), "weighted": (2, 4), "isolated": (1, 4)}


def score(path):
    value = len(path)
    for step in range(500_000):
        value = (value * 33 + (step ^ (value >> 16))) & 0xffffffff
    return str(value)


def hook(script):
    return {"main": {"priority": 1, "blocks": {
        "route": {"priority": 1, "block": script}
    }}}


def config(port, guests, mode):
    # A distinct Location proves the right rule succeeded. No upstream I/O.
    script = """
        eq $REQ.path "/native" && return "redirect /ok/native 302";
        eq $REQ.path "/api/items" && eq $(pick $REQ.host $REQ.path) "api" && return "redirect /ok/normal 302";
        eq $REQ.path "/score" && eq $(evaluate $REQ.path) "SCORE" && return "redirect /ok/slow 302";
        return "error 422 mismatch";
    """.replace("SCORE", score(PATHS["slow"]))
    modules = {
        name: {"type": "wasm", "abi": "pc-v1", "file": str(guests / filename)}
        for name, filename in (("normal", "routing.wasm"), ("slow", "scoring.wasm"))
    }
    modules["slow"]["limits"] = {"fuel": 20_000_000}
    cfg = {
        "stacks": {
            "__control_server__": {"bind": f"{ADDRESS}:0"},
            "ingress": {"bind": f"{ADDRESS}:{port}", "protocol": "tcp",
                        "hook_point": hook("call-server routes;")},
        },
        "servers": {"routes": {"type": "http", "hook_point": hook(script)}},
        "function_concurrency": 8, "function_worker_threads": 2,
        "function_modules": modules,
        "functions": {
            "pick": {"module": "normal", "export": "choose_pool"},
            "evaluate": {"module": "slow", "export": "score"},
        },
    }
    if MODES[mode]:
        running, weight = MODES[mode]
        cfg["function_resource_groups"] = {
            "normal": {"max_inflight": 4, "max_running": 2, "weight": weight},
            "slow": {"max_inflight": 4, "max_running": running, "weight": 1},
        }
        for name, module in modules.items():
            module["resource_group"] = name
    return cfg


def classify(role, status, location, body, code=None):
    if status == 302 and location == f"/ok/{role}":
        return "ok"
    # Require the expected status AND stable host code. Never treat an
    # arbitrary upstream 429/503, guest message or closed socket as a rejection.
    if code is not None:
        if json.loads(body) != {"error": code}:
            raise RuntimeError("inconsistent gateway function error payload")
        result = {
            (503, "global_concurrency"): "global",
            (429, "group_inflight"): "group",
            (504, "worker_timeout"): "worker_timeout",
        }.get((status, code))
        if result is None:
            raise RuntimeError(f"unexpected function failure {status} {code}")
        return result
    # Compatibility with the pre-classification gateway used for samples.jsonl.
    if status == 500:
        if b"Wasm concurrency limit reached" in body:
            return "global"
        if f"Wasm resource group '{role}' max_inflight reached".encode() in body:
            return "group"
        if b"Wasm worker timed out" in body:
            return "worker_timeout"
    raise RuntimeError(f"unexpected {role} HTTP {status}, location={location}, body={body[:400]!r}")


def request(conn, role, *, require_codes=False):
    conn.request("GET", PATHS[role], headers={"Host": "shop.example.org"})
    response = conn.getresponse()
    body = response.read()
    code = response.getheader("X-Cyfs-Function-Error")
    if require_codes and response.status != 302:
        if not code or response.getheader("Cache-Control") != "no-store":
            raise RuntimeError(f"missing function error headers for {response.status}")
    return classify(role, response.status, response.getheader("Location"), body, code)


def probe(proc, port):
    deadline = time.monotonic() + 15
    while proc.poll() is None and time.monotonic() < deadline:
        conn = HTTPConnection(ADDRESS, port, timeout=3)
        try:
            for role in PATHS:
                if request(conn, role) != "ok":
                    raise RuntimeError(f"failed {role} probe")
            return
        except ConnectionRefusedError:
            time.sleep(0.025)
        finally:
            conn.close()
    raise RuntimeError(f"gateway failed to start, exit={proc.poll()}")


@contextmanager
def gateway(binary, guests, mode, *, configure=None):
    with tempfile.TemporaryDirectory(prefix="cyfs-mix-") as tmp:
        with socket.socket() as sock:
            sock.bind((ADDRESS, 0))
            port = sock.getsockname()[1]
        path = Path(tmp) / "gateway.json"
        cfg = config(port, guests, mode)
        if configure is not None:
            configure(cfg)
        path.write_text(json.dumps(cfg))
        env = dict(os.environ, BUCKYOS_ROOT=tmp, HOME=tmp, TMPDIR=tmp,
                   BUCKY_LOG="off", TOKIO_WORKER_THREADS="4")
        with tempfile.TemporaryFile() as log:
            proc = subprocess.Popen([binary, "--config_file", path], cwd=tmp, env=env,
                                    stdout=log, stderr=subprocess.STDOUT)
            try:
                probe(proc, port)
                yield proc, port
            except Exception:
                log.seek(0)
                print(log.read()[-2000:].decode(errors="replace"))
                raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
