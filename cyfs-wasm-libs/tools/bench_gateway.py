"""Replay one HTTP path with zero, one or two packaged Wasm calls (Linux)."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import platform
from statistics import median
import sys
import tempfile

from manifest import digest, load, require
from package import HOST, ROOT, DIST, read_package

sys.path.insert(0, str(HOST / "benches/gateway_mix"))
from gateway import probe
from traffic import LANES, measure
from verify_metrics import monitored_gateway, verify_delta


NET = '''eq $(net.ip_classify $REQ.source_ip [
    {"cidr":"127.0.0.0/8","label":"local"},
    {"cidr":"0.0.0.0/0","label":"ipv4"},
    {"cidr":"::/0","label":"ipv6"}
]) "local"'''
ROLLOUT = 'eq $(rollout.hit "checkout-v2" $REQ.host 6000) true'
MODES = {"dsl": [], "net": [NET], "rollout": [ROLLOUT], "both": [NET, ROLLOUT]}

# The shared fixture also probes /api/items and /score on a new connection
# before and after each measurement. Exercise every binding and both outcomes.
PROBES = """
if eq $REQ.path "/api/items" then
    eq $(net.ip_valid $REQ.source_ip) true || return "error 422 valid";
    eq $(net.ip_normalize "::ffff:127.0.0.1") $REQ.source_ip || return "error 422 normalize";
    eq $(net.ip_version $REQ.source_ip) 4 || return "error 422 version";
    eq $(net.ip_is_private $REQ.source_ip) false || return "error 422 private";
    eq $(net.ip_is_loopback $REQ.source_ip) true || return "error 422 loopback";
    eq $(net.ip_in_cidr $REQ.source_ip "127.0.0.0/8") true || return "error 422 cidr";
    eq $(net.ip_in_cidrs $REQ.source_ip ["::/0","127.0.0.1/32"]) true || return "error 422 cidrs";
    match-result $(net.ip_classify $REQ.source_ip [{"cidr":"bad","label":"x"}])
    ok(value)
        return "error 422 accepted";
    err(reason)
        eq $reason "invalid_cidr" && return "redirect /ok/normal 302";
    end
end
if eq $REQ.path "/score" then
    eq $(rollout.bucket "checkout-v2" $REQ.host) 5808 || return "error 422 bucket";
    eq $(rollout.hit "checkout-v2" $REQ.host 5808) false || return "error 422 hit";
    eq $(rollout.sample "checkout-v2" $REQ.host 4012) true || return "error 422 sample";
    eq $(rollout.variant "checkout-v2" $REQ.host [{"name":"a","weight":5808},{"name":"b","weight":4192}]) "b" && return "redirect /ok/slow 302";
end
return "error 422 mismatch";
"""


def setup(cfg, modules, functions, mode):
    cfg.update(function_modules=modules, functions=functions,
               function_resource_groups={"official": {"max_inflight": 8, "max_running": 2, "weight": 1}})
    route = cfg["servers"]["routes"]["hook_point"]["main"]["blocks"]["route"]
    route["block"] = " && ".join(['eq $REQ.path "/native"', *MODES[mode], 'return "redirect /ok/native 302";']) + PROBES


def trial(pool, binary, directory, modules, functions, mode, turn, args):
    def configure(cfg):
        setup(cfg, modules, functions, mode)

    with monitored_gateway(binary, directory, "fifo", configure) as (proc, port, snapshot, _):
        before = snapshot()
        row = measure(pool, proc, port, {"native": args.rps}, False, args.seconds, turn)
        after = snapshot()
        probe(proc, port)
    result = row.pop("roles")["native"]
    require(result["ok"] == result["requests"], f"HTTP errors: {result}")
    calls = len(MODES[mode]) * args.rps * (args.seconds + 1)
    verify_delta(before, after, "official", Counter(ok=calls))
    for name in ["queue_wait", "execution"]:
        elapsed = after["totals"][name]["total_ns"] - before["totals"][name]["total_ns"]
        row[name + "_mean_us"] = round(elapsed / calls / 1000, 2) if calls else None
    row.update(result, mode=mode, turn=turn, calls_including_warmup=calls)
    return row


def load_artifacts(binary, dist, directory):
    modules, functions, sha = {}, {}, {}
    with binary.open("rb") as stream:
        sha[binary.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    for name in ["net", "rollout"]:
        version = load((ROOT / "libs" / name / "manifest.yaml").read_bytes())["version"]
        manifest, files, _ = read_package(dist / f"cyfs-{name}-{version}.zip")
        require(manifest["id"] == "cyfs." + name and manifest["version"] == version, "wrong package")
        config = load(files["example.yaml"])
        guest = directory / (name + ".wasm")
        guest.write_bytes(files[guest.name])
        sha[guest.name] = digest(files[guest.name])
        functions.update(config["functions"])
        modules[name] = dict(config["function_modules"][name], resource_group="official", file=str(guest))
    return modules, functions, sha


def run(args, directory, output):
    binary = args.gateway.resolve()
    modules, functions, sha = load_artifacts(binary, args.dist, directory)
    meta = dict(utc=datetime.now(timezone.utc).isoformat(timespec="seconds"), kernel=platform.release(),
                cpus=len(os.sched_getaffinity(0)), python=platform.python_version(), sha256=sha,
                rounds=args.rounds, seconds=args.seconds, rps=args.rps, connections=LANES["native"])
    print(json.dumps(meta), file=output, flush=True)
    samples = []
    modes = list(MODES)
    with multiprocessing.get_context("fork").Pool(LANES["native"]) as pool:
        for index in range(args.rounds):
            offset = index % len(modes)
            for mode in modes[offset:] + modes[:offset]:
                row = trial(pool, binary, directory, modules, functions, mode, index + 1, args)
                samples.append(row)
                print(json.dumps(row), file=output, flush=True)
                print(index + 1, mode, row["ok_us"], flush=True)
    for mode in modes:
        rows = [r for r in samples if r["mode"] == mode]
        print(mode, "p50/p95/p99 us", [median(r["ok_us"][i] for r in rows) for i in range(3)],
              "CPU us/req", round(median(r["cpu_cores"] for r in rows) * 1e6 / args.rps, 1),
              "peak MiB", round(median(r["rss_kib"][1] for r in rows) / 1024, 2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--dist", type=Path, default=DIST)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--seconds", type=int, default=3)
    parser.add_argument("--rps", type=int, default=1200)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if min(args.rounds, args.seconds, args.rps) < 1:
        parser.error("rounds, seconds and rps must be positive")
    with args.out.open("x") as out, tempfile.TemporaryDirectory(prefix="pc-libs-") as work:
        run(args, Path(work), out)
