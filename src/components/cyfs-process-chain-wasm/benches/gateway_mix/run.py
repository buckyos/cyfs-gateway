#!/usr/bin/env python3
"""Run a local, fixed-rate HTTP matrix. See README.md for the build commands."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import platform
import random
import subprocess
import sys

from gateway import MODES, gateway, probe
from traffic import LANES, measure

HERE = Path(__file__).resolve().parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", HERE.parents[3] / "target"))
CASES = {
    "baseline": ("fifo", "isolated"),
    "steady": ("fifo", "isolated"),
    "burst": tuple(MODES),
    "overload": tuple(MODES),
}


def metadata(args, binary, guests):
    def digest(path):
        with path.open("rb") as fh:
            return hashlib.file_digest(fh, "sha256").hexdigest()

    git = subprocess.run(["git", "rev-parse", "HEAD"], cwd=HERE, capture_output=True, text=True)
    cpus = sorted(os.sched_getaffinity(0))
    if args.split_cpus and len(cpus) < 4:
        raise ValueError("--split-cpus needs at least four available CPUs")
    return {
        "schema": 1, "utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "checkout": git.stdout.strip(), "kernel": platform.release(),
        "cpus": len(cpus), "python": platform.python_version(),
        "client_cpus": cpus[:len(cpus) // 2] if args.split_cpus else cpus,
        "gateway_cpus": cpus[len(cpus) // 2:] if args.split_cpus else cpus,
        "sha256": {p.name: digest(p) for p in (binary, guests / "routing.wasm", guests / "scoring.wasm")},
        "rounds": args.rounds, "seconds": args.seconds, "overload_rps": args.overload_rps,
        "lanes": LANES, "cases": {"overload": CASES["overload"]} if args.overload_only else CASES,
    }


def matrix(rounds, overload, cases=CASES):
    for turn in range(rounds):
        scenarios = list(cases)
        random.Random(turn).shuffle(scenarios)
        for scenario in scenarios:
            slow = {"baseline": 0, "steady": 160, "burst": 160, "overload": overload}[scenario]
            modes = cases[scenario]
            # Rotate who runs first. Within a round all modes replay the same slots.
            shift = turn % len(modes)
            for mode in modes[shift:] + modes[:shift]:
                yield turn + 1, scenario, mode, dict(native=400, normal=400, slow=slow)


@contextmanager
def clients(meta):
    # Fork the connection owners before any server is started. The gateway
    # inherits the launching thread's affinity, including for all new workers.
    original = os.sched_getaffinity(0)
    split = meta["client_cpus"] != meta["gateway_cpus"]
    try:
        if split:
            os.sched_setaffinity(0, meta["client_cpus"])
        with multiprocessing.get_context("fork").Pool(sum(LANES.values())) as pool:
            if split:
                os.sched_setaffinity(0, meta["gateway_cpus"])
            yield pool
    finally:
        if split:
            os.sched_setaffinity(0, original)


def experiment(args, output):
    binary = args.gateway.resolve()
    guests = args.guests.resolve()
    meta = metadata(args, binary, guests)
    print(json.dumps(meta), file=output, flush=True)
    with clients(meta) as pool:
        for turn, scenario, mode, rates in matrix(args.rounds, args.overload_rps, meta["cases"]):
            with gateway(binary, guests, mode) as (proc, port):
                row = measure(pool, proc, port, rates, scenario == "burst", args.seconds, turn)
                # A later request on a new connection must still work on every path.
                probe(proc, port)
            row.update(round=turn, scenario=scenario, mode=mode, rps=rates)
            print(json.dumps(row), file=output, flush=True)
            normal = row["roles"]["normal"]
            print(f"{turn:2} {scenario:8} {mode:8} normal {normal['ok']}/{normal['requests']} "
                  f"p99 {normal['ok_us'][2]} us, CPU {row['cpu_cores']} cores", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, default=TARGET / "release/cyfs_gateway")
    parser.add_argument("--guests", type=Path,
                        default=TARGET / "guest/wasm32-unknown-unknown/release/examples")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--overload-rps", type=int, default=1600)
    parser.add_argument("--overload-only", action="store_true")
    parser.add_argument("--split-cpus", action="store_true", help="separate client and server CPU sets")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("requires Linux /proc")
    if min(args.rounds, args.seconds, args.overload_rps) <= 0:
        parser.error("rounds, seconds and overload-rps must be positive")
    with args.out.open("x") as output:
        experiment(args, output)


if __name__ == "__main__":
    main()
