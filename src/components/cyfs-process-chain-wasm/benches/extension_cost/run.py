"""Run the Linux comparison. Use --ref for an optional local DSL/JS checkout."""
import argparse
import datetime
import json
import os
from pathlib import Path
import platform
import random
import subprocess
import sys
import time
import tomllib

sys.dont_write_bytecode = True
import build


CASES = ["short", "rules", "long"]
SEED = 20261226


def versions():
    selected = {"tokio", "boa_engine", "wasmi", "rmp", "rmp-serde"}
    packages = {}
    for root in (build.SRC, build.CRATE / "sdk"):
        for pkg in tomllib.loads((root / "Cargo.lock").read_text())["package"]:
            if pkg["name"] in selected:
                packages[pkg["name"]] = pkg["version"]
    return packages


def invoke(exe, *args):
    return json.loads(subprocess.check_output([str(exe), *map(str, args)], timeout=180))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--ref", help="trusted local git revision for the optional control")
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--count", type=int, default=16384)
    p.add_argument("--micro", type=int, default=4096)
    p.add_argument("--stress", type=int, default=65536)
    opts = p.parse_args()
    if sys.platform != "linux" or opts.count < 32 or opts.count % 32 or opts.stress < 1024 or opts.stress % 32 or min(opts.rounds, opts.micro) < 1:
        p.error("Linux required. Supply positive counts with --count and --stress multiples of 32, stress >= 1024")
    if opts.out.exists():
        p.error("choose a new output path")
    guests = {"default": build.guest(), "small": build.guest(small=True)}
    exe = build.primary()
    ref_id, reference = build.baseline(opts.ref) if opts.ref else (None, None)
    targets = [("current", exe, "dsl"), ("current", exe, "js")]
    if reference:
        targets += [("ref", reference, name) for name in ("dsl", "js")]
    for kind in guests:
        targets += [(kind, exe, name) for name in ("wasm-inline", "wasm-worker")]
    matrix = [(kind, binary, backend, case, lanes) for kind, binary, backend in targets
              for case in CASES for lanes in (1, 4)]
    rng = random.Random(SEED)
    meta = {
        "type": "environment",
        "utc": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "head": build.git("rev-parse", "HEAD").decode().strip(),
        "dirty": bool(build.git("status", "--porcelain").strip()),
        "ref": ref_id, "kernel": platform.release(), "arch": platform.machine(),
        "cpu": next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                     if s.startswith("model name")), platform.machine()),
        "affinity": sorted(os.sched_getaffinity(0)),
        "rustc": subprocess.check_output(["rustc", "-V"], text=True).strip(),
        "packages": versions(), "guest_bytes": {k: v.stat().st_size for k, v in guests.items()},
        "rounds": opts.rounds, "count": opts.count, "micro": opts.micro, "stress": opts.stress,
        "seed": SEED, "warmup_per_lane": 256
    }
    with opts.out.open("x") as stream:
        def record(row):
            print(json.dumps(row, separators=(",", ":")), file=stream, flush=True)
        record(meta)
        start = time.monotonic()
        for i in range(opts.rounds):
            rng.shuffle(matrix)
            for kind, binary, backend, case, lanes in matrix:
                guest = guests.get(kind, guests["default"])
                result = invoke(binary, "chain", backend, case, lanes, opts.count, guest)
                record(dict(type="chain", round=i+1, variant=kind, **result))
            for kind, guest in guests.items():
                for case in CASES:
                    result = invoke(exe, "phases", case, opts.micro, guest)
                    record(dict(type="phases", round=i+1, variant=kind, **result))
            print(f"Round {i+1}/{opts.rounds} finished after {time.monotonic()-start:.1f}s", flush=True)
        for i in range(opts.rounds):
            for kind in (["default", "small"] if i % 2 == 0 else ["small", "default"]):
                result = invoke(exe, "stress", guests[kind], opts.stress)
                record(dict(type="stress", round=i+1, variant=kind, **result))
            print(f"Stress {i+1}/{opts.rounds} completed", flush=True)


if __name__ == "__main__":
    main()
