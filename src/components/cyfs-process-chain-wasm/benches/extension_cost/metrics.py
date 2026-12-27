"""Paired Linux benchmark for Wasm recording and standalone collector reads."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import shutil
from statistics import median, quantiles
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import build
from run import versions


MODES = ("wasm-inline", "wasm-worker", "wasm-dedicated-2", "wasm-grouped")
READS = (1, 8, 64)
RECORDS = ("inline", "worker", "reject")
SEED = 20261227


def matrix():
    return ([("chain", mode, lanes) for mode in MODES for lanes in (1, 4)]
            + [("direct", mode, 1) for mode in MODES]
            + [("reject", mode, 1) for mode in ("wasm-worker", "wasm-grouped")]
            + [("record", mode, 1) for mode in RECORDS])


def calls(kind, count):
    return count * {"reject": 8, "record": 32}.get(kind, 1)


def binaries(tmp):
    # Cargo rebuilds the same package in the same disposable workspace.
    # No production feature, runtime branch or worktree edits for the control.
    manifest = (build.SRC / "Cargo.toml").read_text()
    members = ["components/cyfs-process-chain", "components/cyfs-process-chain-wasm"]
    manifest, edits = re.subn(r"(?ms)^members\s*=\s*\[.*?\]",
                              "members = " + json.dumps(members), manifest, count=1)
    if edits != 1:
        raise RuntimeError("cannot isolate Cargo workspace")
    (tmp / "Cargo.toml").write_text(manifest)
    # Fresh checkouts do not track Cargo.lock. Cargo will resolve one in tmp.
    lock = build.SRC / "Cargo.lock"
    if lock.exists():
        shutil.copyfile(lock, tmp / "Cargo.lock")
    shutil.copytree(build.SRC / members[0], tmp / members[0],
                    ignore=shutil.ignore_patterns("target", ".git"))
    crate = tmp / members[1]
    for name in ("src", "tests", "benches/extension_cost"):
        shutil.copytree(build.CRATE / name, crate / name)
    shutil.copyfile(build.CRATE / "Cargo.toml", crate / "Cargo.toml")

    source = crate / "src/metrics.rs"
    text = source.read_text()
    start = text.index("    pub(super) fn begin(&self)")
    end = text.index("pub struct WasmMetrics {", start)
    noop = (build.HERE / "no_record.rs").read_text()
    variants = {}
    for variant in ("on", "off"):
        # copytree preserves mtimes. A subsequent run can otherwise reuse the
        # previous control binary for "on". Never share artifacts with production.
        source.write_text(text if variant == "on" else text[:start] + "}\n" + noop + "\n" + text[end:])
        binary = build.cargo(tmp, "-p", crate.name, "--bench", "extension_cost",
                             "--features", "bench-internals", target=build.TARGET / "metrics-runner")
        variants[variant] = Path(shutil.copy2(binary, tmp / variant))
    return variants


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sample(exe, mode, *args):
    env = dict(os.environ, CYFS_BENCH_RECORD=mode)
    return json.loads(subprocess.check_output([exe, *map(str, args)], timeout=120, env=env))


def run(opts, stream, tmp):
    guest = build.guest(small=True)
    runners = binaries(tmp)
    meta = dict(type="environment", schema=1, seed=SEED,
                utc=datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
                checkout=build.git("rev-parse", "HEAD").decode().strip(),
                dirty=bool(build.git("status", "--porcelain").strip()),
                kernel=platform.release(), cpus=sorted(os.sched_getaffinity(0)),
                cpu=next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo")
                          .read_text().splitlines() if line.startswith("model name")), platform.machine()),
                rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                packages=versions(tmp), count=opts.count, rounds=opts.rounds, reads=opts.reads,
                sha256={k: digest(p) for k, p in dict(runners, guest=guest).items()})
    if meta["sha256"]["on"] == meta["sha256"]["off"]:
        raise RuntimeError("on/off runners are identical")

    def record(row):
        print(json.dumps(row, separators=(",", ":")), file=stream, flush=True)

    record(meta)
    rng = random.Random(SEED)
    cases = matrix()
    for turn in range(1, opts.rounds + 1):
        rng.shuffle(cases)
        for kind, backend, lanes in cases:
            n = calls(kind, opts.count)
            args = (("chain", backend, "short", lanes, n, guest) if kind == "chain"
                    else ("observe", kind, backend, n, guest))
            row = dict(type=kind, backend=backend, lanes=lanes, round=turn)
            for mode in (("off", "on") if turn % 2 else ("on", "off")):
                data = sample(runners[mode], mode, *args)
                row[mode] = dict(**data["hot"], anon_kib=data["after"]["anon_kib"])
            record(row)
        for groups in READS:
            row = sample(runners["on"], "on", "observe", "read", groups, opts.reads)
            record(dict(type="read", groups=groups, round=turn, **row))
        print(f"finished round {turn}/{opts.rounds}", flush=True)


def summarize(path):
    with path.open() as stream:
        meta = json.loads(next(stream))
        rows = [json.loads(line) for line in stream]
    if meta["type"] != "environment" or meta["schema"] != 1 or meta["rounds"] < 1:
        raise ValueError("invalid metadata")
    if meta["sha256"]["on"] == meta["sha256"]["off"]:
        raise ValueError("on/off runners are identical")
    index = {}
    for row in rows:
        key = (("read", row["groups"]) if row["type"] == "read"
               else (row["type"], row["backend"], row["lanes"]))
        group = index.setdefault(key, {})
        turn = row["round"]
        if turn in group or not 1 <= turn <= meta["rounds"]:
            raise ValueError(f"invalid round for {key}")
        group[turn] = row
        if key[0] == "read":
            if any(row[k]["count"] != meta["reads"] for k in ("snapshot", "json")):
                raise ValueError("incorrect snapshot count")
        else:
            n = calls(key[0], meta["count"])
            if any(row[k]["count"] != n for k in ("on", "off")):
                raise ValueError("incorrect call count")
    if set(index) != set(matrix() + [("read", i) for i in READS]) or any(
            len(batch) != meta["rounds"] for batch in index.values()):
        raise ValueError("incomplete or unknown case matrix")

    print("probe backend lanes | CPU off/on us, paired delta ns [Q1 Q3] | CPU % | P50 off/on P99 off/on us | ops/s % | anon KiB delta")
    for key in matrix():
        batch = index[key].values()

        def relative(field):
            return median(100 * (row["on"][field] / row["off"][field] - 1) for row in batch)

        cpu = [median(row[mode]["cpu_us"] for row in batch) for mode in ("off", "on")]
        delta = [1000 * (row["on"]["cpu_us"] - row["off"]["cpu_us"]) for row in batch]
        q1, _, q3 = quantiles(delta, n=4, method="inclusive") if len(delta) > 1 else delta * 3
        print(*key, "|", *(f"{v:.4f}" for v in cpu), f"{median(delta):+.1f} [{q1:.1f} {q3:.1f}]", end="")
        if key[0] == "record":
            print()
            continue
        times = [median(row[mode]["latency"][k] for row in batch)
                 for k in ("p50_us", "p99_us") for mode in ("off", "on")]
        mem = median(row["on"]["anon_kib"] - row["off"]["anon_kib"] for row in batch)
        print(f" | {relative('cpu_us'):+.2f} |", *(f"{v:.3f}" for v in times),
              f"| {relative('ops_s'):+.2f} | {mem:+.0f}")

    print("groups, counter bytes/group, JSON bytes | snapshot CPU/P99 us | snapshot+JSON CPU/P99 us")
    for n in READS:
        batch = index[("read", n)].values()
        print(n, *(median(r[k] for r in batch) for k in ("counter_bytes", "bytes")),
              *(f"| {median(r[k]['cpu_us'] for r in batch):.3f} "
                f"{median(r[k]['latency']['p99_us'] for r in batch):.3f}" for k in ("snapshot", "json")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--out", type=Path)
    action.add_argument("--summarize", type=Path)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--count", type=int, default=16384)
    parser.add_argument("--reads", type=int, default=512)
    options = parser.parse_args()
    if options.out:
        if (sys.platform != "linux" or options.count % 32 or options.count < 32
                or min(options.reads, options.rounds) < 1):
            parser.error("Linux, positive counts and a multiple of 32 for --count required")
        with tempfile.TemporaryDirectory(prefix="cyfs-record-") as tmp, options.out.open("x") as out:
            run(options, out, Path(tmp))
    summarize(options.out or options.summarize)
