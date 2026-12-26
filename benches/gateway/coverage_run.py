#!/usr/bin/env python3
"""Run the test executables from a trusted local Cargo build, exporting LCOV per executable."""
import argparse
import json
import os
from pathlib import Path
import subprocess


def targets(artifacts):
    result = {}
    with artifacts.open() as lines:
        for record in map(json.loads, lines):
            if not record.get("executable") or not record["profile"]["test"]:
                continue
            target = record["target"]
            name = target["name"] + "-" + target["kind"][0]
            if name in result or not name or Path(name).name != name:
                raise ValueError(f"ambiguous test target {name}")
            result[name] = record
    if not result:
        raise ValueError("no test binaries, build with --tests --no-run --message-format=json")
    return result


def export(record, folder, tools, out):
    raw = list(folder.glob("*.profraw"))
    if not raw:
        raise ValueError(f"missing profile for {folder.name}")
    profile = folder / "one.profdata"
    subprocess.run([tools / "llvm-profdata", "merge", "-sparse", *raw, "-o", profile], check=True)
    # Export before combining. The interpreter library and binary instantiate
    # many functions with the same names and different instrumentation.
    result = subprocess.run([
        tools / "llvm-cov", "export", record["executable"], "-instr-profile=" + str(profile),
        "-format=lcov", "-skip-functions", "-ignore-filename-regex=(/\\.cargo/|/rustc/|/rustlib/)",
    ], check=True, stdout=out, stderr=subprocess.PIPE, text=True)
    if result.stderr:
        raise RuntimeError(f"{folder.name}: {result.stderr}")


def collect(args):
    tests = targets(args.artifacts)
    selected = args.only or sorted(tests)
    if not set(selected) <= tests.keys() or len(selected) != len(set(selected)):
        raise ValueError(f"unknown or repeated target, available: {sorted(tests)}")
    root = args.out.resolve()
    root.mkdir(parents=True)
    with (root / "working.lcov").open("wb") as out:
        for name in selected:
            record = tests[name]
            folder = root / name
            folder.mkdir()
            env = dict(os.environ, LLVM_PROFILE_FILE=str(folder / "%m.profraw"))
            print(name, flush=True)
            with (folder / "test.log").open("wb") as log:
                subprocess.run([record["executable"], "--test-threads=1"], env=env,
                               cwd=Path(record["manifest_path"]).parent, check=True,
                               stdout=log, stderr=subprocess.STDOUT)
            export(record, folder, args.tools.resolve(), out)
    (root / "working.lcov").rename(root / "all.lcov")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True, help="Cargo JSON from the instrumented local build")
    parser.add_argument("--tools", type=Path, required=True, help="directory with the rustc-matching LLVM tools")
    parser.add_argument("--out", type=Path, required=True, help="a new directory")
    parser.add_argument("--only", nargs="+", help="optional list of <target>-<kind>, e.g. probe_replay-test")
    collect(parser.parse_args())
