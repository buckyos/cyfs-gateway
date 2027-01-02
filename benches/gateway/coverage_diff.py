#!/usr/bin/env python3
"""Intersect an LLVM LCOV trace with changed production Rust lines in a git revision."""
import argparse
from collections import defaultdict
import csv
from functools import cache
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True)


def changed_lines(diff):
    result = defaultdict(set)
    name = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            name = line[6:]
            path = Path(name)
            if ("src" not in path.parts[2:] or {"tests", "test", "benches"} & set(path.parts)
                    or path.name.endswith("_tests.rs")):
                name = None
        elif name and (match := re.match(r"@@ -[\d,]+ \+(\d+)(?:,(\d+))? @@", line)):
            start, count = map(int, (match[1], match[2] or 1))
            result[name].update(range(start, start + count))
    return result


@cache
def module_source(head, file):
    result = subprocess.run(["git", "show", head + ":" + str(file)], cwd=ROOT,
                            capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else ""


def test_module(head, name):
    # Out-of-line examples can also be gated by #[cfg(test)] in their parent.
    p = Path(name)
    if p.stem in ("mod", "lib", "main"):
        return False
    parent = p.parent
    for src in (parent / "mod.rs", parent.with_suffix(".rs"), parent / "lib.rs"):
        if re.search(r"(?m)^#\[cfg\(test\)\]\s+(?:pub )?mod " + re.escape(p.stem) + ";",
                     module_source(head, src)):
            return True
    return False


def test_lines(source):
    # Current workspace convention: top-level #[cfg(test)] mod ... { ... }.
    # Match the unindented, rustfmt-formatted module end, not the rest of the file.
    lines = source.splitlines()
    for i, line in enumerate(lines):
        if line != "#[cfg(test)]":
            continue
        j = i + 1
        while j < len(lines) and lines[j].startswith("#["):
            j += 1
        if j < len(lines) and re.match(r"(pub )?mod \w+ \{", lines[j]):
            end = lines.index("}", j + 1)
            yield from range(i + 1, end + 2)


def hits(trace, root):
    result = defaultdict(dict)
    name = None
    for line in trace:
        if line.startswith("SF:"):
            path = Path(line[3:].rstrip())
            full = path if path.is_absolute() else root / path
            name = str(full.relative_to(root)) if full.is_relative_to(root) else None
        elif name and line.startswith("DA:"):
            n, count = map(int, line[3:].split(",")[:2])
            result[name][n] = max(count, result[name].get(n, 0))
        elif line.startswith("end_of_record"):
            name = None
    return result


def report(base, head, trace, source, output):
    diff = git("diff", "-U0", "--no-color", "--diff-filter=AMR", base, head, "--", "src/**/*.rs")
    changed = changed_lines(diff)
    with trace.open() as f:
        counters = hits(f, source.resolve())
    covered = tracked = unmeasured = 0
    with output.open("w") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["path", "added", "measured", "covered", "missed_lines"])
        for name in sorted(changed):
            if test_module(head, name):
                continue
            code = git("show", head + ":" + name)
            lines = changed[name] - set(test_lines(code))
            if not lines:
                continue
            measured = lines & counters[name].keys()
            missed = sorted(n for n in measured if not counters[name][n])
            writer.writerow([name, len(lines), len(measured), len(measured)-len(missed),
                             " ".join(map(str, missed))])
            tracked += len(measured)
            covered += len(measured)-len(missed)
            unmeasured += not measured
    if not tracked:
        raise ValueError("no matching counters, verify the repository root used when compiling")
    print(f"{covered}/{tracked} changed instrumented lines ({100*covered/tracked:.2f}%), "
          f"{unmeasured} files with no counters on changed lines")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--lcov", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=ROOT, help="checkout root used for the coverage build")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report(args.base, args.head, args.lcov, args.source, args.output)
