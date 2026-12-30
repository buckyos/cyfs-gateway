"""Check boundary inputs and measure the smallest passing Wasmi fuel budget per set."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from package import build_checker, read_package


def boundaries(library):
    if library == "cyfs.net":
        # Full-length IPv6 notation, the last network matches.
        ip = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:001f"
        cidrs = [f"ffff:ffff:ffff:ffff:ffff:ffff:ffff:{n:04x}/128" for n in range(32)]
        rules = [{"cidr": c, "label": "x" * 62 + f"{i:02}"} for i, c in enumerate(cidrs)]
        return [
            {"export": "ip_classify", "args": [ip, rules], "expect": {"ok": rules[-1]["label"]}},
            {"export": "ip_classify", "args": [ip, rules + rules[:1]], "expect": {"err": "too_many_networks"}},
            {"export": "ip_in_cidrs", "args": [ip, cidrs], "expect": {"ok": True}},
            {"export": "ip_in_cidrs", "args": [ip, cidrs + cidrs[:1]], "expect": {"err": "too_many_networks"}},
        ]
    if library == "cyfs.rollout":
        keys = ["x" * 128, "y" * 1024]
        variants = [{"name": "v" * 62 + f"{i:02}", "weight": 0} for i in range(32)]
        variants[-1]["weight"] = 10000
        return [
            {"export": "bucket_v1", "args": keys, "expect": {"ok": 3746}},
            {"export": "variant_v1", "args": keys + [variants], "expect": {"ok": variants[-1]["name"]}},
            {"export": "variant_v1", "args": keys + [variants + variants[:1]], "expect": {"err": "invalid_variant_count"}},
        ]
    raise ValueError(f"no boundary suite for {library}")


def measure(checker, guest, cases, limits):
    def passes(fuel):
        result = subprocess.run([checker, guest, cases, "--package-limits", json.dumps(dict(limits, fuel=fuel))],
                                text=True, capture_output=True, timeout=60)
        if result.returncode == 0:
            return True
        if ": fuel_exhausted:" in result.stderr:
            return False
        raise RuntimeError(result.stderr)

    lo, hi = 0, limits["fuel"]
    if not passes(hi):
        raise ValueError(f"{guest.name} exceeds recommended fuel")
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if passes(mid):
            hi = mid
        else:
            lo = mid
    return hi


def profile(checker, archive):
    manifest, files, _ = read_package(archive)
    with tempfile.TemporaryDirectory(prefix="pc-limits-") as tmp:
        guest = Path(tmp) / manifest["artifact"]["file"]
        guest.write_bytes(files[guest.name])
        cases = Path(tmp) / "cases.json"
        suite = json.loads(files[cases.name])
        limits = manifest["recommended_limits"]
        cases.write_bytes(files[cases.name])
        normal = measure(checker, guest, cases, limits)
        cases.write_text(json.dumps(suite + boundaries(manifest["id"])), encoding="utf8")
        combined = measure(checker, guest, cases, limits)
        print(f"{guest.name}: {guest.stat().st_size} bytes, min fuel for packaged cases {normal}, "
              f"including boundary cases {combined}, budget {limits['fuel']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checker", type=Path)
    parser.add_argument("archives", nargs="+", type=Path)
    args = parser.parse_args()
    checker = args.checker.resolve() if args.checker else build_checker()
    for path in args.archives:
        profile(checker, path)
