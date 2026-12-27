"""Build real pc-v1 guests and check them in the native host. Requires rustup's
wasm32-unknown-unknown target, no live Gateway, network service or Python package.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile

SDK = Path(__file__).resolve().parent
STARTER = SDK / "starter"
TARGET = "wasm32-unknown-unknown"
ROOT = Path(os.environ.get("CARGO_TARGET_DIR", SDK.parents[2] / "target")).resolve()


def cargo(*args, cwd=SDK, target=ROOT):
    subprocess.run(["cargo", *args], check=True, cwd=cwd,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))


def main():
    cargo("test")
    cargo("test", cwd=STARTER)
    cargo("test", "--example", "check_plugin", cwd=SDK.parent)
    cargo("build", "--example", "check_plugin", cwd=SDK.parent)
    checker = ROOT / "debug/examples" / ("check_plugin.exe" if os.name == "nt" else "check_plugin")
    with tempfile.TemporaryDirectory(prefix="pc-v1-") as tmp:
        cases = Path(tmp) / "cases.json"
        cases.write_text(json.dumps([
            {"export": "is_read", "args": ["GET"], "expect": {"ok": True}},
            {"export": "is_read", "args": ["POST"], "expect": {"ok": False}},
            {"export": "choose_pool", "args": ["shop.example.org", "/api/"], "expect": {"ok": "api"}},
            {"export": "choose_pool", "args": ["shop.example.org", "bad"], "expect": {"err": "invalid_path"}},
        ]))
        for stack in ("default", "compact"):
            target = ROOT / "pc-v1" / stack
            build = ["build", "--release", "--target", TARGET]
            if stack == "compact":
                build.extend(["--config", str(SDK / "compact.toml")])
            cargo(*build, "--examples", target=target)
            cargo(*build, cwd=STARTER, target=target)
            guests = target / TARGET / "release"
            subprocess.run([checker, guests / "examples/routing.wasm", cases], check=True)
            plugin = guests / "route_plugin.wasm"
            subprocess.run([checker, plugin, STARTER / "cases.json"], check=True)

        for args, target in [({"export": "missing", "args": [], "expect": {"ok": 1}}, "missing"),
                             ({"export": "version", "args": [], "expect": {"err": 1}}, "expected")]:
            cases.write_text(json.dumps([args]))
            proc = subprocess.run([checker, plugin, cases], capture_output=True, text=True)
            if proc.returncode == 0 or "case 1" not in proc.stderr or target not in proc.stderr:
                raise RuntimeError(f"checker missed {args}: {proc.stderr}")
    print("pc-v1 guest compatibility checks passed")


if __name__ == "__main__":
    main()
