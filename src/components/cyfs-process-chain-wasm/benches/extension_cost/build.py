"""Build isolated release runners. Run from the Cargo workspace, or via run.py."""
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
CRATE = HERE.parents[1]
SRC = CRATE.parents[1]
ROOT = SRC.parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", SRC / "target")).resolve()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def cargo(cwd, *args, target=TARGET, command="build"):
    cmd = ["cargo", command, "--release", "--message-format=json-render-diagnostics", *args]
    out = subprocess.check_output(cmd, cwd=cwd, env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    artifacts = [json.loads(line) for line in out.splitlines()]
    if "--example" in args:
        exe, = [Path(file) for x in artifacts if x.get("target", {}).get("name") == "policy"
                for file in x["filenames"] if file.endswith(".wasm")]
        return exe
    exe, = [Path(x["executable"]) for x in artifacts if x.get("executable")]
    return exe


def guest(small=False):
    args = ["--example", "policy", "--target", "wasm32-unknown-unknown"]
    if small:
        return cargo(CRATE / "sdk", *args, "--", "-C", "link-arg=-zstack-size=65536",
                     target=TARGET / "guest-small", command="rustc")
    return cargo(CRATE / "sdk", *args)


def primary():
    return cargo(SRC, "-p", "cyfs-process-chain-wasm", "--bench", "extension_cost",
                 "--features", "bench-internals")


def baseline(ref):
    # Compile the same main and workload against the other checkout's chain.
    # Avoid any changes to either worktree. Only use trusted local revisions.
    commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    with tempfile.TemporaryDirectory(prefix="cyfs-chain-ref-") as d:
        archive = git("archive", commit, "src/Cargo.toml", "src/components/cyfs-process-chain")
        with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
            tree.extractall(d, filter="data")
        workspace = Path(d) / "src"
        manifest = workspace / "Cargo.toml"
        text, count = re.subn(r"(?ms)^members\s*=\s*\[.*?\]",
                              'members = ["components/cyfs-process-chain", "runner"]',
                              manifest.read_text(), count=1)
        assert count == 1
        manifest.write_text(text)
        shutil.copyfile(SRC / "Cargo.lock", workspace / "Cargo.lock")
        runner = workspace / "runner"
        runner.mkdir()
        for file in ["main.rs", "workload.rs"]:
            shutil.copyfile(HERE / file, runner / file)
        (runner / "Cargo.toml").write_text("""[package]
name = "chain-reference"
edition = "2024"
version = "0.0.0"
[features]
bench-internals = []
[dependencies]
cyfs-process-chain = { path = "../components/cyfs-process-chain" }
libc = "0.2"
tokio.workspace = true
serde_json.workspace = true
[[bench]]
name = "chain_reference"
path = "main.rs"
harness = false
""")
        return commit, cargo(workspace, "-p", "chain-reference", "--bench", "chain_reference")
