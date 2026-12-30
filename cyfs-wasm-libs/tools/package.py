"""Build deterministic offline function packages and check them in the real pc-v1 host."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
from zipfile import BadZipFile, ZipFile, ZipInfo, ZIP_STORED

from yaml import YAMLError

from manifest import bindings, check_files, digest, dump, load, require

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT.parent / "src/components/cyfs-process-chain-wasm"
TARGET = "wasm32-unknown-unknown"
DIST = ROOT / "target/dist"
MAX_ARCHIVE_BYTES = 8 * 1024**2


def libraries():
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf8"))["workspace"]
    return [Path(path).name for path in workspace["members"] if path.startswith("libs/")]


def build_checker():
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT.parent / "src/target")).resolve()
    subprocess.run(["cargo", "build", "--release", "--example", "check_plugin", "--target-dir", target],
                   cwd=HOST, check=True)
    return target / "release/examples" / ("check_plugin.exe" if os.name == "nt" else "check_plugin")


def licenses(metadata, package):
    dependencies = {node["id"]: node["dependencies"] for node in metadata["resolve"]["nodes"]}
    seen = set()
    pending = [package["id"]]
    while pending:
        item = pending.pop()
        if item not in seen:
            seen.add(item)
            pending.extend(dependencies[item])
    sections = []
    for dep in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if dep["id"] not in seen or not dep["source"]:
            continue
        paths = sorted(Path(dep["manifest_path"]).parent.glob("LICENSE*"))
        require(paths, f"missing license for {dep['name']}")
        sections.append(f"{dep['name']} {dep['version']} ({dep['license']})")
        sections.extend(p.read_text(encoding="utf8") for p in paths)
    return "\n\n".join(sections).encode()


def source_files(name, metadata):
    src = ROOT / "libs" / name
    crate = next(p for p in metadata["packages"] if Path(p["manifest_path"]) == src / "Cargo.toml")
    manifest = load((src / "manifest.yaml").read_bytes())
    require(manifest["id"] == "cyfs." + name and manifest["version"] == crate["version"]
            and "artifact" not in manifest, "source manifest does not match crate")
    wasm = name + ".wasm"
    binary = (Path(metadata["target_directory"]) / TARGET / "release" / wasm).read_bytes()
    manifest["artifact"] = {"file": wasm, "sha256": digest(binary)}
    files = {wasm: binary, "manifest.yaml": dump(manifest), "example.yaml": dump(bindings(manifest)),
             "THIRD-PARTY.txt": licenses(metadata, crate)}
    for file in [src / "cases.json", src / "README.md", ROOT.parent / "LICENSE", ROOT.parent / "NOTICE"]:
        files[file.name] = file.read_text(encoding="utf8").encode()
    return files


def package_id(manifest):
    return manifest["id"].replace(".", "-") + "-" + manifest["version"]


def archive(files):
    prefix = package_id(check_files(files))
    data = BytesIO()
    with ZipFile(data, "w") as z:
        for name, content in sorted(files.items()):
            info = ZipInfo(f"{prefix}/{name}")  # fixed timestamp, mode and member order
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, content)
    return data.getvalue()


def read_archive(data):
    require(len(data) <= MAX_ARCHIVE_BYTES, "oversize package")
    with ZipFile(BytesIO(data)) as z:
        entries = z.infolist()
        require(len(entries) == 8 and all(
            i.compress_type == ZIP_STORED and i.file_size <= 2 * 1024**2 and
            i.filename.count("/") == 1 and (i.external_attr >> 16) == 0o100644
            for i in entries), "invalid ZIP layout")
        files = {i.filename.split("/")[1]: z.read(i) for i in entries}
        manifest = check_files(files)
        prefix = package_id(manifest) + "/"
        require(all(i.filename.startswith(prefix) for i in entries), "incorrect package directory")
    return manifest, files


def read_package(path):
    # A separate checksum covers documentation and test vectors as well as code.
    with path.open("rb") as stream:
        data = stream.read(MAX_ARCHIVE_BYTES + 1)
    checksum = digest(data)
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if sidecar.exists():
        require(sidecar.read_text(encoding="ascii").strip() == f"{checksum}  {path.name}",
                f"archive checksum or filename mismatch: {path.name}")
    manifest, files = read_archive(data)
    return manifest, files, checksum


def check_guest(checker, manifest, files):
    # Never extract untrusted member paths or run commands supplied by a package.
    with tempfile.TemporaryDirectory(prefix="pc-check-") as directory:
        guest = Path(directory) / manifest["artifact"]["file"]
        cases = Path(directory) / "cases.json"
        guest.write_bytes(files[guest.name])
        cases.write_bytes(files[cases.name])
        subprocess.run([checker, guest, cases, "--package-limits", json.dumps(manifest["recommended_limits"])],
                       check=True, timeout=60)


def build(names, checker, out):
    packages = [flag for name in names for flag in ("-p", "cyfs-wasm-" + name)]
    subprocess.run(["cargo", "build", "--release", "--locked", "--target", TARGET, "--config",
                    HOST / "sdk/compact.toml", *packages], cwd=ROOT, check=True)
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET], cwd=ROOT))
    for name in names:
        data = archive(source_files(name, metadata))
        manifest, files = read_archive(data)
        check_guest(checker, manifest, files)
        out.mkdir(parents=True, exist_ok=True)
        path = out / (package_id(manifest) + ".zip")
        path.write_bytes(data)
        path.with_suffix(".zip.sha256").write_text(f"{digest(data)}  {path.name}\n", encoding="ascii")
        print(f"{path}  {digest(data)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checker", type=lambda path: Path(path).resolve(),
                        help="prebuilt check_plugin (skips native build)")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("build")
    make.add_argument("--out", type=Path, default=DIST)
    make.add_argument("libs", nargs="*", help="default: all libraries in this workspace")
    verify = commands.add_parser("verify")
    verify.add_argument("archives", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "build":
            names = libraries()
            if set(args.libs) - set(names):
                parser.error(f"expected libraries from {names}")
            build(args.libs or names, args.checker or build_checker(), args.out)
        else:
            checker = args.checker or build_checker()
            for path in args.archives:
                manifest, files, checksum = read_package(path)
                check_guest(checker, manifest, files)
                print(f"verified {package_id(manifest)}  {checksum}")
    except (ValueError, KeyError, TypeError, OSError, YAMLError, BadZipFile, subprocess.SubprocessError) as e:
        parser.exit(1, f"package: {e}\n")


if __name__ == "__main__":
    main()
