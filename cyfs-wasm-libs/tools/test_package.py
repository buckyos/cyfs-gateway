"""Contract tests for the release tooling, independent of the native toolchain."""
import copy
import json
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from manifest import bindings, check_files, digest, dump, load, validate
from package import ROOT, archive, libraries, read_archive, read_package


def sample(name):
    source = ROOT / "libs" / name
    manifest = load((source / "manifest.yaml").read_bytes())
    module = b"placeholder"
    manifest["artifact"] = {"file": name + ".wasm", "sha256": digest(module)}
    return {"manifest.yaml": dump(manifest), "example.yaml": dump(bindings(manifest)),
            name + ".wasm": module, "cases.json": (source / "cases.json").read_bytes(),
            "README.md": b"", "LICENSE": b"", "NOTICE": b"", "THIRD-PARTY.txt": b""}


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.files = sample("net")
        self.manifest = load(self.files["manifest.yaml"])
        self.cases = json.loads(self.files["cases.json"])

    def test_round_trip_and_repeatability(self):
        for name in libraries():
            files = sample(name)
            data = archive(files)
            self.assertEqual(data, archive(dict(reversed(files.items()))))
            self.assertEqual(read_archive(data)[1], files)

    def test_sidecar_covers_non_module_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cyfs-net-1.0.0.zip"
            path.write_bytes(archive(self.files))
            checksum = read_package(path)[2]
            path.with_suffix(".zip.sha256").write_text(f"{checksum}  {path.name}\n")
            self.assertEqual(read_package(path)[2], checksum)
            path.write_bytes(archive({**self.files, "README.md": b"changed"}))
            with self.assertRaisesRegex(ValueError, "checksum"):
                read_package(path)

    def test_digest_and_bindings(self):
        for name in ["net.wasm", "example.yaml"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_files({**self.files, name: b"changed"})

    def test_no_extra_archive_paths(self):
        data = BytesIO(archive(self.files))
        with ZipFile(data, "a") as z:
            z.writestr("../outside", b"unexpected")
        with self.assertRaisesRegex(ValueError, "layout"):
            read_archive(data.getvalue())

    def test_duplicate_yaml_and_runtime_fields(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            load("name: a\nname: b\n")
        for key, change in [("runtime", {"type": "wasm", "abi": "other"}),
                            ("version", "../v1"), ("id", "cyfs../net"), ("schema_version", True),
                            ("recommended_limits", dict(self.manifest["recommended_limits"], fuel=1000001))]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(dict(self.manifest, **{key: change}), self.cases)

    def test_only_explicit_unique_bindings(self):
        for key, value in [("name", "memory"), ("name", "ip_valid"),
                           ("binding", "net.ip_valid"), ("binding", "forward"),
                           ("returns", "bool"), ("params", [])]:
            manifest = copy.deepcopy(self.manifest)
            manifest["exports"][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(manifest, self.cases)

    def test_cases_cover_every_export_and_distinguish_bool_from_int(self):
        cases = [case for case in self.cases if case["export"] != "ip_version" or "err" in case["expect"]]
        with self.assertRaisesRegex(ValueError, "no success"):
            validate(self.manifest, cases)
        self.cases[0]["expect"]["ok"] = 1
        with self.assertRaisesRegex(ValueError, "signature"):
            validate(self.manifest, self.cases)
        self.cases[0]["export"] = "ghost"
        with self.assertRaisesRegex(ValueError, "undeclared"):
            validate(self.manifest, self.cases)


if __name__ == "__main__":
    unittest.main()
