"""Release contract v1. Validate metadata and all vectors before binding a guest."""
import hashlib
import json
import re

import yaml


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        fields = super().construct_mapping(node, deep)
        require(len(fields) == len(node.value), "duplicate YAML field")
        return fields


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump(data):
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True).encode()


def load(data):
    return yaml.load(data, Loader=Loader)


TYPES = {"bool": bool, "int": int, "float": float, "string": str, "list": list, "map": dict}
NAME = re.compile(r"[a-z][a-z0-9_]*")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
LIMITS = {"memory_bytes": (65536, 2097152), "fuel": (1, 1000000),
          "input_bytes": (1, 65536), "output_bytes": (1, 65536)}


def matches(value, typ):
    return value is None and typ.endswith("?") or type(value) is TYPES[typ.removesuffix("?")]


def validate(manifest, cases):
    require(set(manifest) == {"schema_version", "id", "version", "description", "runtime",
                              "artifact", "recommended_limits", "exports"}, "invalid manifest fields")
    require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
            and manifest["runtime"] == {"type": "wasm", "abi": "pc-v1"}, "unsupported schema or ABI")
    require(re.fullmatch(r"[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*", manifest["id"])
            and VERSION.fullmatch(manifest["version"]), "invalid package id or version")
    _, name = manifest["id"].split(".")
    require(isinstance(manifest["description"], str) and manifest["description"], "missing description")
    artifact = manifest["artifact"]
    require(set(artifact) == {"file", "sha256"} and artifact["file"] == name + ".wasm"
            and re.fullmatch("[0-9a-f]{64}", artifact["sha256"]), "invalid artifact")
    limits = manifest["recommended_limits"]
    require(set(limits) == set(LIMITS) and all(
        type(limits[k]) is int and low <= limits[k] <= high for k, (low, high) in LIMITS.items()
    ), "invalid or excessive recommended limits")

    exports = {}
    aliases = set()
    require(isinstance(manifest["exports"], list), "expected an exports list")
    for item in manifest["exports"]:
        require(set(item) == {"name", "binding", "params", "returns"}, "invalid export fields")
        fn, binding = item["name"], item["binding"]
        require(NAME.fullmatch(fn) and fn not in {"memory", "pc_alloc"} and fn not in exports,
                f"invalid or duplicate export {fn}")
        require(isinstance(binding, str) and binding.startswith(name + ".")
                and NAME.fullmatch(binding[len(name) + 1:])
                and binding not in aliases, f"invalid or duplicate binding {binding}")
        aliases.add(binding)
        params = item["params"]
        require(isinstance(params, list), f"expected a parameter list for {fn}")
        for p in params:
            require(set(p) == {"name", "type"} and NAME.fullmatch(p["name"])
                    and isinstance(p["type"], str) and p["type"].removesuffix("?") in TYPES,
                    f"invalid parameter for {fn}")
        require(len({p["name"] for p in params}) == len(params)
                and isinstance(item["returns"], str) and item["returns"].removesuffix("?") in TYPES,
                f"invalid signature {fn}")
        exports[fn] = item

    require(exports and isinstance(cases, list) and 0 < len(cases) <= 256, "missing exports or invalid case count")
    covered = set()
    for i, case in enumerate(cases, 1):
        require(set(case) == {"export", "args", "expect"} and isinstance(case["args"], list)
                and isinstance(case["expect"], dict) and set(case["expect"]) in ({"ok"}, {"err"}),
                f"case {i}: invalid SDK case")
        fn = case["export"]
        require(fn in exports, f"case {i}: undeclared export {fn}")
        if "ok" in case["expect"]:
            args, params = case["args"], exports[fn]["params"]
            require(len(args) == len(params) and
                    all(matches(v, p["type"]) for v, p in zip(args, params)) and
                    matches(case["expect"]["ok"], exports[fn]["returns"]), f"case {i}: signature mismatch for {fn}")
            covered.add(fn)
    require(covered == exports.keys(), f"no success cases for {sorted(exports.keys() - covered)}")
    return name


def bindings(manifest):
    name = manifest["id"].split(".")[1]
    module = dict(manifest["runtime"], file="./" + manifest["artifact"]["file"],
                  limits=manifest["recommended_limits"])
    return {"function_modules": {name: module},
            "functions": {f["binding"]: {"module": name, "export": f["name"]}
                          for f in manifest["exports"]}}


def check_files(files):
    manifest = load(files["manifest.yaml"])
    name = validate(manifest, json.loads(files["cases.json"]))
    require(set(files) == {"manifest.yaml", "example.yaml", "cases.json", "README.md",
                           "LICENSE", "NOTICE", "THIRD-PARTY.txt", name + ".wasm"},
            "unexpected or missing package entries")
    require(manifest["artifact"]["sha256"] == digest(files[name + ".wasm"]), "module digest mismatch")
    require(load(files["example.yaml"]) == bindings(manifest), "example bindings mismatch")
    return manifest
