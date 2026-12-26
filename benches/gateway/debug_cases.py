"""Run the same public debug command on both binaries with fixed script oracles."""
import json
import os
from pathlib import Path
import subprocess


def vectors():
    rules = ('local p=$REQ.path; '
             'match-host --capture cap --capture-named h $REQ.host "{name}-{stage}.EXAMPLE" '
             '|| return --from lib "host_miss"; '
             'rewrite-path $p $REQ.pattern "/new/{id}/**/**" || return --from lib "pattern_miss"; '
             'rewrite-path $p "/new/{id}/**" $REQ.repl || return --from lib "output_miss"; '
             'return --from lib $(append $cap[1] "|" $h.stage "|" $p);')
    for host, path, pattern, repl, result in [
        ("北-京-dev.example", "/a/x/dir/", "/a/{id}/**", "/{id}/**", "北-京|dev|/x/dir//dir/"),
        ("api-prod.EXAMPLE", "/b/y", "/b/{id}/**", "/v2/{id}/{id}/**", "api|prod|/v2/y/y"),
        ("api-prod.EXAMPLE", "/a/x", "/b/{id}/**", "/v2/{id}", "pattern_miss"),
        ("other.example", "/b/y", "/b/{id}/**", "/v2/{id}", "host_miss"),
    ]:
        yield rules, dict(host=host, path=path, pattern=pattern, repl=repl), result
    for value, repl, result in [("A.B[0]|a.b[0]", "ok", "ok|ok"),
                                ("A.B[0]|axB[0]", "新", "新|axB[0]"), ("axb0", "skip", "miss")]:
        yield ('local x=$REQ.x; replace -i $x "a.b[0]" $REQ.repl || return --from lib "miss"; '
               'return --from lib $x;'), dict(x=value, repl=repl), result
    for needle, result in [("É", "X.a"), (".", "éXa"), ("no", "é.a")]:
        yield ('local x=$REQ.x; replace --ignore-case $x $REQ.needle "X" || return --from lib $x; '
               'return --from lib $x;'), dict(x="é.a", needle=needle), result
    # A malformed replacement is an execution error only on the matching path.
    for path, result in [("/miss/v", "/miss/v"), ("/hit/v", "missing closing")]:
        yield ('local p=$REQ.path; rewrite-path $p "/hit/{id}" "/{bad" || return --from lib $p; '
               'return --from lib "ok";'), dict(path=path), result
    for key in ("a", "b", "dotted.key", "北京"):
        yield ('local key=$REQ.key; return --from lib $REQ.meta[$key].host;'), {
            "key": key, "meta": {key: {"host": "value-" + key}}
        }, "value-" + key
    for item in ("a", "b", "c", "no"):
        yield ('oneof $REQ.value "a" "b" "c" && return --from lib "yes"; '
               'return --from lib "no";'), {"value": item}, ("yes" if item != "no" else "no")


def debug_cases(binary, root):
    root.mkdir(parents=True, exist_ok=True)
    results = []
    config, request = root / "cases.yaml", root / "req.json"
    for i, (script, req, value) in enumerate(vectors()):
        config.write_text(json.dumps({"global_process_chains": {"entry": {
            "priority": 1, "blocks": {"main": {"priority": 1, "block": script}}
        }}}))
        request.write_text(json.dumps({"id": "entry", "input": {"REQ": req}, "output": ["REQ"]}))
        run = subprocess.run([binary, "debug", "--config_file", str(config), "--req_file", str(request)],
                             cwd=root, env=dict(os.environ, BUCKYOS_ROOT=str(root), BUCKY_LOG="off",
                                                TOKIO_WORKER_THREADS="2"),
                             text=True, capture_output=True, timeout=10)
        if value == "missing closing":
            if run.returncode == 0 or value not in (run.stdout + run.stderr):
                raise RuntimeError(f"case {i} expected invalid replacement: {run}")
            results.append({"failed_as_expected": value})
            continue
        if run.returncode != 0:
            raise RuntimeError(f"case {i} failed: {run}")
        result = json.loads(run.stdout[run.stdout.index("{"):])
        expected = {"control_result": {"type": "control", "level": "lib", "action": "return",
                                       "value": value}, "output": {"REQ": req}, "stdout": "", "stderr": ""}
        if result != expected:
            raise RuntimeError(f"case {i} expected {expected}, got {result}")
        results.append(result)
    return results
