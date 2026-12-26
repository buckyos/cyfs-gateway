"""Run the same public debug command on both binaries with fixed script oracles."""
import json
import os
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


def execute(binary, root, script, req, repeat):
    config, request = root / "cases.yaml", root / "req.json"
    config.write_text(json.dumps({"global_process_chains": {"entry": {
        "priority": 1, "blocks": {"main": {"priority": 1, "block": script}}
    }}}))
    request.write_text(json.dumps({"id": "entry", "input": {"REQ": req}, "output": ["REQ"]}))
    return subprocess.run(
        [binary, "debug", "--config_file", str(config), "--req_file", str(request), "--repeat", str(repeat)],
        cwd=root, env=dict(os.environ, BUCKYOS_ROOT=str(root), BUCKY_LOG="off", TOKIO_WORKER_THREADS="2"),
        text=True, capture_output=True, timeout=10,
    )


def debug_cases(binary, root):
    root.mkdir(parents=True, exist_ok=True)
    results = []
    for i, (script, req, value) in enumerate(vectors()):
        run = execute(binary, root, script, req, 1)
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


def paired_vectors():
    """Expected scalar results are independent of both the optimized and generic paths."""
    for value in ("", "0", "北京-ß", "a.b", "first/last", "x" * 1025):
        req = {"obj": {"v": value}, "key": "v"}
        yield ("return --from lib $REQ.obj.v;", "return --from lib $REQ.obj[$REQ.key];"), req, req, [value]
        changed = {"v": value}
        yield ('map-add REQ v "changed"; return --from lib $REQ.v;',
               'local key="v"; map-add REQ v "changed"; return --from lib $REQ[$key];'), \
            changed, {"v": "changed"}, ["changed"]
    for value, output in [(True, "true"), (False, "false"), (None, ""), (42, "42")]:
        yield ("return --from lib $REQ.v;", "local x=$REQ.v; return --from lib $x;"), \
            {"v": value}, {"v": output}, [output]
    for path, result in [("/data/a", "/view/a"), ("/data/中", "/view/中"),
                         ("/data/x/y", "miss"), ("/other/a", "miss")]:
        req = {"path": path, "pattern": "/data/{id}", "repl": "/view/{id}"}
        yield tuple('local x=$REQ.path; rewrite-path $x ' + args +
                    ' || return --from lib "miss"; return --from lib $x;'
                    for args in ('"/data/{id}" "/view/{id}"', "$REQ.pattern $REQ.repl")), req, req, [result]
    a, b = "http://127.0.0.1:10162", "http://127.0.0.1:10163"
    req = {"one": a, "two": b}
    yield (f'forward "{a}";', 'forward $REQ.one;'), req, req, [f'forward "{a}"']
    req = {"pool": {b: "1", a: "1"}}
    yield (f'forward round_robin "{a}" "{b}";', 'forward round_robin --map $REQ.pool;'), \
        req, req, [f'forward "{x}"' for x in [a, b, a, b]]


def check_pairs(binary, root):
    root.mkdir(parents=True)
    records = []
    for i, (scripts, req, after, outputs) in enumerate(paired_vectors()):
        values = outputs if len(outputs) > 1 else outputs * 3
        expected = [{"iteration": n, "control_result": {"type": "control", "level": "lib",
                     "action": "return", "value": value}, "output": {"REQ": after}, "stdout": "", "stderr": ""}
                    for n, value in enumerate(values, 1)]
        for script in scripts:
            run = execute(binary, root, script, req, len(values))
            if run.returncode or json.loads(run.stdout) != {"repeat": len(values), "results": expected}:
                raise RuntimeError(f"pair {i} {script}: {run}")
        records.append(expected)
    return records
