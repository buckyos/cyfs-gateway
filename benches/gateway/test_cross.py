import csv
import gzip
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from coverage_diff import changed_lines, hits, test_lines
from coverage_run import targets
from tcp_cases import vectors
from tcp_latency import ARMS, analyze, order, summarize, validate_plan


PLAN = dict(clients=2, count=16, normal=100, burst=200, rounds=1)


def frames(slow=()):
    yield "client,index,due_ns,sent_ns,done_ns\n"
    for client in range(2):
        for i in range(client, 48, 2):
            phase, seq = divmod(i, 16)
            due = (0, 160, 240)[phase] + seq * (10, 5, 10)[phase]
            sent = due * 1_000_000 + (2_000_000 if i in slow else 0)
            yield f"{client},{i},{due * 1_000_000},{sent},{sent + 100_000}\n"


class StreamTests(unittest.TestCase):
    def test_order_balances_positions_and_adjacent_programs(self):
        rounds = [order(i) for i in range(4)]
        for position in zip(*rounds):
            self.assertCountEqual(position, ARMS)
        self.assertCountEqual([pair for row in rounds for pair in zip(row, row[1:])],
                              [(a, b) for a in ARMS for b in ARMS if a != b])

    def test_probe_boundaries_and_consumption(self):
        cases = list(vectors())
        sizes = {len(data) - 513: tag for listener, tag, data, _, _ in cases if listener == "head"}
        self.assertEqual([sizes[n] for n in (16388, 16389, 16390)], [b"A", b"A", b"B"])
        for key, tag, data, cuts, consumed in cases:
            self.assertEqual(tuple(sorted(set(cuts))), cuts)
            self.assertTrue(all(0 < end < len(data) for end in cuts))
            if key in ("v1", "v2") and tag == b"A":
                self.assertGreater(consumed, 0)
                self.assertTrue(data[consumed:].startswith(b"POST "))
            else:
                self.assertEqual(consumed, 0)

    def test_slow_streaks_are_per_connection_and_phase(self):
        steady, burst, recovery = summarize(io.StringIO("".join(frames({12, 14, 16, 17}))), PLAN)
        self.assertEqual(steady["longest"], 2)
        self.assertEqual((burst["slow"], burst["longest"]), (2, 1))
        self.assertEqual((steady["rtt_p999_us"], steady["wait_p999_us"], steady["total_p999_us"]),
                         (100, 2000, 2100))
        self.assertEqual(recovery["recovery_ms"], 150.1)

    def test_malformed_plans_and_incomplete_replay(self):
        for fields in (dict(clients=0), dict(count=15), dict(count=17), dict(burst=99), dict(rounds=0)):
            with self.assertRaises(RuntimeError):
                validate_plan(dict(PLAN, **fields))
        rows = list(frames())
        for bad in (rows[:-1], rows[:1] + rows[2:], rows[:2] + rows[1:],
                    [rows[0], "0,0,1,2,3\n", *rows[2:]], [rows[0], "0,0,0,5,4\n", *rows[2:]],
                    [rows[0], "0,0,0,0,30000000\n", *rows[2:]]):
            with self.assertRaises(RuntimeError):
                summarize(io.StringIO("".join(bad)), PLAN)

    def test_one_client_without_eight_fast_frames_censors_whole_window(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            (root / "run.json").write_text(json.dumps(PLAN))
            for arm in ARMS:
                with gzip.open(root / f"01-{arm}.csv.gz", "wt") as out:
                    out.writelines(frames({33} if arm == "new" else ()))
            analyze(root)
            with (root / "summary.csv").open() as f:
                recovery, = [r for r in csv.DictReader(f) if r["metric"] == "recovery_ms"]
            self.assertEqual((recovery["base_recovered"], recovery["new_recovered"]), ("1", "0"))
            self.assertEqual((recovery["new"], recovery["paired_pct"], recovery["pairs"]), ("", "", "0"))


class CoverageTests(unittest.TestCase):
    def test_production_hunks_and_inline_tests(self):
        diff = """+++ b/src/components/p/src/lib.rs
@@ -4 +4,2 @@
@@ -7,0 +9 @@ fn foo
@@ -10 +11,0 @@
+++ b/src/components/p/tests/ignore.rs
@@ -1 +1 @@
+++ b/src/components/p/src/dir_tests.rs
@@ -1 +1 @@"""
        self.assertEqual(changed_lines(diff), {"src/components/p/src/lib.rs": {4, 5, 9}})
        source = "fn live() {}\n#[cfg(test)]\nmod tests {\n    fn case() {}\n}\nfn live2() {}"
        self.assertEqual(set(test_lines(source)), {2, 3, 4, 5})

    def test_lcov_union_rejects_files_outside_the_tree(self):
        data = """SF:/tmp/repo/src/lib.rs
DA:1,4
DA:2,0
end_of_record
SF:src/lib.rs
DA:1,0
DA:2,1,checksum
end_of_record
SF:/tmp/repo2/src/lib.rs
DA:3,1
end_of_record"""
        self.assertEqual(hits(data.splitlines(), Path("/tmp/repo")), {"src/lib.rs": {1: 4, 2: 1}})

    def test_profile_runner_filters_debug_artifacts_and_rejects_colliding_names(self):
        record = {"executable": "/tmp/binary", "profile": {"test": True},
                  "target": {"name": "cli", "kind": ["bin"]}}
        with TemporaryDirectory() as d:
            path = Path(d) / "artifacts.jsonl"
            path.write_text(json.dumps(dict(record, profile={"test": False})) + "\n" + json.dumps(record))
            self.assertEqual(targets(path), {"cli-bin": record})
            path.write_text(json.dumps(record) + "\n" + json.dumps(record))
            with self.assertRaises(ValueError):
                targets(path)
