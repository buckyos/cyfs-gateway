"""Validate traffic, timing and isolation without starting a server."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import bench_execution as bench
from summarize_execution import read, summarize


class ExecutionTests(TestCase):
    def test_balanced_three_way_order_preserves_pair_replay(self):
        modes = bench.MODES + (bench.FALLBACK,)
        orders = [bench.mode_order(modes, turn) for turn in range(1, 7)]
        self.assertEqual(len(set(orders)), 6)
        for index in range(3):
            self.assertCountEqual((order[index] for order in orders), modes * 2)
        self.assertEqual(bench.mode_order(bench.MODES, 2), ("inline", "worker"))

    def test_same_schedule_every_replay(self):
        for scenario, rates in bench.RATES.items():
            for role, rate in rates.items():
                count = bench.connections(scenario, role)
                times = [t for i in range(count) for t in bench.schedule(scenario, role, i, 2, 1)]
                self.assertEqual(len(times), rate * 3)
                self.assertEqual(sum(t < 0 for t in times), rate)
                first_lane = list(bench.schedule(scenario, role, 0, 2, 1))
                self.assertEqual(times[:len(first_lane)], first_lane)
                if scenario.endswith("burst") and role not in bench.SENTINELS:
                    self.assertEqual(len(set(times)), len(times) // count)
                    self.assertEqual(times.count(0), 32)

    def test_only_execution_changes(self):
        modules = {"net": {}, "rollout": {}}
        functions = {"net.ip_classify": {"module": "net"}, "rollout.hit": {"module": "rollout"}}
        configs = []
        for mode in bench.MODES + (bench.FALLBACK,):
            cfg = {"servers": {"routes": {"hook_point": {"main": {"blocks": {"route": {}}}}}}}
            bench.configure(cfg, modules, functions, "large", mode, 2)
            self.assertEqual(cfg["functions"]["control_bucket"]["execution"], "worker")
            for key in functions:
                self.assertEqual(cfg["functions"][key].pop("execution"), mode)
            configs.append(cfg)
        self.assertEqual(configs[0], configs[1])
        self.assertEqual(configs[0], configs[2])
        self.assertNotIn("control_bucket", functions)

    def test_overlap_is_half_open(self):
        self.assertEqual(bench.overlap([("ok", 0, 5, 0), ("ok", 1, 5, 5), ("ok", 0, 3, 2)]), [2, 2])

    def test_paired_change_uses_matching_turn(self):
        rows = []
        for mode, p99s in [("worker", [10, 11, 12, 100]), ("inline", [9, 10, 50, 20])]:
            for turn, p99 in enumerate(p99s, 1):
                item = dict(ok=2, requests=2, reasons={}, ok_us=[1, 2, p99],
                            scheduled_ok_p99_us=p99 + 1, send_lag_p99_us=1)
                timers = {name: dict(queue_wait_us=None, execution_us=1) for name in ("official", "other")}
                rows.append(dict(mode=mode, scenario="net", turn=turn, roles={"net": item}, overlap=[1, 1],
                                 cpu_cores=1, rss_kib=1024, spill_ms=0, timers=timers))
        meta = dict(rates={"net": {"net": 2}}, seconds=1, modes=bench.MODES)
        worker, inline = [r["roles"]["net"] for r in summarize(meta, rows[:4] + rows[4:][::-1])]
        self.assertGreater(inline["p99"], worker["p99"])
        self.assertEqual(inline["lower_p99_rounds"], 3)
        self.assertEqual(inline["paired_p99_delta_us"], -1)

    def test_fallback_percentage_includes_warmup_but_http_rate_does_not(self):
        modes = bench.MODES + (bench.FALLBACK,)
        rows = []
        for mode in modes:
            for turn in (1, 2):
                item = dict(ok=2, requests=2, reasons={}, warmup={"ok": 2}, ok_us=[1, 2, 3],
                            scheduled_ok_p99_us=4, send_lag_p99_us=1)
                timers = {k: dict(queue_wait_us=None, execution_us=1) for k in ("official", "other")}
                row = dict(mode=mode, scenario="net", turn=turn, roles={"net": item}, overlap=[1, 1],
                           cpu_cores=1, rss_kib=1024, spill_ms=0, timers=timers)
                if mode == bench.FALLBACK:
                    row["inline_fallbacks"] = dict(group_running=turn - 1, group_backlog=0)
                    if turn == 2:
                        timers["official"]["queue_wait_us"] = 5
                rows.append(row)
        meta = dict(rates={"net": {"net": 2}}, seconds=1, modes=modes)
        fallback = list(summarize(meta, rows))[-1]
        self.assertEqual(fallback["official"]["rps"], 2)
        self.assertEqual(fallback["official_ok_with_warmup"], 8)
        self.assertEqual(fallback["fallback_pct"], 12.5)
        self.assertEqual(fallback["official_queue_wait_us"], 5)

    def test_incomplete_or_unpaired_results_fail(self):
        meta = dict(rates={"net": {"net": 2}}, rounds=1, seconds=1, modes=["worker", "inline"])
        result = dict(requests=2, ok=2, reasons={}, group=0, worker_timeout=0, warmup={"ok": 2})
        result["global"] = 0
        worker = dict(scenario="net", mode="worker", turn=1, roles={"net": result})
        inline = dict(worker, mode="inline")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "pairs.jsonl"

            def checked(*rows):
                path.write_text("\n".join(map(json.dumps, (meta, *rows))))
                return read(path)

            self.assertEqual(len(checked(worker, inline)[1]), 2)
            for invalid in [[worker], [worker, worker], [inline, worker, inline]]:
                with self.assertRaises(ValueError):
                    checked(*invalid)
            meta["modes"].append(bench.FALLBACK)
            fallback = dict(worker, mode=bench.FALLBACK, inline_fallbacks={"group_running": 1, "group_backlog": 1},
                            timers={"official": {"queue_count": 2}})
            with self.assertRaisesRegex(ValueError, "missing trials"):
                checked(worker, inline)
            self.assertEqual(len(checked(worker, inline, fallback)[1]), 3)
            fallback["inline_fallbacks"]["group_running"] = 0
            with self.assertRaisesRegex(ValueError, "fallback counts"):
                checked(worker, inline, fallback)
            meta["modes"].pop()
            result["ok"] = 1
            with self.assertRaisesRegex(ValueError, "counts"):
                checked(worker, inline)

    def test_only_worker_admissions_may_wait(self):
        def counters(calls, ok, queued):
            def timer(count):
                return {"count": count, "total_ns": count * 1000}
            return dict(calls=calls, successes=ok, inflight=0, running=0, queued=0, failures={},
                        rejections={"group_running": calls - ok}, execution=timer(ok), queue_wait=timer(queued))

        before = dict(runtime_id=1, totals=counters(0, 0, 0),
                      groups={"official": counters(0, 0, 0), "other": counters(0, 0, 0)})
        after = dict(runtime_id=1, totals=counters(4, 3, 1),
                     groups={"official": counters(3, 2, 0), "other": counters(1, 1, 1)})
        row = dict(mode="inline", roles={
            "net": dict(warmup={"ok": 1}, reasons={"group_running": 1}, ok=1),
            "other": dict(warmup={}, reasons={}, ok=1),
        })
        timers = bench.reconcile(before, after, row)
        self.assertIsNone(timers["official"]["queue_wait_us"])
        self.assertEqual(timers["other"]["queue_wait_us"], 1)
        with self.assertRaises(ValueError):
            bench.reconcile(before, after, dict(row, mode="worker"))
        changed = deepcopy(after)
        changed["groups"]["official"]["calls"] += 1
        with self.assertRaises(ValueError):
            bench.reconcile(before, changed, row)

    def test_fallback_matches_queue_and_does_not_count_as_rejection(self):
        def stats(ok, queued, full=0, backlog=0):
            def timer(count):
                return {"count": count, "total_ns": count * 100}
            return dict(inline_fallbacks={"group_running": full, "group_backlog": backlog},
                        calls=ok, successes=ok, rejections={}, failures={}, inflight=0, running=0, queued=0,
                        execution=timer(ok), queue_wait=timer(queued))

        before = dict(runtime_id=1, totals=stats(0, 0),
                      groups={"official": stats(0, 0), "other": stats(0, 0)})
        after = dict(runtime_id=1, totals=stats(4, 3, 1, 1),
                     groups={"official": stats(3, 2, 1, 1), "other": stats(1, 1)})
        row = dict(mode=bench.FALLBACK, roles={
            "net": dict(warmup={"ok": 1}, reasons={}, ok=2),
            "other": dict(warmup={}, reasons={}, ok=1),
        })
        timers = bench.reconcile(before, after, row)
        self.assertEqual(timers["official"]["queue_count"], 2)
        self.assertEqual(row["inline_fallbacks"], {"group_running": 1, "group_backlog": 1})
        with self.assertRaisesRegex(ValueError, "strict mode"):
            bench.reconcile(before, after, dict(row, mode="inline"))
        after["groups"]["official"]["queue_wait"]["count"] += 1
        with self.assertRaisesRegex(ValueError, "queue_wait timing"):
            bench.reconcile(before, after, row)
