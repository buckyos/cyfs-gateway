"""Fast checks for the measurement itself. No server or build required."""
from pathlib import Path
import unittest

from gateway import classify, config
from run import CASES, matrix
from summarize import summarize
from traffic import stats


class BenchmarkTests(unittest.TestCase):
    def test_response_oracle(self):
        self.assertEqual(classify("normal", 302, "/ok/normal", b""), "ok")
        self.assertEqual(classify("slow", 500, None, b"Wasm concurrency limit reached"), "global")
        limit = b"Wasm resource group 'normal' max_inflight reached"
        self.assertEqual(classify("normal", 500, None, limit), "group")
        self.assertEqual(classify("slow", 500, None, b"Wasm worker timed out"), "worker_timeout")
        for response in [(302, "/ok/normal", b""), (503, None, limit), (500, None, limit),
                         (500, None, b"Wasm fuel exhausted")]:
            with self.assertRaises(RuntimeError):
                classify("slow", *response)

    def test_classified_response_requires_status_header_and_body_to_agree(self):
        for status, code, expected in [(503, "global_concurrency", "global"),
                                       (429, "group_inflight", "group"),
                                       (504, "worker_timeout", "worker_timeout")]:
            payload = ('{"error":"' + code + '"}').encode()
            self.assertEqual(classify("normal", status, None, payload, code), expected)
            for bad_status, bad_body, header in [(500, payload, code), (status, payload, None),
                                                  (status, b'{"error":"guest_trap"}', code)]:
                with self.assertRaises(RuntimeError):
                    classify("normal", bad_status, None, bad_body, header)

    def test_fast_rejections_do_not_improve_success_latency(self):
        samples = [("group", 0, 1000)] * 100 + [("ok", 250_000, 2_000_000)]
        result = stats(samples, 101)
        self.assertEqual(result["ok_us"], [2000, 2000, 2000])
        self.assertEqual(result["rejected_p99_us"], 1)
        self.assertEqual(result["scheduled_ok_p99_us"], 2250)
        with self.assertRaises(ValueError):
            stats(samples, 102)

    def test_only_group_settings_change(self):
        def settings(mode):
            cfg = config(1234, Path("."), mode)
            groups = cfg.pop("function_resource_groups", {})
            for name, module in cfg["function_modules"].items():
                self.assertEqual(module.pop("resource_group", None), name if groups else None)
            return cfg, groups

        baseline, limits = settings("fifo")
        self.assertFalse(limits)
        for mode, weight, running in [("quota", 1, 2), ("weighted", 4, 2), ("isolated", 4, 1)]:
            actual, limits = settings(mode)
            self.assertEqual(actual, baseline)
            self.assertEqual(limits["normal"]["weight"], weight)
            self.assertEqual(limits["slow"]["max_running"], running)
            self.assertEqual(sum(g["max_inflight"] for g in limits.values()), 8)

    def test_incomplete_or_duplicate_matrices_fail(self):
        meta = {"schema": 1, "rounds": 1, "seconds": 1, "overload_rps": 1600, "cases": CASES}
        rows = []
        for turn, case, mode, rates in matrix(1, 1600):
            roles = {k: stats([("ok", 0, 1000)] * v, v) for k, v in rates.items() if v}
            rows.append(dict(round=turn, scenario=case, mode=mode, rps=rates,
                             cpu_cores=1, rss_kib=[64, 64, 64], roles=roles))
        self.assertEqual(len(list(summarize(meta, rows))), sum(map(len, CASES.values())))
        for broken in (rows[:-1], rows + rows[:1]):
            with self.assertRaises(ValueError):
                list(summarize(meta, broken))
        rows[0]["roles"]["normal"]["ok"] -= 1
        with self.assertRaises(ValueError):
            list(summarize(meta, rows))


if __name__ == "__main__":
    unittest.main()
