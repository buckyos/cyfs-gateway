from hashlib import sha256
import io
from pathlib import Path
from types import SimpleNamespace
import unittest

from compare import ORDER, SCENARIOS, busy_pct, equal_volume, load_plan, parse_load, percentile
from fixtures import BINARY, INDEX, gateway_config


class CompareTests(unittest.TestCase):
    def test_legacy_bytes(self):
        self.assertEqual(sha256(INDEX).hexdigest(),
                         "3cda17981c082141da0868f9657c9dbda8213154c0ca63596b86c9be72d2595c")
        self.assertEqual(sha256(BINARY).hexdigest(),
                         "feae66b04902e471ad5a136e0a9d571b13722cc2c01736a9fcd44de7915230c1")

    def test_local_config(self):
        names = ["control", "origin", "echo", "web", "stream", "secure", "web_h2",
                 "rules", "rules_tls", "rules_h2"]
        cfg = gateway_config(Path("/tmp/example"), dict(zip(names, range(20001, 20011))))
        self.assertNotIn("js_runtime_stats", cfg)
        for stack in cfg["stacks"].values():
            self.assertTrue(stack["bind"].startswith("127.0.0.1:"))
        for key in ("rules_h2", "web_h2"):
            self.assertEqual(cfg["stacks"][key]["alpn_protocols"], ["h2"])
        for key in ("site_h2", "router_h2"):
            self.assertEqual(cfg["servers"][key]["version"], "HTTP/2")

    def test_balanced_positions_and_pacing(self):
        self.assertEqual(len(set(ORDER)), 6)
        for version in ("base", "new", "nginx"):
            for position in range(3):
                self.assertEqual(sum(order[position] == version for order in ORDER), 2)
        for sc in SCENARIOS:
            args = SimpleNamespace(requests=65536, load_cpus="4,5,6")
            count, clients, streams, threads = load_plan(args, sc)
            self.assertEqual(clients % threads, 0)
            self.assertGreaterEqual(count, clients * streams)
            if sc.name == "reuse_1k":
                self.assertEqual((threads, clients * sc.rps), (2, 1000))
            if sc.fresh:
                self.assertEqual(10 % threads, 0)

    def test_equal_volume_excludes_paced_and_partial_groups(self):
        data = []
        for sc in SCENARIOS:
            if not sc.redirect:
                continue
            for version, speed in [("base", 1), ("new", 2)]:
                rps = {"fixed": 40, "h1_paced": 1}.get(sc.name, 120)
                data.append(dict(case=sc.name, version=version, round="1", rps=speed * rps))
        row, = equal_volume(data)
        self.assertEqual(row["group"], "rules")
        self.assertAlmostEqual(row["base"], 80)
        self.assertAlmostEqual(row["new"], 160)
        self.assertAlmostEqual(row["paired_pct"], 100)
        self.assertIsNone(row["nginx"])

    def test_worker_utilization(self):
        self.assertEqual(busy_pct(1, 1, 10000, 10000), 100)
        self.assertEqual(busy_pct(1, 2, 10000, 10000), 50)
        self.assertEqual(busy_pct(0, 1, 10000, 10000), 0)

    def test_response_gates(self):
        output = ("Application protocol: http/1.1\nfinished in 2ms, 1000.00 req/s, 1MB/s\n"
                  "requests: 2 total, 2 started, 2 done, 2 succeeded, 0 failed, 0 errored, 0 timeout\n"
                  "traffic: 2KB (2048) data\n")
        samples = "13\t200\t100\n12\t200\t10\n"
        rate, hist = parse_load(output, io.StringIO(samples), 2, SCENARIOS[0])
        self.assertEqual((rate, percentile(hist, .50), percentile(hist, .999)), (1000, 10, 100))
        for bad, log in [
            (output.replace("http/1.1", "h2"), samples),
            (output.replace("0 failed", "1 failed"), samples),
            (output.replace("2048", "1024"), samples),
            (output, samples.replace("200", "302")),
            (output, samples.splitlines()[0]),
        ]:
            with self.assertRaises(RuntimeError):
                parse_load(bad, io.StringIO(log), 2, SCENARIOS[0])


if __name__ == "__main__":
    unittest.main()
