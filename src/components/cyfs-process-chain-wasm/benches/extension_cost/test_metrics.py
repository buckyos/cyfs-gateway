"""Validate the recorded matrix and common measurement errors, without compiling."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

import metrics


class MetricsTests(unittest.TestCase):
    def setUp(self):
        source = Path(__file__).with_name("metrics.jsonl")
        self.rows = [json.loads(line) for line in source.read_text().splitlines()]

    def summarize(self, rows):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as log:
            path = Path(tmp) / "metrics.jsonl"
            path.write_text("\n".join(map(json.dumps, rows)))
            metrics.summarize(path)
            return log.getvalue()

    def test_paired_deltas_are_taken_before_aggregation(self):
        for row in self.rows[1:]:
            if row["type"] == "record" and row["backend"] == "inline":
                # Median delta is 1 us. Marginal median CPU values differ by 98 us.
                off, on = [(1, 2), (2, 100), (100, 101)][(row["round"] - 1) % 3]
                row["off"]["cpu_us"], row["on"]["cpu_us"] = off, on
        self.assertIn("record inline 1 | 2.0000 100.0000 +1000.0", self.summarize(self.rows))

    def test_incomplete_duplicate_or_invalid_measurements_fail(self):
        for rows in (self.rows[:-1], [*self.rows, self.rows[1]]):
            with self.assertRaises(ValueError):
                self.summarize(rows)
        pair = next(r for r in self.rows if r["type"] == "chain")
        pair["off"]["count"] -= 1
        with self.assertRaisesRegex(ValueError, "call count"):
            self.summarize(self.rows)

    def test_identical_builds_are_rejected(self):
        hashes = self.rows[0]["sha256"]
        hashes["off"] = hashes["on"]
        with self.assertRaisesRegex(ValueError, "identical"):
            self.summarize(self.rows)


if __name__ == "__main__":
    unittest.main()
