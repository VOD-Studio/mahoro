#!/usr/bin/env python3
"""Deterministic checks for the benchmark gate; no timing or live daemons."""

import math
from pathlib import Path
import runpy
import unittest

report = runpy.run_path(str(Path(__file__).with_name("benchmark-report.py")))
score, limits = report["score"], report["parse_limits"]


def runs(base, builds):
    rows = []
    for i, build in enumerate(builds):
        # Mihomo must never be the regression baseline. It has no MITM workload.
        reference = {key: 1 for key in base if not key.startswith("mitm_")}
        batch = [{"round": i, "name": name, "metrics": values, "failures": {}}
                 for name, values in (("baseline", base), ("build", build), ("mihomo", reference))]
        rows.extend(batch[i % 3:] + batch[:i % 3])
    return rows


class RegressionGate(unittest.TestCase):
    def test_directions_boundaries_and_reference(self):
        changes = {"size_bytes": 101, "loaded_rss_kib": 106, "cpu_ms": 125,
                   "domain_p50_us": 115, "cache_p99_us": 135, "SS_16_upload_MiB_s": 89,
                   "hosts_qps": 90, "mitm_qps": 80, "reload_ms": 75}
        rows = runs(dict.fromkeys(changes, 100), [changes] * 3)
        result = score(rows, 3, limits([]))
        self.assertEqual({key for key, v in result.items() if v["regression"]},
                         {"loaded_rss_kib", "cpu_ms", "cache_p99_us", "SS_16_upload_MiB_s", "mitm_qps"})
        self.assertEqual(result["mitm_qps"]["change_pct"], -20)
        self.assertNotIn("mihomo", result["mitm_qps"])
        self.assertFalse(any(v["regression"] for v in score(rows, 3, limits([]), quick=True).values()))

    def test_outlier_and_split_vote_do_not_block(self):
        rows = runs({"udp_qps": 100}, [{"udp_qps": qps} for qps in (100, 100, 20, 1)])
        self.assertFalse(score(rows, 4, limits([]))["udp_qps"]["regression"])
        rows = runs({"udp_qps": 100}, [{"udp_qps": qps} for qps in (100, 10, 20, 1)])
        self.assertTrue(score(rows, 4, limits([]))["udp_qps"]["regression"])

    def test_round_pairing_and_zero_resolution(self):
        rows = runs({"cpu_ms": 0}, [{"cpu_ms": 10}] * 3)
        self.assertFalse(score(rows, 3, limits([]))["cpu_ms"]["regression"])
        strict = score(rows, 3, limits(["cpu=0"]))["cpu_ms"]
        self.assertTrue(strict["regression"])
        self.assertIsNone(strict["change_pct"])
        # Pairing by file order instead of round gives only one breach.
        rows = runs({"cache_qps": 100}, [{"cache_qps": n} for n in (80, 160, 240)])
        for row in rows:
            if row["name"] == "baseline":
                row["metrics"] = {"cache_qps": (row["round"] + 1) * 100}
        rows[0], rows[5], rows[7] = rows[7], rows[0], rows[5]
        self.assertEqual(score(rows, 3, limits([]))["cache_qps"]["breaches"], 3)

    def test_three_kernels_rotate_without_a_regression_baseline(self):
        rows = []
        for i, value in enumerate((400, 100, 10)):
            batch = [{"round": i, "name": name, "metrics": {"udp_qps": qps}, "failures": {}}
                     for name, qps in (("mahoro", value), ("mihomo", 2 * value), ("concord", 3 * value))]
            rows.extend(batch[i:] + batch[:i])
        result = score(rows, 3, limits([]), kernels=True)["udp_qps"]
        self.assertEqual(result, {"mahoro": 100, "mihomo": 200, "concord": 300, "category": "throughput"})
        for invalid in ([row for row in rows if row["name"] != "concord"],
                        [*rows[:2], dict(rows[2], metrics={"cpu_ms": 1}), *rows[3:]],
                        [*rows[:2], dict(rows[2], failures={"udp": "timeout"}), *rows[3:]]):
            with self.assertRaises(ValueError):
                score(invalid, 3, limits([]), quick=True, kernels=True)

    def test_four_kernel_results_require_all_four_in_every_round(self):
        rows = [{"round": i, "name": name, "metrics": {"dns_cpu_ms": 10 * j + i}, "failures": {}}
                for i in range(2) for j, name in enumerate(("meow", "mahoro", "concord", "mihomo"))]
        result = score(rows, 2, limits([]), kernels=True, meow=True)["dns_cpu_ms"]
        self.assertEqual(result, {"meow": 0.5, "mahoro": 10.5, "concord": 20.5, "mihomo": 30.5, "category": "cpu"})
        with self.assertRaises(ValueError):
            score(rows[1:], 2, limits([]), quick=True, kernels=True, meow=True)
        with self.assertRaises(ValueError):
            score(rows, 2, limits([]), kernels=True)

    def test_incomplete_or_corrupt_runs_cannot_pass_even_smoke_mode(self):
        rows = runs({"reload_ms": 12}, [{"reload_ms": 13}])
        for invalid in (rows[:2], rows + [rows[0]], [*rows[:2], dict(rows[2], failures={"dns": "timeout"})],
                        [*rows[:2], dict(rows[2], metrics={})],
                        [*rows[:2], dict(rows[2], metrics={"reload_ms": math.nan})]):
            with self.assertRaises(ValueError):
                score(invalid, 1, limits([]), quick=True)
        for option in ("cpu=nan", "tail=inf", "size=-1", "unknown=1", "cpu"):
            with self.assertRaises(ValueError):
                limits([option])


if __name__ == "__main__":
    unittest.main()
