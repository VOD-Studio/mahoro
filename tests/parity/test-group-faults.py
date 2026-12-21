#!/usr/bin/env python3
"""Score a known timeline independently of network timing."""

from pathlib import Path
import runpy
import unittest


bench = runpy.run_path(str(Path(__file__).with_name("benchmark-group-faults.py")))


def trace(exits):
    return [{"site": site, "phase": "warmup" if i == 0 else "fault" if i <= 2 else "restored",
             "exit": node, "error": "timeout" if not node else None, "start_ms": (i - 1) * 40, "ms": i + 1}
            for i, choice in enumerate(exits) for site, node in zip(bench["SITES"], (choice, "a"))]


class Recovery(unittest.TestCase):
    def test_recovery_starts_after_last_failure_and_counts_actual_exit_changes(self):
        answer = bench["summarize"](trace(["a", None, "a", None, "b", "b", "b"]))
        self.assertEqual(answer["sites"]["alpha.test"],
                         {"status": "recovered", "recovery_ms": 120, "failures": 2, "switches": 1})
        self.assertEqual(answer["sites"]["bravo.test"],
                         {"status": "no-failure", "recovery_ms": None, "failures": 0, "switches": 0})
        self.assertEqual(answer["phases"]["fault"]["errors"], {"timeout": 1})
        self.assertEqual(answer["phases"]["restored"]["p95_ms"], 7)

    def test_two_successes_are_not_sustained_recovery(self):
        answer = bench["summarize"](trace(["a", None, "b", "b"]))
        self.assertEqual(answer["sites"]["alpha.test"]["status"], "not-recovered")
        self.assertIsNone(answer["sites"]["alpha.test"]["recovery_ms"])


if __name__ == "__main__":
    unittest.main()
