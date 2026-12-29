#!/usr/bin/env python3
"""Missed intervals in endurance measurements must not turn into catch-up traffic."""
from pathlib import Path
import runpy
import time
import unittest

endurance = runpy.run_path(str(Path(__file__).with_name("benchmark-endurance.py")))
ticks, window = endurance["scheduled_ticks"], endurance["WINDOW"]


class Endurance(unittest.TestCase):
    def test_delay_between_windows_skips_expired_slots(self):
        row = {"window": 3}
        start = time.monotonic() - 2 * window - 2.25
        first = next(ticks(start, row))
        self.assertGreaterEqual(first, 2)
        self.assertEqual(row["missed_ticks"], first)
        self.assertGreaterEqual(row["max_tick_lag_s"], 2.25)

    def test_expired_window_emits_no_traffic_and_counts_only_its_own_slots(self):
        row = {"window": 2}
        start = time.monotonic() - 3 * window
        self.assertIsNone(next(ticks(start, row), None))
        self.assertEqual(row["missed_ticks"], window)


if __name__ == "__main__":
    unittest.main()
