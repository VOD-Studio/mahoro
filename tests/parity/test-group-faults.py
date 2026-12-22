#!/usr/bin/env python3
"""Score known timelines, diff formatting, and isolated cleanup independently of network timing."""

import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("benchmark-group-faults.py")
bench = runpy.run_path(str(SCRIPT))


def trace(exits, bravo_exits=None, *, fault_end=2, latencies=None):
    rows = []
    for i, choice in enumerate(exits):
        bravo = "a" if bravo_exits is None else bravo_exits[i]
        phase = "warmup" if i == 0 else "fault" if i <= fault_end else "restored"
        ms = latencies[i] if latencies is not None else i + 1
        for site, node in zip(bench["SITES"], (choice, bravo)):
            rows.append({
                "site": site,
                "phase": phase,
                "exit": node,
                "error": "TimeoutError" if not node else None,
                "start_ms": (i - 1) * 40,
                "ms": ms,
            })
    return rows


class Recovery(unittest.TestCase):
    def test_recovery_starts_after_last_failure_and_counts_actual_exit_changes(self):
        answer = bench["summarize"](
            trace(["a", None, "a", None, "b", "b", "b"]),
            unaffected_sites=("bravo.test",),
            probes_by_phase={"warmup": {"a": 1}, "fault": {"a": 2, "b": 2}, "restored": {"b": 1}},
        )
        self.assertEqual(
            answer["sites"]["alpha.test"],
            {"status": "recovered", "recovery_ms": 120, "failures": 2, "switches": 1},
        )
        self.assertEqual(
            answer["sites"]["bravo.test"],
            {"status": "no-failure", "recovery_ms": None, "failures": 0, "switches": 0},
        )
        self.assertEqual(answer["fault_sites"]["alpha.test"]["status"], "not-recovered")
        self.assertIsNone(answer["fault_sites"]["alpha.test"]["recovery_ms"])
        self.assertEqual(answer["phases"]["fault"]["errors"], {"TimeoutError": 1})
        self.assertEqual(answer["phases"]["fault"]["probes"], {"a": 2, "b": 2})
        self.assertEqual(answer["phases"]["restored"]["p95_ms"], 7)
        self.assertEqual(answer["unaffected_sites"], ["bravo.test"])
        self.assertEqual(answer["unaffected_site_failures"], 0)

    def test_two_successes_are_not_sustained_recovery(self):
        answer = bench["summarize"](trace(["a", None, "b", "b"]))
        self.assertEqual(answer["sites"]["alpha.test"]["status"], "not-recovered")
        self.assertIsNone(answer["sites"]["alpha.test"]["recovery_ms"])

    def test_distinguishes_no_failure_from_not_recovered_and_fault_window_recovery(self):
        # Alpha fails twice early in fault, then switches to b for 3 successes BEFORE restored.
        events = trace(
            ["a", None, None, "b", "b", "b", "b", "b"],
            bravo_exits=["a", "a", "a", "a", None, "a", "a", "a"],
            fault_end=5,
        )
        answer = bench["summarize"](events, unaffected_sites=("bravo.test",))
        self.assertEqual(
            answer["fault_sites"]["alpha.test"],
            {"status": "recovered", "recovery_ms": 80, "failures": 2, "switches": 1},
        )
        self.assertEqual(
            answer["sites"]["alpha.test"],
            {"status": "recovered", "recovery_ms": 80, "failures": 2, "switches": 1},
        )
        self.assertEqual(answer["fault_sites"]["bravo.test"]["status"], "not-recovered")
        self.assertEqual(answer["sites"]["bravo.test"]["status"], "recovered")
        self.assertEqual(answer["unaffected_site_failures"], 1)

    def test_scores_in_issue_order_not_completion_order(self):
        # First fault request takes 500 ms and fails; later ones finish in 5 ms and succeed.
        events = trace(
            ["a", None, "b", "b", "b"],
            fault_end=4,
            latencies=[10, 500, 5, 6, 7],
        )
        answer = bench["summarize"](events)
        self.assertEqual(answer["fault_sites"]["alpha.test"]["status"], "recovered")
        self.assertEqual(answer["fault_sites"]["alpha.test"]["recovery_ms"], 40)
        # Percentiles only include successful requests (latencies 500 for bravo@1, 5,5,6,6,7,7).
        self.assertEqual(answer["phases"]["fault"]["failures"], 1)
        self.assertEqual(answer["phases"]["fault"]["p50_ms"], 6)
        self.assertEqual(answer["phases"]["fault"]["p99_ms"], 500)

    def test_empty_success_phase_emits_null_percentiles(self):
        events = trace(["a", None, None, "a", "a", "a"], bravo_exits=["a", None, None, "a", "a", "a"])
        answer = bench["summarize"](events)
        self.assertEqual(answer["phases"]["fault"]["failures"], 4)
        self.assertIsNone(answer["phases"]["fault"]["p50_ms"])
        self.assertIsNone(answer["phases"]["fault"]["p95_ms"])
        self.assertIsNone(answer["phases"]["fault"]["p99_ms"])
        self.assertEqual(answer["sites"]["alpha.test"]["switches"], 0)

    def test_compare_runs_and_markdown_report_preserve_policy_differences(self):
        base_summary = bench["summarize"](
            trace(["a", None, None, "a", "a", "a"], fault_end=2),
            unaffected_sites=("bravo.test",),
        )
        cand_summary = bench["summarize"](
            trace(["a", None, "b", "b", "b", "b"], fault_end=4),
            unaffected_sites=("bravo.test",),
        )
        base_row = {
            "group": "url-test", "scenario": "site-reset", "affected_node": "a", "injections": 2,
            "probes": {"a": 4, "b": 4}, "probe_total": 8, **base_summary,
        }
        cand_row = {
            "group": "url-test", "scenario": "site-reset", "affected_node": "a", "injections": 1,
            "probes": {"a": 5, "b": 5}, "probe_total": 10, **cand_summary,
        }
        fallback_row = dict(cand_row, group="fallback")

        diffs = bench["compare_runs"]([base_row], [cand_row, fallback_row])
        self.assertEqual(len(diffs), 2)
        self.assertEqual(diffs[0]["fault_failures"], {"baseline": 2, "candidate": 1, "delta": -1})
        self.assertEqual(diffs[0]["probe_total"], {"baseline": 8, "candidate": 10, "delta": 2})
        self.assertEqual(diffs[0]["sites"]["alpha.test"]["fault_status"], ["not-recovered", "recovered"])
        self.assertFalse(diffs[1]["in_baseline"])
        self.assertTrue(diffs[1]["in_candidate"])

        md_diff = bench["format_markdown_diff"](diffs)
        self.assertIn("site-reset", md_diff)
        self.assertIn("candidate only", md_diff)

        md_report = bench["format_markdown_report"]([base_row, fallback_row])
        self.assertIn("Policy Differences (informational, non-gating)", md_report)
        self.assertIn("url-test → fallback", md_report)

        with tempfile.TemporaryDirectory(prefix="mahoro-fault-report-") as tmp:
            base_path = Path(tmp, "base.json")
            cand_path = Path(tmp, "cand.json")
            base_path.write_text(json.dumps([base_row, fallback_row]))
            cand_path.write_text(json.dumps([cand_row, fallback_row]))
            report_out = subprocess.check_output(
                [sys.executable, str(SCRIPT), "--report", str(base_path)], text=True
            )
            self.assertIn("| url-test | site-reset |", report_out)
            compare_json = json.loads(subprocess.check_output(
                [sys.executable, str(SCRIPT), "--compare", str(base_path), str(cand_path)], text=True
            ))
            self.assertEqual(compare_json[0]["fault_failures"]["delta"], -1)
            compare_md = subprocess.check_output(
                [sys.executable, str(SCRIPT), "--compare", str(base_path), str(cand_path), "--markdown"],
                text=True,
            )
            self.assertIn("| url-test | site-reset | 2 → 1 (-1) |", compare_md)

    def test_allow_smart_skips_when_unsupported_and_includes_when_supported(self):
        args = types.SimpleNamespace(build="fake-mahoro", group=None, allow_smart=True)
        with mock.patch.dict(bench["resolve_groups"].__globals__, {"supports_group": lambda *_: False}):
            self.assertEqual(bench["resolve_groups"](args), ["url-test", "fallback"])
        with mock.patch.dict(bench["resolve_groups"].__globals__, {"supports_group": lambda *_: True}):
            self.assertEqual(bench["resolve_groups"](args), ["url-test", "fallback", "smart"])

        explicit = types.SimpleNamespace(build="fake-mahoro", group=["smart"], allow_smart=False)
        with mock.patch.dict(bench["resolve_groups"].__globals__, {"supports_group": lambda *_: False}):
            with self.assertRaises(SystemExit):
                bench["resolve_groups"](explicit)

    def test_failed_run_cleans_up_daemon_process_and_temp_home(self):
        # Spawn a long-lived child via ctl["daemon"] and abort inside the context; verify
        # the child process is terminated and the temporary home directory is removed.
        ctl = bench["ctl"]
        control, mixed = ctl["free_ports"](2)
        helper_script = (
            "import http.server, json, sys\n"
            "port, mixed = int(sys.argv[1]), int(sys.argv[2])\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        body = json.dumps({'mixed-port': mixed}).encode()\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            "    def log_message(self, *_): pass\n"
            "http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()\n"
        )
        observed_home = None
        observed_proc = None
        with self.assertRaises(RuntimeError):
            with ctl["daemon"](
                sys.executable,
                "{}",
                control,
                mixed,
                with_process=True,
                command=lambda py, _home, _cfg: [py, "-c", helper_script, str(control), str(mixed)],
            ) as (home, proc):
                observed_home = home
                observed_proc = proc
                self.assertIsNone(proc.poll())
                raise RuntimeError("simulated fault harness failure")
        self.assertIsNotNone(observed_proc)
        self.assertIsNotNone(observed_proc.poll())
        self.assertFalse(observed_home.exists())


if __name__ == "__main__":
    unittest.main()
