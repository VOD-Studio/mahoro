#!/usr/bin/env python3
"""Coverage checks and a real, dependency-free Cargo failure/recovery fixture."""

from itertools import combinations
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).with_name("feature-combinations.py").resolve()
matrix = runpy.run_path(str(SCRIPT))


class FeatureCombinations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packages = matrix["workspace_features"]()
        cls.shards, cls.exclusions = matrix["plan"](cls.packages)
        cls.cases = [case for shard in cls.shards.values() for case in shard]

    def test_unique_profiles_with_implications_and_default_removals(self):
        self.assertEqual(len(self.cases), len({c.key for c in self.cases}))
        cli = {c.features: c.kind for c in self.cases
               if c.package == "mahoro-cli" and c.target == matrix["LINUX"]}
        self.assertIn((), cli)
        self.assertIn(("mitm",), cli)
        self.assertIn(("mitm", "mitm-script"), cli)
        self.assertNotIn(("mitm-script",), cli)
        self.assertIn(("low-memory", "mitm"), cli)
        self.assertIn(("low-memory", "mitm", "mitm-script"), cli)
        defaults = set(self.packages["mahoro-cli"]["default"])
        self.assertIn(tuple(sorted(defaults - {"mitm-script"})), cli)
        self.assertIn(tuple(sorted(defaults - {"mitm", "mitm-script"})), cli)
        self.assertNotIn(tuple(sorted(defaults)), cli)

    def test_all_singles_and_pairs_have_a_target_or_a_reason(self):
        for package, graph in self.packages.items():
            profiles = [c.features for c in self.cases if c.package == package
                        and c.kind in {"single", "pair"}]
            features = sorted(graph.keys() - {"default"})
            for feature in features:
                self.assertTrue(any(c.package == package and c.kind == "single"
                                    and feature in c.features for c in self.cases), (package, feature))
            for pair in combinations(features, 2):
                if pair == ("android-cmfa", "controller-ech"):
                    self.assertTrue(any(package in r and ",".join(pair) in r and "OpenSSL" in r
                                        for r in self.exclusions), package)
                else:
                    self.assertTrue(any(set(pair).issubset(fs) for fs in profiles), (package, pair))

    def test_shards_preserve_target_boundaries(self):
        for name, cases in self.shards.items():
            self.assertEqual(len({c.target for c in cases}), 1, name)
            for case in cases:
                self.assertEqual("android-cmfa" in case.features, case.target == matrix["ANDROID"])
                self.assertEqual(bool({"controller-ech", "openssl-ech"}.intersection(case.features)),
                                 name == "ech")
                if "proto-faketcp" in case.features:
                    self.assertIn(case.target, (matrix["LINUX"], matrix["ANDROID"]))

    def test_compile_error_reports_replay_command_and_does_not_cancel_next_check(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text(
                '[package]\nname="probe"\nversion="0.1.0"\nedition="2024"\n[features]\nbroken=[]\n')
            (root / "Cargo.lock").write_text('version=4\n[[package]]\nname="probe"\nversion="0.1.0"\n')
            (root / "src").mkdir()
            (root / "src/lib.rs").write_text('#[cfg(feature="broken")] compile_error!("bad feature");')
            report = root / "summary"
            # Capture the intentional compiler diagnostic and Actions annotations as well.
            probe = '''
import runpy, subprocess, sys
from pathlib import Path
module = runpy.run_path(sys.argv[1])
version = subprocess.check_output(["rustc", "-vV"], text=True)
target = next(line.split()[1] for line in version.splitlines() if line.startswith("host:"))
cases = [module["Case"](target, "probe", fs, "single", fs) for fs in [("broken",), ()]]
sys.exit(module["check"](cases, Path.cwd()))
'''
            result = subprocess.run([sys.executable, "-c", probe, str(SCRIPT)], cwd=root,
                                    env=dict(os.environ, GITHUB_STEP_SUMMARY=str(report),
                                             CARGO_TARGET_DIR=str(root / "target")),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("bad feature", result.stderr)
            self.assertIn("::error::", result.stdout)
            failed, passed = report.read_text().splitlines()[-2:]
            self.assertIn("FAIL", failed)
            self.assertIn(":probe:broken", failed)
            self.assertIn("cargo check --locked --offline", failed)
            self.assertIn("--no-default-features --features broken", failed)
            self.assertIn("PASS", passed)
            self.assertIn(":probe:-", passed)


if __name__ == "__main__":
    unittest.main()
