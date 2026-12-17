#!/usr/bin/env python3
"""Compare provider type diagnostics and failed reloads against the pinned daemon."""

import argparse
import json
from pathlib import Path
import runpy
import subprocess


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))


def exercise(binary):
    ctl, mixed = controller["free_ports"](2)
    request = controller["request"]
    base = f"mixed-port: {mixed}\nlog-level: silent\n"

    def rule_config(behavior="domain", format_name="", vehicle="inline"):
        return base + (
            "rule-providers:\n  sample:\n"
            f"    type: {json.dumps(vehicle)}\n"
            f"    behavior: {json.dumps(behavior)}\n"
            f"    format: {json.dumps(format_name)}\n"
            "    payload: ['example.test']\n"
        )

    cases = (
        (rule_config(behavior=""), "unsupported behavior type: "),
        (rule_config(behavior="DOMAIN", format_name="json"), "unsupported behavior type: DOMAIN"),
        (rule_config(format_name="json", vehicle="compatible"), "unsupported format type: json"),
        (rule_config(format_name=" YAML"), "unsupported format type:  YAML"),
        (rule_config(vehicle="compatible"), "unsupported vehicle type: compatible"),
        (
            base + "proxy-providers:\n  sample:\n    type: compatible\n",
            "parse proxy provider sample error: unsupport vehicle type: compatible",
        ),
    )
    with controller["daemon"](binary, rule_config(), ctl, mixed) as home:
        before = request(ctl, "GET", "/providers/rules")
        assert before[0] == 200 and "sample" in before[2]["providers"]
        path = home / "validate.yaml"
        for config, expected in cases:
            path.write_text(config)
            result = subprocess.run(
                [binary, "-d", str(home), "-t", "-f", str(path)],
                capture_output=True, text=True, timeout=10,
            )
            diagnostic = result.stdout + result.stderr
            assert result.returncode == 1, result
            assert any(
                line.endswith(f" level=error msg={json.dumps(expected)}")
                for line in diagnostic.splitlines()
            ), diagnostic

            status, _, body = request(ctl, "PUT", "/configs", {"payload": config})
            assert status == 400 and body["message"] == expected, (status, body, expected)
            assert request(ctl, "GET", "/providers/rules") == before
    print(f"{binary}: provider type validation and reload parity {len(cases)}/{len(cases)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    for binary in (args.original, args.build):
        if binary:
            exercise(str(Path(binary).resolve()))


if __name__ == "__main__":
    main()
