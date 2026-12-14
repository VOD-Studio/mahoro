#!/usr/bin/env python3
"""Compare YAML syntax diagnostics in the CLI and External Controller."""

import argparse
import base64
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))

CASES = (
    ("flow-sequence", "mixed-port: [unclosed\n"),
    ("empty-sequence", "mixed-port: ["),
    ("empty-mapping", "mixed-port: {\n"),
    ("node-on-later-line", "# note\nmixed-port: [\n"),
    ("missing-mapping-value", "# note\nmixed-port: {name:\n"),
    ("hidden-delimiter", "mixed-port: [a, # trailing ]\n"),
    ("empty-quoted", 'mixed-port: ["",\n'),
    ("missing-nested-node", "mixed-port: [{foo:\n"),
    ("comment-at-eof", "mixed-port: [a,\n# comment"),
    ("missing-node-before-marker", "# header\nmixed-port: [\n---\nfoo: bar\n"),
    ("inline-eof", "mixed-port: [unclosed"),
    ("second-line", "# first\nmixed-port: [unclosed\n"),
    ("third-line", "# first\n# second\nmixed-port: [unclosed\n"),
    ("multiline-flow", "# header\nmixed-port: [\n  unclosed\n  second\n"),
    ("invalid-first-document", "mixed-port: [\n---\nmixed-port: 0\n"),
    ("separator-before-marker", "mixed-port: [1\n---\nmixed-port: 0\n"),
    ("node-before-marker", "mixed-port: [1, # comment\n---\nmixed-port: 0\n"),
    ("mapping-value-before-marker", "mixed-port: {a:\n---\nmixed-port: 0\n"),
    ("mismatched-sequence", "mixed-port: [1}\n"),
    ("flow-mapping", "mixed-port: {a: 1\n"),
    ("mismatched-mapping", "mixed-port: {a: 1]\n"),
    ("nested-flow", "mixed-port: [{a: 1\n"),
    ("reserved-character", "@bad\n"),
    ("reserved-value", "mixed-port: @bad\n"),
    ("reserved-value-later", "# note\nmixed-port: @bad\n"),
    ("tab-indentation", "dns:\n\tenable: true\n"),
    ("missing-colon", "mixed-port: 0\nredir-port 123\nmode: rule\n"),
    ("wrong-indentation", "dns:\n  enable: true\n  nameserver: []\n ip: true\n"),
    ("unclosed-quote", 'mixed-port: "unclosed\n'),
    ("adjacent-unclosed-quote", '""" :\n'),
    ("adjacent-value", 'mixed-port: "abc"foo\n'),
    ("adjacent-sequence", 'mixed-port: ["abc"foo]\n'),
    ("adjacent-inside-flow", "mixed-port: ['foo'bar]\n"),
    ("malformed-escape", 'mixed-port: "\\xZ1"\n'),
    ("malformed-unicode", '# comment\nmixed-port: "\\u123"\n'),
    ("mapping-inside-value", "foo: a: b\n"),
    ("unknown-escape", 'mixed-port: "\\q"\n'),
    ("unknown-anchor", "mixed-port: *missing\n"),
    ("block-sequence", "- a\nname: b\n"),
    ("missing-node", "mixed-port: }\n"),
    ("control-character", "mixed-port: \x01\n"),
)


def cli_diagnostics(binary, directory, env):
    diagnostics = {}
    for name, text in CASES:
        path = directory / (name + ".yaml")
        payload = text.encode()
        path.write_bytes(payload)
        sources = (
            (["-f", path], None, f"configuration file {path} test failed"),
            (["-f", "-"], payload, "configuration test failed"),
            (["-config", base64.b64encode(payload).decode()], None, "configuration test failed"),
        )
        for flags, input_bytes, last_line in sources:
            result = subprocess.run(
                [binary, "-t", "-d", directory, *flags], input=input_bytes,
                capture_output=True, timeout=8, env=dict(os.environ, **env),
            )
            lines = result.stdout.decode().splitlines()
            assert result.returncode == 1 and len(lines) == 2, (binary, name, result)
            diagnostic = json.loads(lines[0].split(" level=error msg=", 1)[1])
            assert lines[1] == last_line and diagnostic.startswith("yaml: "), (binary, name, lines)
            diagnostics[name, flags[0], input_bytes is not None] = diagnostic
    return diagnostics


def controller_diagnostics(binary, env):
    control, mixed = free_ports(2)
    diagnostics = {}
    with daemon(binary, f"mixed-port: {mixed}\nlog-level: silent\n", control, mixed, env=env):
        for name, payload in CASES:
            status, _, body = request(control, "PUT", "/configs", {"payload": payload})
            assert status == 400, (binary, name, status, body)
            diagnostics[name] = body["message"]
        status, _, configs = request(control, "GET", "/configs")
        assert status == 200 and configs["mixed-port"] == mixed, configs
    return diagnostics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    reference = None
    with tempfile.TemporaryDirectory(prefix="mahoro-yaml-errors-") as directory:
        for binary in (args.original, args.build, args.front_door):
            if not binary:
                continue
            binary = str(Path(binary).resolve())
            fallback = Path(directory, "fallback.log")
            fallback.unlink(missing_ok=True)
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            results = cli_diagnostics(binary, Path(directory), env), controller_diagnostics(binary, env)
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            if reference is not None:
                for expected, actual in zip(reference, results):
                    differences = {key: (expected[key], actual[key]) for key in expected if expected[key] != actual[key]}
                    assert not differences, (binary, differences)
            reference = results
    print(f"YAML syntax parity {len(CASES)}/{len(CASES)} across CLI and control plane")


if __name__ == "__main__":
    main()
