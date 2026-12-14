#!/usr/bin/env python3
"""Check provider decoding, validation order and retained state after failed reloads."""

import argparse
import itertools
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


normalized_output = runpy.run_path(str(Path(__file__).with_name("cli-flags-parity.py")))["normalized_output"]
CONTROLLER = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
PROXY = {"type": "inline", "payload": [{"type": "direct", "name": "D"}]}
RULE = {"type": "inline", "behavior": "domain", "payload": ["test.local"]}


def definitions(proxy):
    base = PROXY if proxy else RULE
    yield {}
    yield {"type": None}
    yield {"type": False, "url": False, "interval": "bad", "size-limit": {}}
    yield {"type": "inline"}
    yield {"type": "bad"}
    yield {"type": "file", "path": "../outside-home"}
    keys = "type path url proxy interval size-limit payload header".split()
    if proxy:
        keys += "filter exclude-filter exclude-type dialer-proxy age-secret-key health-check override".split()
    else:
        keys += "behavior format path-in-bundle".split()
    values = [
        None, False, "", 23, 1.5, "bad", [], {}, [False], [1], [{}],
        {"T": ["hello", False]}, {"T": "hello"},
    ]
    for key, value in itertools.product(keys, values):
        yield base | {key: value}
    if not proxy:
        return
    for section, fields in (
        ("health-check", "enable url interval timeout lazy expected-status"),
        ("override", "tfo mptcp udp udp-over-tcp up down dialer-proxy skip-cert-verify "
                     "name-cert-verify interface-name routing-mark ip-version additional-prefix "
                     "additional-suffix proxy-name override-expr"),
    ):
        values = [None, False, "", 23, 1.5, "bad", [], {}, [False], [{}], ["hello"]]
        for key, value in itertools.product(fields.split(), values):
            yield base | {section: {key: value}}


def cases():
    for group in ("rule-providers", "proxy-providers"):
        proxy = group == "proxy-providers"
        for provider in definitions(proxy):
            yield {group: {"test": provider}}
        for provider in (
            {"type": "bad", "behavior": "domain"},
            {"type": False, "behavior": "domain"},
            {"type": "inline", "payload": ["x"], "behavior": "domain", "health-check": {}},
        ):
            for extra in (
                {"rules": ["invalid"]}, {"listeners": [{"type": "bad"}]},
                {"hosts": {"example.test": False}}, {"dns": {"nameserver": ["bad://bad"]}},
            ):
                yield {group: {"test": provider}, **extra}
    for extra in (
        {"payload": [None]}, {"payload": [None, *PROXY["payload"]]},
        {"payload": [PROXY["payload"][0] | {"tfo": None}]},
        {"header": {"X-Test": None}}, {"header": {"X-Test": [None]}},
        {"health-check": {"enable": False, "expected-status": "unknown"}},
        {"health-check": {"enable": True, "expected-status": "204/200-299"}},
        {"health-check": {"interval": "50%", "lazy": "text"}},
        {"age-secret-key": "# just a comment"},
        {"age-secret-key": "# ignored\nnot-an-identity"},
        {"filter": "["}, {"exclude-filter": "("},
        {"override": {"proxy-name": [{"pattern": "[", "target": "Y"}]}},
        {"override": {"proxy-name": [{"pattern": False, "target": False}]}},
        {"OVERRIDE": {"Routing-Mark": "bad", "udp": "no"}},
    ):
        yield {"proxy-providers": {"test": PROXY | extra}}


def check(binary, home, fallback, expected):
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    ctl, mixed = CONTROLLER["free_ports"](2)
    request = CONTROLLER["request"]
    base = json.dumps({"mixed-port": mixed, "log-level": "silent",
                       "rule-providers": {"keep": RULE}, "proxy-providers": {"keep": PROXY}})
    results = []
    rejected = 0
    with CONTROLLER["daemon"](binary, base, ctl, mixed, home=home, env=env):
        keep = request(ctl, "GET", "/providers/rules")
        assert keep[0] == 200 and "keep" in keep[2]["providers"]
        for index, config in enumerate(cases()):
            payload = json.dumps(config)
            out = subprocess.run(
                [binary, "-d", str(home), "-t", "-f", "-"],
                text=True, input=payload, capture_output=True, env={**os.environ, **env}, timeout=10,
            )
            assert not out.stderr and out.returncode in (0, 1), (binary, payload, out)
            errors = [json.loads(line.split(" level=error msg=", 1)[1])
                      for line in out.stdout.splitlines() if " level=error msg=" in line]
            assert len(errors) == out.returncode, (binary, payload, out)
            body = None
            if errors:
                status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
                assert status == 400 and set(body) == {"message"}, (binary, payload, status, body)
                assert request(ctl, "GET", "/providers/rules") == keep, (binary, payload)
                rejected += 1
            if fallback.exists() and fallback.stat().st_size:
                raise AssertionError((binary, payload, "unexpected fallback"))
            result = normalized_output(out.stdout), body
            if expected is not None:
                assert result == expected[index], (binary, payload, result, expected[index])
            results.append(result)
    print(f"{binary}: {len(results)} provider configurations and {rejected} rejected reloads passed",
          flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", required=True)
    parser.add_argument("--front-door", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-providers-") as directory:
        root = Path(directory).resolve()
        home = root / "home"
        home.mkdir()
        fallback = root / "fallback.log"
        expected = check(args.original, home, fallback, None)
        for binary in (args.build, args.front_door):
            check(binary, home, fallback, expected)


if __name__ == "__main__":
    main()
