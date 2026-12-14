#!/usr/bin/env python3
"""Verify opt-in Tailscale diagnostics and feature-disabled fallback with an inert original.

Build both Front Door binaries with RUST_ANYTHING_REPO set to the same isolated
fixture directory, or use the root of an isolated source archive.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile


SENTINEL = '#!/bin/sh\nprintf "sentinel\n" >> "$TAILSCALE_POLICY_TRACE"\nexit 77\n'


def verify(binary, environment, marker, fallback, args, data, expected, diagnostic=""):
    marker.unlink(missing_ok=True)
    fallback.unlink(missing_ok=True)
    result = subprocess.run(
        [binary, *args], env=environment, input=data, capture_output=True, timeout=8,
    )
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    assert diagnostic.encode() in result.stdout + result.stderr, result
    assert marker.exists() == (expected == 77), (args, marker.exists())
    assert bool(fallback.read_bytes()) == (expected == 77), (args, fallback)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opt-in", type=Path, required=True)
    parser.add_argument("--default", type=Path, required=True)
    parser.add_argument("--original-root", type=Path, required=True)
    args = parser.parse_args()
    front = args.opt_in.resolve(strict=True)
    default = args.default.resolve(strict=True)
    original = args.original_root.resolve(strict=True) / "reference/mihomo/bin/mihomo"
    original.parent.mkdir(parents=True, exist_ok=True)
    if not original.exists():
        with original.open("x") as file:
            file.write(SENTINEL)
        original.chmod(0o700)
    else:
        assert original.read_bytes() == SENTINEL.encode(), "original path must be the inert fixture"

    with tempfile.TemporaryDirectory(prefix="mahoro-tailscale-policy-") as temp:
        work = Path(temp)
        marker, fallback = work / "marker", work / "fallback"
        environment = dict(os.environ)
        for name in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK",
                     "RUST_ANYTHING_UNIT_CONFIG", "RUST_ANYTHING_UNIT_DAEMON"):
            environment.pop(name, None)
        environment.update({"RUST_ANYTHING_MODE": "native", "TAILSCALE_POLICY_TRACE": str(marker),
                            "RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
        for binary in (front, default):
            # A version request cannot start a daemon even if the build points at the wrong root.
            verify(binary, environment | {"RUST_ANYTHING_MODE": "old"}, marker, fallback, ["-v"], None, 77)

        base = {"proxies": [{
            "name": "Tail", "type": "tailscale", "hostname": "local-test",
            "control-url": "https://127.0.0.1:1", "auth-key": "local-fixture-key",
            "state-dir": "private-state", "ip-version": "ipv4",
        }]}
        cases = []
        for setting, value, diagnostic in [
            ("control-url", "ftp://control.example.test", "Tailscale control-url must be an http or https URL with a host"),
            ("state-dir", str(work / "outside"), "path is not subpath of home directory"),
            ("routing-mark", -1, "invalid Tailscale routing-mark"),
        ]:
            config = {**base, "proxies": [base["proxies"][0].copy()]}
            config["proxies"][0][setting] = value
            cases.append((setting, config, diagnostic))

        node = base["proxies"][0]
        for setting, payload, options, diagnostic in [
            ("inline-payload", [{**node, "control-url": "ftp://control.example.test"}], {},
             "Tailscale control-url must be an http or https URL with a host"),
            ("provider-state", [{**node, "state-dir": str(work / "outside")}], {},
             "path is not subpath of home directory"),
            ("provider-mark", [{**node, "routing-mark": -1}], {},
             "invalid Tailscale routing-mark"),
        ]:
            cases.append((setting, {"proxy-providers": {
                "local": {"type": "inline", "payload": payload, **options},
            }}, diagnostic))

        for setting, config, diagnostic in cases:
            home = work / setting
            home.mkdir()
            config_file = home / "config.yaml"
            wire = json.dumps(config).encode()
            config_file.write_bytes(wire)
            for inputs, data in [
                (["-f", config_file], None),
                (["-config", base64.b64encode(wire).decode()], None),
                (["-f", "-"], wire),
            ]:
                for mode in ([], ["-t"]):
                    cli = ["-d", home, *inputs, *mode]
                    verify(front, environment, marker, fallback, cli, data, 1, diagnostic)
                    verify(default, environment, marker, fallback, cli, data, 77)
            assert not (home / "private-state").exists()
            assert not (work / "outside").exists()
            print(f"{setting}: daemon and validation terminate natively in all three input forms", flush=True)
        for label, config in [
            ("filtered", {"proxy-providers": {"local": {
                "type": "inline", "exclude-filter": "^Skip$",
                "payload": [node, {**node, "name": "Skip", "control-url": "ftp://invalid.test"}],
            }}}),
            ("underlay-accepted", {
                "routing-mark": 73,
                "interface-name": "probe-net",
                "tun": {"enable": True},
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "dialer-proxy": "DIRECT", "tfo": True, "mptcp": True,
                    "routing-mark": 74, "interface-name": "probe-net",
                }],
            }),
            ("provider-dialer-accepted", {"proxy-providers": {"local": {
                "type": "inline", "dialer-proxy": "DIRECT", "payload": [node],
            }}}),
        ]:
            cfg_path = work / f"{label}.yaml"
            cfg_path.write_text(json.dumps(config))
            verify(front, environment, marker, fallback, ["-d", work, "-f", cfg_path, "-t"], None, 0)
            verify(default, environment, marker, fallback, ["-d", work, "-f", cfg_path, "-t"], None, 77)
        assert not (work / "private-state").exists()
        assert not (work / "tailscale").exists()
        print("36 opt-in refusals, 39 expected inert default fallbacks, and 3 native acceptances",
              flush=True)


if __name__ == "__main__":
    main()
