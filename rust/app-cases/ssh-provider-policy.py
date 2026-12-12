#!/usr/bin/env python3
"""Verify that the Front Door rejects effective SSH nodes with invalid host pins.

Build both Front Door binaries with RUST_ANYTHING_REPO pointing at the
isolated --original-root. The original there is an inert exit-77 sentinel.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import tempfile


def provider(payload, **options):
    return {"proxy-providers": {"local": {"type": "inline", "payload": payload, **options}}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opt-in", type=Path, required=True)
    parser.add_argument("--default", type=Path, required=True)
    parser.add_argument("--original-root", type=Path, required=True)
    parser.add_argument("--before", type=Path, help="optional affected opt-in build for the fixture guard")
    args = parser.parse_args()
    front = args.opt_in.resolve(strict=True)
    default = args.default.resolve(strict=True)
    before = args.before.resolve(strict=True) if args.before else None

    cases = Path(__file__).resolve().parent
    harness = runpy.run_path(str(cases / "tailscale-front-policy.py"))
    verify, sentinel = harness["verify"], harness["SENTINEL"]
    original = args.original_root.resolve(strict=True) / "reference/mihomo/bin/mihomo"
    original.parent.mkdir(parents=True, exist_ok=True)
    if original.exists():
        assert not original.is_symlink() and original.read_bytes() == sentinel.encode()
    else:
        with original.open("x") as file:
            file.write(sentinel)
        original.chmod(0o700)

    with (tempfile.TemporaryDirectory(prefix="mahoro-ssh-provider-policy-") as directory,
          socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener):
        work = Path(directory)
        marker, fallback = work / "sentinel", work / "fallback"
        identity = work / "identity"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity],
                       check=True, timeout=10)
        host_pin = identity.with_suffix(".pub").read_text().strip()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        environment = os.environ | {"RUST_ANYTHING_MODE": "native",
                                    "TAILSCALE_POLICY_TRACE": str(marker),
                                    "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        for name in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK",
                     "RUST_ANYTHING_UNIT_CONFIG", "RUST_ANYTHING_UNIT_DAEMON"):
            environment.pop(name, None)
        for binary in (front, default, before):
            if binary is not None:
                verify(binary, environment | {"RUST_ANYTHING_MODE": "old"}, marker, fallback,
                       ["-v"], None, 77)

        bare = {"name": "Selected", "type": "ssh", "server": "127.0.0.1",
                "port": listener.getsockname()[1], "username": "fixture",
                "password": "unused-loopback-password"}
        pinned = bare | {"host-key": [host_pin]}
        dropped = {"override-expr": ['del(.["host-key"])']}
        promoted = {"override-expr": ['.type = "sSh"']}
        invalid_pin = "requires at least one pinned host key"
        negatives = (
            (provider([bare]), invalid_pin),
            (provider([bare | {"host-key": ["malformed"]}]), "SSH host key"),
            (provider([pinned], override=dropped), invalid_pin),
            (provider([bare | {"type": "direct"}], override=promoted), invalid_pin),
        )
        config_file = work / "config.yaml"
        for config, diagnostic in negatives:
            wire = json.dumps(config).encode()
            config_file.write_bytes(wire)
            forms = ((["-f", config_file], None),
                     (["-config", base64.b64encode(wire).decode()], None),
                     (["-f", "-"], wire))
            for inputs, data in forms:
                for mode in ([], ["-t"]):
                    cli = ["-d", work, *inputs, *mode]
                    verify(front, environment, marker, fallback, cli, data, 1, diagnostic)
                    verify(default, environment, marker, fallback, cli, data, 77)
                    if before is not None:
                        verify(before, environment, marker, fallback, cli, data, 77)

        filtered = provider([pinned, bare | {"name": "Skipped", "host-key": ["malformed"]}],
                            filter="^Selected$")
        config_file.write_text(json.dumps(filtered))
        cli = ["-d", work, "-f", config_file, "-t"]
        verify(front, environment, marker, fallback, cli, None, 0)
        verify(default, environment, marker, fallback, cli, None, 77)

        demoted = provider([bare], override={"override-expr": ['.type = "direct"']})
        config_file.write_text(json.dumps(demoted))
        verify(front, environment, marker, fallback, cli, None, 0)
        verify(default, environment, marker, fallback, cli, None, 0)
        assert not select.select([listener], [], [], 0.1)[0], "unexpected setup dial on the SSH listener"
        print("24 terminal SSH provider refusals, 25 disabled fallbacks, "
              "filter and effective non-SSH controls passed with no dial")
        if before is not None:
            print("The affected opt-in build reached the inert original in all 24 refusal cases")


if __name__ == "__main__":
    main()
