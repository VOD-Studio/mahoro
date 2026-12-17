#!/usr/bin/env python3
"""Check enabled and disabled SSH profiles without external network access."""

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
    args = parser.parse_args()
    enabled = args.opt_in.resolve(strict=True)
    default = args.default.resolve(strict=True)
    verify = runpy.run_path(str(Path(__file__).with_name("tailscale-policy.py")))["verify"]
    with (tempfile.TemporaryDirectory(prefix="mahoro-ssh-provider-policy-") as directory,
          socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener):
        work = Path(directory)
        identity = work / "identity"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity],
                       check=True, timeout=10)
        host_pin = identity.with_suffix(".pub").read_text().strip()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        environment = dict(os.environ)
        for name in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK"):
            environment.pop(name, None)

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
                    verify(enabled, environment, cli, data, 1, diagnostic)
                    verify(default, environment, cli, data, 1, "ssh outbound is unavailable")
        filtered = provider([pinned, bare | {"name": "Skipped", "host-key": ["malformed"]}],
                            filter="^Selected$")
        config_file.write_text(json.dumps(filtered))
        cli = ["-d", work, "-f", config_file, "-t"]
        verify(enabled, environment, cli, None, 0)
        verify(default, environment, cli, None, 1, "ssh outbound is unavailable")

        demoted = provider([bare], override={"override-expr": ['.type = "direct"']})
        config_file.write_text(json.dumps(demoted))
        verify(enabled, environment, cli, None, 0)
        verify(default, environment, cli, None, 0)
        assert not select.select([listener], [], [], 0.1)[0], "unexpected setup dial on the SSH listener"
        print("24 terminal SSH provider refusals, 25 disabled checks, "
              "filter and effective non-SSH controls passed with no dial")


if __name__ == "__main__":
    main()
