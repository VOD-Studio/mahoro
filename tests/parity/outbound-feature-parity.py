#!/usr/bin/env python3
"""Compare build profiles and config intake on loopback."""

import argparse
import base64
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
CONTROLLER = runpy.run_path(str(CASES / "controller-parity.py"))
DEFAULT = {"wireguard", "easytier", "masque", "openvpn"}
PROFILES = {"minimal": set(), "default": DEFAULT, "selected": DEFAULT | {"tailscale", "ssh"}}


def nodes(work):
    identity = runpy.run_path(str(CASES / "masque-h2-parity.py"))["identity"]
    cert, _, public, _ = identity(work, "server.test", "prime256v1")
    private = identity(work, "client.test", "prime256v1")[3]
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / "host"],
                   timeout=10, check=True)
    peer = {"server": "127.0.0.1", "port": 1}
    return {
        "wireguard": {**peer, "ip": "10.173.0.2/32", "private-key": base64.b64encode(os.urandom(32)).decode(),
                      "public-key": base64.b64encode(os.urandom(32)).decode()},
        "easytier": {"network-name": "local-switch-test", "hostname": "local-one", "ipv4": "10.144.0.2/24",
                     "peers": ["tcp://127.0.0.1:1"],
                     "no-listener": True, "network-secret": "local-fixture"},
        "masque": {**peer, "network": "h2", "ip": "10.231.56.2", "uri": "https://masque.test/",
                   "private-key": private, "public-key": base64.b64encode(public.read_bytes()).decode()},
        "openvpn": {**peer, "ca": cert.read_text(), "cipher": "AES-256-GCM", "username": "local",
                    "password": "fixture", "proto": "udp"},
        "ssh": {**peer, "host-key": [(work / "host.pub").read_text().strip()],
                "username": "local", "password": "fixture"},
        "tailscale": {"hostname": "local-test", "control-url": "https://127.0.0.1:1",
                      "auth-key": "local-fixture-key", "state-dir": "local-state"},
        "zerotier": {"network": "123456789abcdef0"},
    }


def verify(build, reference, profile, work):
    env = dict(os.environ)
    for key in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK"):
        env.pop(key, None)

    def run(binary, arguments, data, expected, diagnostic=""):
        result = subprocess.run([binary, *arguments], input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=10, env=env)
        assert result.returncode == expected, (binary.name, result.returncode, expected, result.stdout[-350:])
        assert diagnostic.encode() in result.stdout, (diagnostic, result.stdout[-350:])

    enabled = PROFILES[profile]
    definitions = nodes(work)
    checks = 0
    for kind, fields in definitions.items():
        home = work / kind
        home.mkdir()
        node = {"name": "Test", "type": kind, **fields}
        for inline in (False, True):
            config = ({"proxy-providers": {"local": {"type": "inline", "payload": [node]}}}
                      if inline else {"proxies": [node]})
            path = home / "config.yaml"
            wire = json.dumps(config).encode()
            path.write_bytes(wire)
            inputs = [(["-f", path], None), (["-f", "-"], wire),
                      (["-config", base64.b64encode(wire).decode()], None)]
            run(reference, ["-d", home, "-t", "-f", path], None, 0)
            for args, data in inputs:
                params = ["-d", home, *args]
                if kind in enabled:
                    run(build, [*params, "-t"], data, 0)
                else:
                    for extra in (["-t"], []):
                        run(build, [*params, *extra], data, 1, kind + " outbound is unavailable")
                checks += 1
            if kind in enabled:
                for binary in (build,):
                    mixed, controller = CONTROLLER["free_ports"](2)
                    body = json.dumps({"mixed-port": mixed, **config})
                    with CONTROLLER["daemon"](str(binary), body, controller, mixed, env=env):
                        endpoint = "/providers/proxies/local" if inline else "/proxies/Test"
                        status, _, response = CONTROLLER["request"](controller, "GET", endpoint)
                        assert status == 200, (kind, endpoint, status)
                        proxy = response["proxies"][0] if inline else response
                        assert proxy["name"] == "Test", kind
        print(f"{profile} {kind}: {'native' if kind in enabled else 'disabled'} top-level and inline passed", flush=True)
    print(f"{profile}: {checks} input forms passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, required=True)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-outbound-features-") as directory:
        verify(args.build.resolve(strict=True),
               args.original.resolve(strict=True), args.profile, Path(directory))


if __name__ == "__main__":
    main()
