#!/usr/bin/env python3
"""Compare outbound build profiles, config intake and exact fallback counts on loopback.

Use an inert executable as the Front Door's original. Place the pinned reference
at a distinct path for the independent configuration checks. The original path
must point into a private fixture directory or isolated mount namespace.
"""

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
SENTINEL = runpy.run_path(str(CASES / "tailscale-front-policy.py"))["SENTINEL"]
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


def verify(build, front, reference, profile, work):
    log = work / "fallback.log"
    marker = work / "marker"
    env = dict(os.environ)
    for key in ("RUST_ANYTHING_UNIT_DAEMON", "RUST_ANYTHING_UNIT_CONFIG", "SAFE_PATHS", "SKIP_SAFE_PATH_CHECK"):
        env.pop(key, None)
    env.update(RUST_ANYTHING_MODE="native", RUST_ANYTHING_FALLBACK_LOG=str(log), TAILSCALE_POLICY_TRACE=str(marker))

    def counts():
        return tuple(len(path.read_text().splitlines()) if path.exists() else 0 for path in (log, marker))

    def run(binary, arguments, data, expected, diagnostic="", original=False):
        before = counts()
        result = subprocess.run([binary, *arguments], input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=10,
                                env=env | {"RUST_ANYTHING_MODE": "old"} if original else env)
        assert result.returncode == expected, (binary.name, result.returncode, expected, result.stdout[-350:])
        assert diagnostic.encode() in result.stdout, (diagnostic, result.stdout[-350:])
        delta = tuple(b - a for a, b in zip(before, counts()))
        assert delta == ((1, 1) if expected == 77 else (0, 0)), (binary.name, expected, delta)

    run(front, ["-v"], None, 77, original=True)
    log.unlink()
    marker.unlink()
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
                    run(front, [*params, "-t"], data, 0)
                else:
                    for extra in (["-t"], []):
                        run(build, [*params, *extra], data, 1, kind + " outbound is unavailable")
                        run(front, [*params, *extra], data, 77)
                checks += 1
            if kind in enabled:
                for binary in (build, front):
                    mixed, controller = CONTROLLER["free_ports"](2)
                    before = counts()
                    body = json.dumps({"mixed-port": mixed, **config})
                    with CONTROLLER["daemon"](str(binary), body, controller, mixed, env=env):
                        endpoint = "/providers/proxies/local" if inline else "/proxies/Test"
                        status, _, response = CONTROLLER["request"](controller, "GET", endpoint)
                        assert status == 200, (kind, endpoint, status)
                        proxy = response["proxies"][0] if inline else response
                        assert proxy["name"] == "Test", kind
                    assert counts() == before, (kind, inline, before, counts())
        print(f"{profile} {kind}: {'native' if kind in enabled else 'disabled'} top-level and inline passed", flush=True)
    expected = 12 * (len(definitions) - len(enabled))
    assert counts() == (expected, expected), counts()
    print(f"{profile}: {checks} input forms, {expected} expected Front Door fallbacks, 0 unexpected", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, required=True)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--original-root", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--front-door", type=Path, required=True)
    args = parser.parse_args()
    sentinel = args.original_root.resolve(strict=True) / "reference/mihomo/bin/mihomo"
    sentinel.parent.mkdir(parents=True, exist_ok=True)
    if not sentinel.exists():
        with sentinel.open("x") as handle:
            handle.write(SENTINEL)
        sentinel.chmod(0o700)
    assert sentinel.read_bytes() == SENTINEL.encode(), "expected an inert original"
    with tempfile.TemporaryDirectory(prefix="mahoro-outbound-features-") as directory:
        verify(args.build.resolve(strict=True), args.front_door.resolve(strict=True),
               args.original.resolve(strict=True), args.profile, Path(directory))


if __name__ == "__main__":
    main()
