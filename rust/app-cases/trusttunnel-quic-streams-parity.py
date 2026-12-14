#!/usr/bin/env python3
"""Check the named TrustTunnel listener's HTTP/3 transport parameters, concurrent streams and 0-RTT."""

import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
quic = runpy.run_path(str(CASES / "trusttunnel-quic-inbound-parity.py"))
tuic = runpy.run_path(str(CASES / "tuic-inbound-parity.py"))
daemon, free_ports, serving = (quic[key] for key in ("daemon", "free_ports", "serving"))
LOCAL, SERVER, vision = (quic[key] for key in ("LOCAL", "SERVER", "vision"))


def exercise(binary, cert, key, banner, probe, identity=()):
    ctl, mixed, port = free_ports(3)
    options = {}
    if identity:
        options = {"client-auth-type": "require-and-verify", "client-auth-cert": identity[0].read_text()}
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
        "listeners": [quic["listener_config"](port, ["udp"], **options)],
        "rules": quic["cases"]["FORWARD"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-streams-") as home:
        fallback = Path(home, "fallback.log")
        with daemon(binary, json.dumps(config), ctl, mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            subprocess.run(
                [probe, f"{LOCAL}:{port}", SERVER, cert, f"{LOCAL}:{banner}", *identity],
                check=True, timeout=32,
            )
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    profile = "mTLS" if identity else "TLS"
    print(f"{binary}: TrustTunnel QUIC {profile} stream checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-streams-cert-") as folder:
        probe = Path(folder, "probe")
        subprocess.run(
            ["go", "build", "-o", probe, CASES / "fixtures/trusttunnel-quic-streams.go"],
            cwd=CASES.parents[1] / "reference/mihomo", check=True,
        )
        cert, key, _ = vision["make_cert"](folder, "server", cn=SERVER, san=f"DNS:{SERVER}")
        client_cert, client_key, _ = tuic["make_cert"](folder, "client", eku="clientAuth")
        with serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["BannerEcho"])) as banner:
            for binary in filter(None, (args.original, args.build, args.front_door)):
                for identity in ((), (client_cert, client_key)):
                    exercise(str(Path(binary).resolve(strict=True)), cert, key, banner, probe, identity)


if __name__ == "__main__":
    main()
