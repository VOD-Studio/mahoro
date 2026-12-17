#!/usr/bin/env python3
"""Exercise TrustTunnel TLS identities and ECH in both directions against pinned Mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import tempfile


CASES = Path(__file__).resolve().parent
quic = runpy.run_path(str(CASES / "trusttunnel-quic-inbound-parity.py"))
tuic = runpy.run_path(str(CASES / "tuic-inbound-parity.py"))
daemon, free_ports, serving = (quic[key] for key in ("daemon", "free_ports", "serving"))
LOCAL, SERVER, TARGET, tcp, vision = (quic[key] for key in ("LOCAL", "SERVER", "TARGET", "tcp", "vision"))


def exercise(server, clients, cert, key, inbound, outbound, banner, echo6):
    ctl, mixed, port = free_ports(3)
    config = {
        "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
        "hosts": {TARGET: LOCAL}, "rules": quic["cases"]["FORWARD"],
        "listeners": [quic["listener_config"](port, ["tcp", "udp"], **inbound)],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-tls-") as home:
        fallback = Path(home, "fallback.log")
        with daemon(server, json.dumps(config), ctl, mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for client in clients:
                for h3 in (False, True):
                    with serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["PlainEcho"])) as echo:
                        tcp["exercise"](
                            client, ctl, port, echo, banner, echo6, cert, quic=h3, proxy_options=outbound,
                        )
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--ech", action="store_true", help="also test ECH and ECH with mutual TLS")
    args = parser.parse_args()
    binaries = [str(Path(path).resolve(strict=True))
                for path in (args.original, args.build, args.front_door) if path]
    original = binaries[0]
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-certs-"))
        cert, key, fingerprint = vision["make_cert"](folder, "server", cn=SERVER, san=f"DNS:{SERVER}")
        identity, secret, _ = tuic["make_cert"](folder, "client", eku="clientAuth")
        banner = stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["BannerEcho"])))
        echo6 = stack.enter_context(serving(tcp["EchoV6"](("::1", 0), vision["PlainEcho"])))
        client_auth = {"client-auth-cert": identity.read_text()}
        client_key = {"certificate": identity.read_text(), "private-key": secret.read_text()}
        profiles = [("mTLS", client_auth, client_key)]
        if args.ech:
            config, keys = vision["generate_ech_keypair"](original, "public.trusttunnel.test")
            ech_server = {"ech-key": keys}
            ech_client = {"ech-opts": {"enable": True, "config": config}}
            profiles += [
                ("ECH", ech_server, ech_client),
                ("mTLS+ECH", client_auth | ech_server, client_key | ech_client),
            ]
        for label, inbound, outbound in profiles:
            for server in binaries:
                clients = binaries if server == original else [original]
                print(f"TrustTunnel {label} server {server}", flush=True)
                exercise(server, clients, cert, key, inbound, outbound | {"fingerprint": fingerprint}, banner, echo6)


if __name__ == "__main__":
    main()
