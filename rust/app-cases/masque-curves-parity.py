#!/usr/bin/env python3
"""Replay P-521 and P-224 MASQUE compatibility in a Linux network namespace."""

import argparse
from contextlib import ExitStack, contextmanager
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parents[1] / "reference/mihomo"


def build_relay(directory, mode):
    relay = directory / f"relay-{mode}"
    subprocess.run(["go", "build", "-mod=readonly", "-o", relay, CASES / "fixtures" / f"masque-{mode}-relay.go"],
                   cwd=REFERENCE, check=True, timeout=60)
    return relay


@contextmanager
def tcp_peer(h2):
    far = h2["FAR"][0]
    with ExitStack() as stack:
        fd = stack.enter_context(h2["tun"]())
        echo = stack.enter_context(socketserver.ThreadingTCPServer((far, 0), h2["TcpEcho"]))
        echo.daemon_threads = True
        target = stack.enter_context(h2["serving"](echo))
        yield fd, far, target


def exchange_tls12(binary, h2, relay, client, server, fd, far, target, fallback, *, signature=None):
    ctl, mixed = h2["free_ports"](2)
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with h2["relay"](relay, server, client, fd, tls12=True, tls12_signature=signature) as (port, _):
        config = h2["config"](mixed, port, client, server)
        with h2["daemon"](binary, config, ctl, mixed, env=env):
            h2["exchange_tcp"](mixed, far, target)


def exercise_p224(binary, cases, relays, directory):
    h2, h3 = cases["h2"], cases["h3"]
    identity = h2["identity"]
    legacy_client = identity(directory, "client-224", "secp224r1")
    legacy_server = identity(directory, "relay-224", "secp224r1")
    modern_client = identity(directory, "client-256", "P-256")
    modern_server = identity(directory, "relay-256", "P-256")
    fallback = directory / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with tcp_peer(h2) as (fd, far, target):
        for signature in ("sha256", "sha384", "sha512"):
            exchange_tls12(
                binary, h2, relays["h2"], legacy_client, legacy_server, fd, far, target, fallback,
                signature=signature,
            )

        for mode, case in cases.items():
            ctl, mixed = h2["free_ports"](2)
            with case["relay"](relays[mode], modern_server, legacy_client, fd, empty_client_cert=True) as (port, _):
                config = case["config"](mixed, port, legacy_client, modern_server)
                with h2["daemon"](binary, config, ctl, mixed, env=env):
                    h2["exchange_tcp"](mixed, far, target)

        ctl, mixed = h2["free_ports"](2)
        with h3["relay"](relays["h3"], modern_server, legacy_client, fd) as (port, _):
            config = h3["config"](mixed, port, legacy_client, modern_server)
            with h2["daemon"](binary, config, ctl, mixed, env=env):
                h2["exchange_tcp"](mixed, far, target, accepted=False)

        for skip in (False, True):
            ctl, mixed = h2["free_ports"](2)
            with h3["relay"](relays["h3"], modern_server, modern_client, fd) as (port, _):
                config = h3["config"](mixed, port, modern_client, legacy_server, **{"skip-cert-verify": skip})
                with h2["daemon"](binary, config, ctl, mixed, env=env):
                    h2["exchange_tcp"](mixed, far, target, accepted=skip)

    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(
        f"{binary}: P-224 TLS 1.2 mTLS, TLS 1.3 optional and required client authentication, "
        "and enforced and skipped peer pins passed", flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--curve", required=True, choices=("P-224", "P-521"))
    parser.add_argument("--build", default=str(REFERENCE / "bin/mihomo"))
    args = parser.parse_args()
    binary = str(Path(args.build).resolve())
    modes = ("h2", "h3") if args.curve == "P-224" else ("h2", "h3", "l4")
    cases = {mode: runpy.run_path(str(CASES / f"masque-{mode}-parity.py")) for mode in modes}
    with tempfile.TemporaryDirectory(prefix="mahoro-masque-curves-") as directory:
        directory = Path(directory)
        relays = {mode: build_relay(directory, mode) for mode in modes}
        if args.curve == "P-224":
            exercise_p224(binary, cases, relays, directory)
        else:
            identity = cases["h2"]["identity"]
            client = identity(directory, "client-521", "P-521")
            server = identity(directory, "relay-521", "P-521")
            foreign = identity(directory, "wrong-pin", "P-256")
            fallback = directory / "fallback.log"
            for mode in modes:
                cases[mode]["exercise"](binary, relays[mode], client, server, foreign, fallback)
            with tcp_peer(cases["h2"]) as (fd, far, target):
                for signature in ("sha256", "sha384", "sha512"):
                    exchange_tls12(
                        binary, cases["h2"], relays["h2"], client, server, fd, far, target, fallback,
                        signature=signature,
                    )
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            print(f"{binary}: P-521 HTTP/2 TLS 1.2 mutual authentication passed", flush=True)


if __name__ == "__main__":
    main()
