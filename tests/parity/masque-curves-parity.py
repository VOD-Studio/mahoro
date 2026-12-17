#!/usr/bin/env python3
"""Replay MASQUE TLS certificates, key exchange and ciphers in a Linux network namespace."""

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
    subprocess.run(["go", "build", "-mod=readonly", "-o", relay, CASES.parent / "fixtures" / f"masque-{mode}-relay.go"],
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


def exercise_key_exchange(binary, cases, relays, directory):
    h2 = cases["h2"]
    classical = (("X25519", 29), ("P-256", 23), ("P-384", 24), ("P-521", 25))
    hybrid = (("X25519MLKEM768", 4588), ("SecP256r1MLKEM768", 4587), ("SecP384r1MLKEM1024", 4589))
    client = h2["identity"](directory, "client", "P-256")
    server = h2["identity"](directory, "relay", "P-256")
    fallback = directory / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with tcp_peer(h2) as (fd, far, target):
        for mode, tls12, groups in (
            ("h2", True, classical),
            ("h2", False, hybrid + classical),
            ("h3", False, hybrid + classical),
        ):
            case = cases[mode]
            options = {"tls12": True} if tls12 else {}
            version = "1.2" if tls12 else "1.3"
            for name, group in groups:
                ctl, mixed = h2["free_ports"](2)
                with case["relay"](relays[mode], server, client, fd, key_exchange=group, **options) as (port, _):
                    config = case["config"](mixed, port, client, server)
                    with h2["daemon"](binary, config, ctl, mixed, env=env):
                        h2["exchange_tcp"](mixed, far, target)
                print(f"{binary}: {mode} TLS {version} {name} passed", flush=True)
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def exercise_cbc(binary, h2, relay, directory):
    client = h2["identity"](directory, "client", "P-256")
    ecdsa_server = h2["identity"](directory, "relay", "P-256")
    rsa_cert = directory / "rsa.pem"
    rsa_key = directory / "rsa.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=relay-rsa", "-keyout", rsa_key, "-out", rsa_cert],
        check=True, capture_output=True,
    )
    # The reference requires an ECDSA pin in the configuration even when pinning is skipped.
    rsa_server = (rsa_cert, rsa_key, *ecdsa_server[2:])
    fallback = directory / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with tcp_peer(h2) as (fd, far, target):
        for server, skip_pin, ciphers in (
            (ecdsa_server, False, (0xc009, 0xc00a)),
            (rsa_server, True, (0xc013, 0xc014)),
        ):
            for cipher in ciphers:
                ctl, mixed = h2["free_ports"](2)
                with h2["relay"](relay, server, client, fd, tls12_cipher=cipher) as (port, _):
                    config = h2["config"](mixed, port, client, server, **{"skip-cert-verify": skip_pin})
                    with h2["daemon"](binary, config, ctl, mixed, env=env):
                        h2["exchange_tcp"](mixed, far, target)
                print(f"{binary}: HTTP/2 TLS 1.2 CBC suite {cipher:04x} passed", flush=True)
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--curve", choices=("P-224", "P-521"))
    mode.add_argument("--key-exchange", action="store_true")
    mode.add_argument("--tls12-cbc", action="store_true")
    parser.add_argument("--build", default=str(REFERENCE / "bin/mihomo"))
    args = parser.parse_args()
    binary = str(Path(args.build).resolve())
    if args.tls12_cbc:
        modes = ("h2",)
    elif args.curve == "P-521":
        modes = ("h2", "h3", "l4")
    else:
        modes = ("h2", "h3")
    cases = {mode: runpy.run_path(str(CASES / f"masque-{mode}-parity.py")) for mode in modes}
    with tempfile.TemporaryDirectory(prefix="mahoro-masque-curves-") as directory:
        directory = Path(directory)
        relays = {mode: build_relay(directory, mode) for mode in modes}
        if args.tls12_cbc:
            exercise_cbc(binary, cases["h2"], relays["h2"], directory)
        elif args.key_exchange:
            exercise_key_exchange(binary, cases, relays, directory)
        elif args.curve == "P-224":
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
