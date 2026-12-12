#!/usr/bin/env python3
"""Compare the named VLESS Gun and XHTTP HTTP/2 server SETTINGS."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import struct
import tempfile

CASES = Path(__file__).resolve().parent
idle = runpy.run_path(str(CASES / "vless-xhttp-h2-idle-parity.py"))
shared = idle["shared"]
LOOPBACK, GRPC, daemon, dial, free_ports, request, settings = (
    shared[name] for name in ("LOOPBACK", "GRPC", "daemon", "dial", "free_ports", "request", "settings")
)
SETTINGS = ((5, 1048576), (3, 250), (6, 1048896), (1, 4096), (4, 1048576))
CONNECTION_WINDOW_DELTA = 1048576 - 65535


def observe(port, identity):
    with dial(port, identity, "h2") as stream:
        stream.sendall(idle["PREFACE"] + idle["frame"](idle["SETTINGS"]))
        kind, flags, stream_id, payload = idle["receive"](stream)
        assert (kind, flags, stream_id) == (idle["SETTINGS"], 0, 0)
        actual = tuple(struct.iter_unpack("!HI", payload))
        assert actual == SETTINGS, (actual, SETTINGS)
        stream.sendall(idle["frame"](idle["SETTINGS"], idle["ACK"]))
        # The reference can schedule the ACK before or after the window update.
        expected = {
            (idle["SETTINGS"], idle["ACK"], 0, b""),
            (8, 0, 0, struct.pack("!I", CONNECTION_WINDOW_DELTA)),
        }
        assert {idle["receive"](stream), idle["receive"](stream)} == expected


def verify(binary, identity):
    profiles = [(variant, tls) for tls in (False, True) for variant in ("Gun", "XHTTP", "Shared")]
    control, mixed, *ports = free_ports(2 + len(profiles))
    listeners = []
    for port, (variant, tls) in zip(ports, profiles, strict=True):
        config = settings(port, tls, variant == "Shared", "" if variant == "XHTTP" else GRPC)
        config |= {"name": f"{variant}-{tls}"}
        if variant == "Gun":
            config.pop("xhttp-config")
        listeners.append(config)
    config = {"mixed-port": mixed, "log-level": "warning", "listeners": listeners, "rules": ["MATCH,DIRECT"]}
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-h2-settings-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), control, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            for port, (variant, tls) in zip(ports, profiles, strict=True):
                try:
                    observe(port, identity if tls else None)
                except (AssertionError, OSError) as error:
                    raise AssertionError((binary, variant, tls, error)) from error
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: six HTTP/2 profiles match ordered SETTINGS and connection window", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        for value in (args.original, args.build, args.front_door):
            if value:
                verify(str(Path(value).resolve()), identity)


if __name__ == "__main__":
    main()
