#!/usr/bin/env python3
"""Check cipher advertisements and selection on authenticated local OpenVPN peers."""

import argparse
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


VPN = runpy.run_path(str(Path(__file__).resolve().with_name("openvpn-outbound-parity.py")))
KNOWN = (
    "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "AES-128-CBC",
    "AES-192-CBC", "AES-256-CBC", "CHACHA20-POLY1305",
)
UNSUPPORTED = 'create send cipher: unsupported openvpn cipher "UNLISTED-CIPHER"'
PROFILES = [
    *((cipher, {"pushed": [cipher]}, "") for cipher in KNOWN),
    ("offer-alias-order", {
        "offered": [" aes-cbc ", "AES-192-GCM", "aes-cbc", ""],
        "pushed": ["aes-192-gcm", "aes-128-cbc"],
    }, ""),
    ("unicode-offer", {
        "offered": [" ß-ᾀ-\u0277-\U0001df41 ", "aeſ-cbc", "AES-192-GCM"],
        "pushed": ["AES-128-CBC"],
    }, ""),
    ("unknown-advertised-first", {
        "offered": [" unlisted-cipher ", "AES-256-GCM", "other-legacy"],
        "pushed": ["AES-256-GCM"],
    }, ""),
    ("unknown-selected-before-supported", {
        "offered": ["AES-256-GCM", "unlisted-cipher"],
        "pushed": ["UNLISTED-CIPHER", "AES-256-GCM"],
    }, UNSUPPORTED),
    ("unknown-unselected-fallback", {
        "offered": ["AES-256-GCM"], "fallback": "unlisted-cipher",
        "pushed": ["AES-256-GCM"],
    }, ""),
    ("unknown-selected-fallback", {
        "offered": ["AES-256-GCM"], "fallback": " unlisted-cipher ",
        "pushed": ["AES-128-CBC"],
    }, UNSUPPORTED),
    ("whitespace-fallback", {"fallback": "  ", "legacy": "AES-256-GCM"}, ""),
    ("no-common-cipher", {
        "offered": [" unlisted-cipher "], "pushed": ["AES-256-GCM"],
    }, "negotiate data cipher: no common data cipher between client [ unlisted-cipher ] and server [AES-256-GCM]"),
    ("no-push-keeps-primary", {"offered": ["unlisted-cipher"], "fallback": "other-legacy"}, ""),
    ("unknown-peer-list-keeps-primary", {"pushed": ["other-legacy"], "fallback": "unlisted-cipher"}, ""),
    ("list-only-uses-fallback", {
        "pushed": ["other-legacy", "AES-256-GCM"],
        "fallback": "aes-cbc",
    }, ""),
    ("primary-singular-ignores-fallback", {
        "legacy": "aes-128-gcm",
        "fallback": "unlisted-cipher",
    }, ""),
    ("unsupported-singular-push", {"legacy": "unlisted-cipher"},
     'negotiate data cipher: server pushed unsupported cipher "unlisted-cipher"'),
]


def exercise(binary, flavor, fixture, transport, name, profile, error):
    ctl, mixed = VPN["free_ports"](2)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-ciphers-")))
        peer, details = stack.enter_context(VPN["peer"](fixture, transport, home, "cipher-list", json.dumps(profile)))
        config = VPN["make_config"](mixed, details, transport, None)
        config["proxies"][0].update({
            "data-ciphers": profile.get("offered", []),
            "data-ciphers-fallback": profile.get("fallback", ""),
            "ping": 0,
            "ping-restart": 0,
        })
        if error:
            config["proxies"][0]["handshake-timeout"] = 1
        configuration = json.dumps(config, ensure_ascii=False)
        config_file = home / "config-check.yaml"
        config_file.write_text(configuration, encoding="utf-8")
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        report = subprocess.run(
            [binary, "-d", str(home), "-f", str(config_file), "-t"],
            env=os.environ | env, capture_output=True, text=True, timeout=6,
        )
        assert report.returncode == 0, (name, report.stdout, report.stderr)
        assert not fallback.exists() or not fallback.stat().st_size, fallback
        daemon_home = stack.enter_context(VPN["daemon"](binary, configuration, ctl, mixed, env=env))
        status, _, reply = VPN["request"](ctl, "PUT", "/configs?force=true", {"payload": configuration})
        assert status == 204, (status, reply)
        destination = details["targets"][0]
        with VPN["socks_tcp"](mixed, destination["ip"], destination["tcp"]) as client:
            if error:
                client.settimeout(8)
                with suppress(ConnectionResetError, BrokenPipeError):
                    client.sendall(b"cipher negotiation must complete before forwarding")
                    assert not client.recv(1), "unexpected traffic after cipher negotiation failed"
                daemon_log = (daemon_home / "process.log").read_text()
                assert error in daemon_log.replace(r'\"', '"'), daemon_log
            else:
                VPN["echo_tcp"](client, bytes(range(256)) * 16)
        assert VPN["line"](peer) == "authenticated"
        if error:
            assert VPN["line"](peer) == "no-data"
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    print(f"{flavor}: {transport.upper()} {name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--case", action="append", choices=[name for name, _, _ in PROFILES])
    args = parser.parse_args()
    fixture = str(args.peer.resolve())
    for flavor, candidate in [("go", args.original), ("native", args.build), ("front", args.front_door)]:
        if candidate:
            for index, profile in enumerate(PROFILES):
                if not args.case or profile[0] in args.case:
                    exercise(str(candidate.resolve()), flavor, fixture, ("tcp", "udp")[index % 2], *profile)


if __name__ == "__main__":
    main()
