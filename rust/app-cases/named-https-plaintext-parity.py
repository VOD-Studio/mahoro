#!/usr/bin/env python3
"""Compare plaintext HTTP mistakes on the named proxy HTTPS listeners."""

import argparse
import json
from pathlib import Path
import runpy
import tempfile


startup = runpy.run_path(str(Path(__file__).with_name("named-http-preselection-parity.py")))
shared = startup["startup"]["shared"]
daemon, dial, free_ports, request = (startup[key] for key in ("daemon", "dial", "free_ports", "request"))
BAD_REQUEST = b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
PROFILES = ("VLESS WS", "VLESS Gun", "XHTTP", "Shared", "VMess Gun+WS", "VMess Mekya", "Trojan Gun+WS")
RECOGNIZED = (b"GET /", b"HEAD ", b"POST ", b"PUT /", b"OPTIO")
IGNORED = (b"PATCH", b"GET *", b"PUT h", b"PRI *")


def verify(binary, identity, ech_key):
    ctl, mixed, *ports = free_ports(2 + len(PROFILES))
    listeners = []
    for port, name in zip(ports, PROFILES, strict=True):
        config = startup["listener"](port, "VMess Gun+WS" if name == "VMess Mekya" else name, True)
        if name == "VMess Mekya":
            del config["grpc-service-name"], config["ws-path"]
            config["mekya-config"] = {"enable": True}
        if ech_key:
            config["ech-key"] = "server.ech"
        listeners.append(config)
    config = json.dumps({"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,DIRECT"], "listeners": listeners})
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    if ech_key:
        files["server.ech"] = ech_key.encode()
    with tempfile.TemporaryDirectory(prefix="mahoro-named-https-") as home:
        fallback = Path(home, "fallback.log")
        with daemon(binary, config, ctl, mixed, files, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            for port, profile in zip(ports, PROFILES, strict=True):
                for prefix in RECOGNIZED + IGNORED:
                    with dial(port, None) as stream:
                        stream.sendall(prefix)
                        reply = stream.makefile("rb").read()
                        expected = BAD_REQUEST if prefix in RECOGNIZED else b""
                        assert reply == expected, (binary, profile, prefix, reply)
                with dial(port, None) as stream:
                    stream.sendall(b"GET ")
                    stream.settimeout(0.12)
                    try:
                        early = stream.recv(1)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError(("early reply", binary, profile, early))
                    stream.settimeout(3)
                    stream.sendall(b"/missing HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    assert shared["vless"]["read"](stream, len(BAD_REQUEST)) == BAD_REQUEST, profile
                with dial(port, identity, "h2", "http/1.1") as stream:
                    expected = "http/1.1" if profile == "VLESS WS" else "h2"
                    assert stream.selected_alpn_protocol() == expected, profile
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: 70 plaintext and seven TLS handshake checks passed with ECH={bool(ech_key)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    binaries = [str(Path(path).resolve(strict=True)) for path in (args.original, args.build, args.front_door) if path]
    certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
    ech_key = shared["ws"]["grpc"]["ech"]["ech_key"](args.original)[1]
    with certificate("localhost") as identity:
        for binary in binaries:
            for key in ("", ech_key):
                verify(binary, identity, key)


if __name__ == "__main__":
    main()
