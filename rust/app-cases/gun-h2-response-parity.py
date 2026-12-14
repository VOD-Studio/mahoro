#!/usr/bin/env python3
"""Verify delayed Gun response headers and independent HTTP/2 streams on loopback."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import tempfile


gun = runpy.run_path(str(Path(__file__).with_name("gun-http1-shared-parity.py")))
startup = gun["startup"]
h2 = startup["startup"]["idle"]
daemon, dial, free_ports, request = (gun[key] for key in ("daemon", "dial", "free_ports", "request"))
frame, receive = h2["frame"], h2["receive"]
END_STREAM, END_HEADERS = 1, 4
DATA, HEADERS, SETTINGS = 0, 1, 4
PROFILES = ("VLESS Gun", "VMess Gun", "Trojan Gun", "VLESS WS", "VMess Gun+WS", "Trojan Gun+WS", "Shared")


def headers(stream_id, tls, flags=0):
    # HPACK static POST, scheme, and literal :path, :authority and content-type.
    scheme = b"\x87" if tls else b"\x86"
    fields = b"\x83" + scheme + b"\x04\x08/gun/Tun\x01\x09localhost\x0f\x10\x10application/grpc"
    return frame(HEADERS, END_HEADERS | flags, stream_id, fields)


def next_stream_frame(stream, expected):
    while True:
        kind, flags, stream_id, data = receive(stream)
        assert kind != h2["GOAWAY"], data
        if stream_id and kind != 8:  # Skip connection and stream WINDOW_UPDATE frames.
            assert stream_id == expected, ("premature Gun response", stream_id, expected, kind, flags)
            return kind, flags, data


def response_headers(stream, stream_id, empty=True):
    kind, flags, data = next_stream_frame(stream, stream_id)
    assert kind == HEADERS and data.startswith(b"\x88"), (kind, flags, data)  # :status 200
    assert flags == END_HEADERS | (END_STREAM if empty else 0), (flags, data)


def exercise(port, listener, identity):
    with dial(port, identity, "h2") as stream:
        if identity:
            assert stream.selected_alpn_protocol() == "h2"
        stream.sendall(h2["PREFACE"] + frame(SETTINGS))
        while True:
            kind, flags, _, _ = receive(stream)
            if kind == SETTINGS and not flags:
                stream.sendall(frame(SETTINGS, 1))
                break
        # The first handler is waiting for data. A complete second call must be
        # able to finish without causing a response on the first one.
        stream.sendall(headers(1, identity) + headers(3, identity, END_STREAM))
        response_headers(stream, 3)
        stream.sendall(frame(DATA, END_STREAM, 1, b"truncated"))
        response_headers(stream, 1)
        if listener["type"] == "vmess":
            return
        with socket.create_server((gun["LOOPBACK"], 0)) as target, ExitStack() as stack:
            target.settimeout(5)
            payload, _ = gun["client_request"](stack, listener["users"][0], target.getsockname()[1], None)
            stream.sendall(headers(5, identity) + frame(DATA, 0, 5, gun["frame"](payload)))
            with target.accept()[0] as upstream:
                upstream.settimeout(5)
                assert gun["vless"]["read"](upstream, len(gun["MESSAGE"])) == gun["MESSAGE"]
                # A routed call still has no response until the upstream writes.
                stream.sendall(headers(7, identity, END_STREAM))
                response_headers(stream, 7)
                upstream.sendall(gun["REPLY"])
                response_headers(stream, 5, empty=False)
                body = b""
                prefix = b"\x00\x00" if listener["type"] == "vless" else b""
                while not body.endswith(gun["REPLY"]):
                    kind, flags, data = next_stream_frame(stream, 5)
                    assert kind == DATA and not flags, (kind, flags, data)
                    body += data
                assert gun["decode"](body) == prefix + gun["REPLY"]
                stream.sendall(frame(DATA, END_STREAM, 5))


def verify(binary, identity):
    profiles = [(profile, tls) for tls in (False, True) for profile in PROFILES]
    ctl, mixed, *ports = free_ports(2 + len(profiles))
    listeners = [startup["listener"](port, *profile) | {"grpc-service-name": gun["GRPC"]}
                 for port, profile in zip(ports, profiles, strict=True)]
    config = json.dumps({"mixed-port": mixed, "log-level": "warning", "listeners": listeners, "rules": ["MATCH,DIRECT"]})
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    with tempfile.TemporaryDirectory(prefix="mahoro-gun-h2-response-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, files, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            for port, profile, listener in zip(ports, profiles, listeners, strict=True):
                try:
                    exercise(port, listener, identity if profile[1] else None)
                except (AssertionError, OSError) as error:
                    raise AssertionError((binary, profile, error)) from error
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(profiles)} Gun HTTP/2 response order and framing profiles passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    certificate = gun["shared"]["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
    with certificate("localhost") as identity:
        for path in (args.original, args.build, args.front_door):
            if path:
                verify(str(Path(path).resolve(strict=True)), identity)


if __name__ == "__main__":
    main()
