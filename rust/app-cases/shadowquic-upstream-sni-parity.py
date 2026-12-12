#!/usr/bin/env python3
"""Compare named ShadowQUIC SNI and ALPN reloads with pinned Mihomo."""

import argparse
from contextlib import ExitStack, contextmanager, suppress
import json
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile


CASES = Path(__file__).parent
inbound = runpy.run_path(str(CASES / "shadowquic-inbound-parity.py"))
versions = runpy.run_path(str(CASES / "shadowquic-listener-version-parity.py"))
daemon, free_ports, request = (inbound[name] for name in ("daemon", "free_ports", "request"))
LOOPBACK, USER, PASSWORD = (inbound[name] for name in ("LOOPBACK", "USER", "PASSWORD"))
MESSAGE = inbound["carrier"]["MESSAGE"]
read = inbound["carrier"]["socks"]["read"]
occupied = versions["occupied"]


@contextmanager
def pending_echo(probe, version, port):
    # Wait for an authenticated connection to send data to the loopback target.
    # The test decides when to release the reply, so the stream spans the reload.
    failures = []
    for _ in range(3):
        with ExitStack() as sockets:
            target = sockets.enter_context(socket.create_server((LOOPBACK, 0)))
            command = [probe, "client", version, f"{LOOPBACK}:{port}", str(target.getsockname()[1]), PASSWORD]
            client = sockets.enter_context(
                subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            )
            try:
                try:
                    target.settimeout(5)
                    stream = sockets.enter_context(target.accept()[0])
                    stream.settimeout(5)
                    assert read(stream, len(MESSAGE)) == MESSAGE
                except (OSError, AssertionError) as error:
                    if client.poll() is None:
                        client.terminate()
                    failures.append((error, client.communicate(timeout=5)[0]))
                    continue
                yield stream, client
                return
            finally:
                if client.poll() is None:
                    client.terminate()
                    client.wait(timeout=5)
    raise AssertionError((version, "could not establish the probe stream", failures))


def finish_echo(stream, client, *, expected):
    if expected:
        stream.sendall(MESSAGE)
        stream.shutdown(socket.SHUT_WR)
    else:
        with suppress(OSError):
            stream.sendall(MESSAGE)
            stream.shutdown(socket.SHUT_WR)
    output, _ = client.communicate(timeout=6)
    assert (client.returncode == 0) == expected, output


def verify(probe, binary, version):
    ctl, mixed, port, cover = free_ports(4)
    upstream = {"addr": f"localhost:{cover}"}
    listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": port,
                "users": [{"username": USER, "password": PASSWORD}], "jls-upstream": upstream,
                "quic-versions": [version]}
    settings = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"], "listeners": [listener]}

    def reload():
        response = request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})
        assert response[0] == 204, response

    with tempfile.TemporaryDirectory(prefix="shadowquic-upstream-sni-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(settings), ctl, mixed,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            with pending_echo(probe, version, port) as (stream, client):
                reload()
                upstream["sni"] = None
                reload()
                upstream["sni"] = ""
                reload()
                finish_echo(stream, client, expected=True)

            with pending_echo(probe, version, port) as (stream, client):
                upstream["sni"] = "localhost"
                reload()
                # An explicit name replaces the listener even though its effective SNI is unchanged.
                finish_echo(stream, client, expected=False)

            with pending_echo(probe, version, port) as (stream, client):
                reload()
                finish_echo(stream, client, expected=True)

            # A different raw SNI also restores a listener closed by an invalid version.
            listener["quic-versions"] = ["v3"]
            reload()
            assert not occupied(port)
            listener["quic-versions"] = [version]
            reload()
            assert not occupied(port)
            upstream.pop("sni")
            reload()
            assert occupied(port)
            with pending_echo(probe, version, port) as (stream, client):
                listener["alpn"] = None
                reload()
                listener["alpn"] = ["h3"]
                reload()
                finish_echo(stream, client, expected=True)

            with pending_echo(probe, version, port) as (stream, client):
                # The empty list changes the listener even though it still serves h3.
                listener["alpn"] = []
                reload()
                finish_echo(stream, client, expected=False)

            with pending_echo(probe, version, port) as (stream, client):
                del listener["alpn"]
                reload()
                finish_echo(stream, client, expected=False)

            with pending_echo(probe, version, port) as (stream, client):
                finish_echo(stream, client, expected=True)

        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: {version} SNI and ALPN reloads and fresh streams passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--probe", required=True, type=Path)
    args = parser.parse_args()
    for binary in (args.original, args.build, args.front_door):
        if binary is not None:
            for version in ("v1", "v2"):
                verify(args.probe.resolve(), binary.resolve(), version)


if __name__ == "__main__":
    main()
