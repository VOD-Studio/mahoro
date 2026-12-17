#!/usr/bin/env python3
"""Compare HTTP/2 transports against independent HTTP/2 and proxy relays."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import tempfile
from threading import Thread


CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference" / "mihomo"
vmess = runpy.run_path(str(CASES / "vmess-udp-parity.py"))
vless = runpy.run_path(str(CASES / "vless-udp-parity.py"))
shared = runpy.run_path(str(CASES / "vmess-framing-parity.py"))
socks = vmess["socks"]
daemon, serving = vmess["daemon"], vmess["serving"]
LOOPBACK = vmess["LOOPBACK"]


def read_event(process):
    if not select.select([process.stdout], [], [], 5)[0]:
        raise AssertionError("HTTP/2 relay did not report a request")
    line = process.stdout.readline()
    assert line, f"HTTP/2 relay exited with {process.poll()}"
    return json.loads(line)


@contextmanager
def relay(executable, port, secure):
    process = subprocess.Popen(
        [str(executable), f"{LOOPBACK}:{port}", "tls" if secure else "clear"],
        stdout=subprocess.PIPE, bufsize=0,
    )
    try:
        ready = read_event(process)
        assert ready["event"] == "ready", ready
        yield process, ready["port"]
    finally:
        process.terminate()
        process.wait(timeout=5)
        process.stdout.close()


def tcp_roundtrip(mixed, port):
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert socks["read"](client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + socks["target"](LOOPBACK, port))
        assert socks["read"](client, 10).startswith(b"\x05\x00")
        payload = bytes(range(251)) * 1601
        sender = Thread(target=client.sendall, args=(payload,))
        sender.start()
        try:
            # Reading in both directions exercises multiple HTTP/2 flow-control windows.
            assert socks["read"](client, len(payload)) == payload
        finally:
            sender.join(timeout=5)
            assert not sender.is_alive(), "HTTP/2 upload stalled"


def expect_rejected(mixed, port):
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert socks["read"](client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + socks["target"](LOOPBACK, port))
        try:
            first = client.recv(1)
            if not first:
                return
            assert first == b"\x05"
            if socks["read"](client, 9)[0] != 0:
                return
            client.sendall(b"expected rejection")
            assert client.recv(64) == b""
        except (BrokenPipeError, ConnectionResetError):
            pass


def check_request(process, authorities, path, secure):
    event = read_event(process)
    assert event["authority"] in authorities, event
    expected = {
        "event": "request", "method": "PUT", "path": path, "query": "",
        "http": "HTTP/2.0", "acceptEncoding": "identity",
        "sni": "tunnel-sni.test" if secure else "",
        "userAgent": "Go-http-client/2.0",
    }
    assert {key: event[key] for key in expected} == expected, event


def verify(binary, relays, hop, tcp_port, udp_port, *, reference):
    tls = "    tls: true\n    skip-cert-verify: true\n    servername: tunnel-sni.test\n    alpn: [http/1.1]\n"
    h2 = "    network: h2\n"
    cases = [
        ("vm-clear", "vmess", False, h2, ["www.example.com"], "/"),
        ("vm-tls", "vmess", True, h2 + tls
         + "    h2-opts: {host: [alpha.test, beta.test:8443], path: /vmess}\n",
         ["alpha.test", "beta.test:8443"], "/vmess"),
        ("vl-clear", "vless", False, h2 + "    h2-opts: {host: [vless.test], path: '/v%? é'}\n",
         ["vless.test"], "/v%25%3F%20%C3%A9"),
        ("vl-tls-hop", "vless", True, h2 + tls
         + "    h2-opts: {host: [last-hop.test], path: /vless}\n    dialer-proxy: hop\n",
         ["last-hop.test"], "/vless"),
        ("vm-status", "vmess", False, h2 + "    h2-opts: {path: /non-ok}\n",
         ["www.example.com"], "/non-ok"),
    ]
    ctl, mixed = vmess["free_ports"](2)
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop}}}
"""
    for name, protocol, secure, options, _, _ in cases:
        _, port = relays[protocol, secure]
        config += (vmess["node"](name, port, "aes-128-gcm", options)
                   if protocol == "vmess" else vless["node"](name, port, options))
    config += f"""
proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(case[0] for case in cases)}]}}
rules: ["MATCH,Choose"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-proxy-http2-") as directory:
        invalid = Path(directory, "invalid.yaml")
        invalid.write_text(config.replace("host: [vless.test]", "host: vless.test"))
        result = subprocess.run([binary, "-d", directory, "-f", str(invalid), "-t"],
                                capture_output=True, text=True, timeout=5)
        assert result.returncode == 1 and "'h2-opts.host' is not a slice" in (
            result.stdout + result.stderr
        ), result
        checks = 1
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for name, proto, secure, _, authorities, path in cases:
                assert vmess["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                process, _ = relays[proto, secure]
                try:
                    if name == "vm-status":
                        expect_rejected(mixed, tcp_port)
                    else:
                        tcp_roundtrip(mixed, tcp_port)
                    check_request(process, authorities, path, secure)
                    checks += 1
                    # The reference VLESS UDP reader and writer can each start a PUT on the same
                    # connection. Check Rust's VLESS UDP against the stock inbound relay directly.
                    if name != "vm-status" and (proto == "vmess" or not reference):
                        shared["udp_roundtrip"](ctl, mixed, udp_port)
                        check_request(process, authorities, path, secure)
                        checks += 1
                except Exception as error:
                    raise AssertionError(f"{binary}: {name}") from error
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: {checks} HTTP/2 proxy checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-http2-relay-"))
        executable = Path(directory, "relay")
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/proxy-http2-relay.go"],
            cwd=REFERENCE, check=True, timeout=60,
        )
        tcp_port = stack.enter_context(
            serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), shared["TcpEcho"])),
        )
        udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), vmess["Echo"])))
        ctl, mixed, vm_port, vl_port = vmess["free_ports"](4)
        config = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        config += vmess["listener"]("vmess", vm_port) + vless["listener"]("vless", vl_port)
        stack.enter_context(daemon(original, config, ctl, mixed))
        for binary, reference in ((original, True), (args.build, False), (args.front_door, False)):
            if binary:
                with ExitStack() as probes:
                    relays = {
                        (proto, secure): probes.enter_context(relay(executable, port, secure))
                        for proto, port in (("vmess", vm_port), ("vless", vl_port))
                        for secure in (False, True)
                    }
                    verify(str(Path(binary).resolve()), relays, mixed, tcp_port, udp_port,
                           reference=reference)


if __name__ == "__main__":
    main()
