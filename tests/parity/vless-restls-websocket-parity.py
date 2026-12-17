#!/usr/bin/env python3
"""Compare VLESS Restls ClientHellos and live TCP and UDP on loopback."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import queue
import runpy
import socketserver
import ssl
import subprocess
import tempfile
import threading

CASES = Path(__file__).resolve().parent
gun = runpy.run_path(str(CASES / "gun-fingerprint-parity.py"))
restls = gun["restls"]["restls"]
tls, udp = gun["tls"], gun["udp"]
LOOPBACK, UUID, daemon, free_ports, request, serving, proxy_client = (
    gun[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "request", "serving", "proxy_client")
)
OUTER = "vless-restls-websocket-fixture"
PATH = "/restls-vless"
HTTP_HOST = "carrier.fixture:8443"
HTTP_SCRIPT = "512,512"
MESSAGE = bytes(range(256)) * 70
PROFILES = ("", "chrome", "firefox", "safari", "ios", "chrome120")
CARRIERS = ("websocket", "httpupgrade", "tcp")


@contextmanager
def tls_cover(executable, identity, hint, alpn="http/1.1"):
    cert, key = identity
    command = [executable, "-cert", cert, "-key", key, f"-tls12={str(hint == 'tls12').lower()}"]
    if alpn != "http/1.1":
        command.extend(("-alpn", alpn))
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as child:
        received = queue.Queue()

        def read_stdout():
            for line in child.stdout:
                received.put(line.strip())

        observer = threading.Thread(target=read_stdout, daemon=True)
        observer.start()
        try:
            address = received.get(timeout=5)
            assert address.startswith(f"{LOOPBACK}:"), address
            yield int(address.rsplit(":", 1)[1]), received
        finally:
            child.terminate()
            child.wait(timeout=5)
            observer.join(timeout=5)


def listener(network, port, cover_port):
    inbound = {
        "type": "vless", "name": network, "port": port, "listen": LOOPBACK,
        "users": [{"username": "verified-vless", "uuid": UUID}],
        "res-tls": {
            "enable": True, "proxy": "DIRECT", "dest": f"{LOOPBACK}:{cover_port}",
            "password": OUTER, "restls-script": gun["restls"]["SCRIPT"],
        },
    }
    if network != "tcp":
        inbound["ws-path"] = PATH
    return inbound


def config_node(network, port, hint, profile, pin):
    node = {
        "type": "vless", "server": LOOPBACK, "port": port, "network": "ws",
        "uuid": UUID, "tls": True, "udp": True, "fingerprint": pin,
        "alpn": ["ignored-by-carrier"],
        "packet-encoding": "packetaddr" if network == "websocket" else "xudp",
        "restls-opts": {"password": OUTER, "version-hint": hint, "restls-script": gun["restls"]["SCRIPT"]},
    }
    if network in ("tcp", "http", "h2"):
        node.update({"network": network, "servername": "localhost"})
    else:
        node["ws-opts"] = {"path": PATH, "v2ray-http-upgrade": network == "httpupgrade"}
    if network == "httpupgrade":
        # The explicit SNI wins over the HTTP Host.
        node["servername"] = "localhost"
        node["ws-opts"]["headers"] = {"Host": "upgrade.fixture"}
        node["ws-opts"]["max-early-data"] = 8
        node["ws-opts"]["early-data-header-name"] = "Sec-WebSocket-Protocol"
    elif network == "websocket":
        node["ws-opts"]["headers"] = {"Host": "localhost"}
    elif network == "http":
        node["http-opts"] = {
            "method": "POST", "path": [PATH], "headers": {"Host": [HTTP_HOST], "X-Restls": ["fixture"]},
        }
    elif network == "h2":
        node["h2-opts"] = {"host": [HTTP_HOST], "path": PATH}
    if network in ("http", "h2"):
        node["restls-opts"]["restls-script"] = HTTP_SCRIPT
    if profile:
        node["client-fingerprint"] = profile
    return node


def exercise(binary, backend, cover_sessions, certificate, target, echo, network, hint, profiles,
             *, alpn="http/1.1", kinds=("tcp", "udp"), check_request=None, node_factory=config_node):
    ctl, mixed = free_ports(2)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vless-restls-")))
        fallback = home / "fallback.log"
        cert = certificate.read_text()
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
        captures, nodes = {}, []
        cases = [(profile, profile or "default") for profile in profiles] + [("", "trusted-cover")]
        if network == "tcp":
            cases.append(("", "cert-name"))
        for profile, case in cases:
            parsed = gun["RESTLS_PROFILE"].get(profile, "chrome_psk_shuffle")
            for kind in kinds:
                # A separate proxy gets a fresh TLS 1.2 ticket cache for each initial hello.
                name = f"{case}-{kind}"
                capture, port = tls["capture_client_hello"](stack, backend, parsed)
                captures[name] = capture
                node = node_factory(network, port, hint, profile, pin) | {"name": name}
                if case in ("trusted-cover", "cert-name"):
                    del node["fingerprint"]
                if case == "trusted-cover" and network == "tcp":
                    del node["network"], node["servername"]
                    node.update({"server": "localhost", "packet-encoding": "packetaddr"})
                if case == "trusted-cover" and node.get("network") in ("http", "h2", "xhttp"):
                    node["packet-encoding"] = "packetaddr"
                if case == "cert-name":
                    node.update({"servername": "restls.fixture.test", "name-cert-verify": "localhost"})
                nodes.append(node)
        if network == "tcp":
            capture, port = tls["capture_client_hello"](stack, backend, "chrome_psk_shuffle")
            captures["wrong-pin"] = capture
            nodes.append(node_factory(network, port, hint, "", "00" * 32) | {"name": "wrong-pin"})
        protocol = nodes[0]["type"].upper()
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "tls": {"custom-certifactes": [cert]},
            "proxies": nodes, "rules": ["MATCH,Route"],
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": list(captures)}],
        }
        stack.enter_context(daemon(binary, json.dumps(settings), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        result = request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})
        assert result[0] == 204, result
        observed = {}
        for name, capture in captures.items():
            assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            if name == "wrong-pin":
                with proxy_client(mixed, target, "socks5") as stream:
                    stream.sendall(MESSAGE)
                    gun["require_closed"](stream)
                hello, _ = capture.hellos.get(timeout=5)
                assert hello == observed["trusted-cover-tcp"], (network, hint, name)
                observed[name] = hello
                continue
            # The pinned inbound can close a Restls stream during its transition
            # from the cover handshake to application data. Any retry still
            # requires a valid ClientHello and a completed cover handshake.
            for attempt in range(3):
                failure = None
                if name.endswith("-tcp"):
                    with proxy_client(mixed, target, "socks5") as stream:
                        stream.sendall(MESSAGE)
                        try:
                            received = tls["mux"]["read"](stream, len(MESSAGE))
                        except (AssertionError, OSError) as error:
                            failure = error
                        else:
                            assert received == MESSAGE, (binary, network, hint, name)
                else:
                    with ExitStack() as association:
                        sock = udp["start_client"](association, seconds=3)
                        try:
                            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo),
                                            f"verified {protocol} UDP".encode())
                        except TimeoutError as error:
                            failure = error
                hello, _ = capture.hellos.get(timeout=5)
                observed.setdefault(name, hello)
                extensions = dict(hello[-1])
                sni = b"restls.fixture.test" if name.startswith("cert-name-") else b"localhost"
                assert bytes.fromhex(extensions[0]).endswith(sni), extensions[0]
                # The Restls preset retains both ALPN offers.
                assert extensions[16] == "000c02683208687474702f312e31", (name, extensions[16])
                selected = cover_sessions.get(timeout=5)
                assert selected == f"{'303' if hint == 'tls12' else '304'} {alpn}", selected
                if failure is None:
                    if check_request:
                        check_request()
                    break
                if attempt == 2:
                    raise AssertionError((binary, network, hint, name, "traffic failed")) from failure
                print(f"{binary}: {network}/{hint}/{name} retry after a completed TLS handshake", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {protocol} Restls {network}/{hint} passed {len(observed)} wire and traffic cases", flush=True)
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--cover", type=Path)
    parser.add_argument("--profile", action="append", choices=(*PROFILES, "default"))
    parser.add_argument("--carrier", action="append", choices=CARRIERS)
    parser.add_argument("--hint", action="append", choices=("tls12", "tls13"))
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    profiles = tuple("" if value == "default" else value for value in args.profile) if args.profile else PROFILES
    for hint in args.hint or ("tls12", "tls13"):
        with ExitStack() as stack:
            shadow = gun["shadow"]
            certificate = shadow["trojan"]["mtls"]["provider"]["loopback_certificate"]
            identity = stack.enter_context(certificate("localhost"))
            executable = args.cover.resolve() if args.cover else None
            if not executable:
                home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-restls-cover-")))
                executable = home / "cover"
                subprocess.run(["go", "build", "-o", executable, CASES.parent / "fixtures/vless-restls-cover.go"],
                               cwd=CASES.parent.parent / "reference/mihomo", check=True)
            cover_port, sessions = stack.enter_context(tls_cover(executable, identity, hint))
            target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
                (LOOPBACK, 0), shadow["h2"]["shared"]["TcpEcho"],
            )))
            echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
            ctl, mixed, *ports = free_ports(2 + len(CARRIERS))
            settings = {
                "mixed-port": mixed, "mode": "rule", "log-level": "warning",
                "listeners": [listener(network, port, cover_port)
                              for network, port in zip(CARRIERS, ports, strict=True)],
                "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"],
            }
            stack.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
            result = request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})
            assert result[0] == 204, result
            for network, backend in zip(CARRIERS, ports, strict=True):
                if args.carrier and network not in args.carrier:
                    continue
                expected = exercise(original, backend, sessions, identity[0], target, echo, network, hint, profiles)
                for binary in binaries:
                    actual = exercise(binary, backend, sessions, identity[0], target, echo, network, hint, profiles)
                    for key in expected:
                        assert actual[key] == expected[key], (network, hint, key, expected[key], actual[key])


if __name__ == "__main__":
    main()
