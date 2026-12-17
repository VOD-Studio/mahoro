#!/usr/bin/env python3
"""Compare Hysteria 1 daemon outbounds with the pinned Go client on loopback."""

import argparse
import base64
from contextlib import ExitStack, contextmanager, nullcontext
import hashlib
import http.server
import json
import os
from pathlib import Path
import runpy
import selectors
import socket
import ssl
import subprocess
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))
read, target = socks["read"], socks["target"]
LOOPBACK = "127.0.0.1"


@contextmanager
def peer(binary, address, mode, extra):
    bind = f"[{address}]:0" if ":" in address else f"{address}:0"
    process = subprocess.Popen(
        [binary, bind, mode, "outbound"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "MAHORO_HYSTERIA_OBFS": "fixture-obfs", **extra}, text=True,
    )
    events = []
    try:
        actual = process.stdout.readline().strip()
        assert actual, process.stderr.read()
        cert = bytes.fromhex(process.stdout.readline().strip())
        yield int(actual.rsplit(":", 1)[1]), cert, events
    finally:
        if process.poll() is None:
            process.terminate()
        stdout, stderr = process.communicate(timeout=5)
        events.extend(line.split() for line in stdout.splitlines() if line.startswith("authenticated "))
        assert not stderr, stderr


@contextmanager
def tcp(port, host, *, accepted=True, timeout=5):
    with socket.create_connection((LOOPBACK, port), timeout=timeout) as client:
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + target(host, 8080))
        try:
            reply = client.recv(2)
        except ConnectionResetError:
            reply = b""
        if len(reply) == 1:
            reply += client.recv(1)
        if accepted:
            assert reply == b"\x05\x00", (host, reply)
        if reply == b"\x05\x00":
            header = read(client, 2)
            read(client, {1: 4, 4: 16}[header[1]] + 2)
            if not accepted:
                try:
                    client.sendall(b"must not forward")
                    assert client.recv(1) == b"", host
                except (ConnectionResetError, BrokenPipeError):
                    pass
        yield client


def tcp_echo(stream, payload):
    stream.sendall(payload)
    assert read(stream, len(payload)) == payload


@contextmanager
def hop_relay(address, port, count, *, keep_source=False):
    """Expose several ports and preserve the client's changing path to the real Go listener."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    done = threading.Event()
    lock = threading.Lock()
    sources, destinations, errors = set(), set(), []
    relayed = {}
    with ExitStack() as sockets, selectors.DefaultSelector() as selector:
        ports = []
        for _ in range(count):
            listener = sockets.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            listener.bind((address, 0))
            selector.register(listener, selectors.EVENT_READ)
            ports.append(listener.getsockname()[1])

        def forward():
            try:
                while not done.is_set():
                    for event, _ in selector.select(0.05):
                        current = event.fileobj
                        if event.data is not None:
                            listener, client = event.data
                            listener.sendto(current.recv(65535), client)
                            with lock:
                                sources.add(client[1])
                                destinations.add(listener.getsockname()[1])
                            continue
                        packet, client = current.recvfrom(65535)
                        route = (current, client)
                        key = client if keep_source else route
                        upstream = relayed.get(key)
                        if upstream is None:
                            upstream = sockets.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                            upstream.connect((address, port))
                            selector.register(upstream, selectors.EVENT_READ, route)
                            relayed[key] = upstream
                        elif keep_source:
                            selector.modify(upstream, selectors.EVENT_READ, route)
                        upstream.send(packet)
            except OSError as error:
                errors.append(error)

        def paths():
            with lock:
                return len(sources), len(destinations)

        worker = threading.Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield ports, paths
        finally:
            done.set()
            worker.join(timeout=1)
            assert not worker.is_alive()
            assert not errors, errors


@contextmanager
def udp_client():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((LOOPBACK, 0))
        client.settimeout(4)
        yield client


def udp_echo(client, port, address, payload):
    header = b"\x00\x00\x00" + target(address, 5353)
    client.sendto(header + payload, (LOOPBACK, port))
    reply, source = client.recvfrom(65535)
    assert source == (LOOPBACK, port), source
    assert reply == header + payload, (len(reply), len(payload))


def make_client_certificate(directory):
    cert = Path(directory, "client.pem")
    key = Path(directory, "client.key")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-days", "1", "-subj", "/CN=hysteria-client", "-addext",
         "extendedKeyUsage=clientAuth", "-addext", "basicConstraints=critical,CA:FALSE",
         "-out", cert, "-keyout", key],
        check=True, capture_output=True,
    )
    return cert.read_text(), key.read_text()


def exercise(binary, original, peer_binary, address, mode, security, *,
             routed=False, reconnect=False, hop_ports=0):
    ctl, mixed = free_ports(2)
    credentials = {"auth": "aAD/", "auth-str": "overridden"}
    extra, tls, files = {}, {}, {}
    sni = "localhost"
    with tempfile.TemporaryDirectory(prefix="mahoro-hysteria-case-") as directory:
        if security == "skip":
            tls["skip-cert-verify"] = True
            credentials = {"auth-str": "fixture-密码"}
            extra["MAHORO_HYSTERIA_AUTH"] = credentials["auth-str"]
        if security == "name":
            sni = "private.hysteria.test"
            tls.update({"name-cert-verify": "localhost", "alpn": ["hysteria-interop"]})
            extra["MAHORO_HYSTERIA_ALPN"] = "hysteria-interop"
        if security == "ech-mtls":
            generated = subprocess.check_output(
                [original, "generate", "ech-keypair", "public.hysteria.test"], text=True,
            )
            ech_config, ech_key = generated.split("Key: ", 1)
            tls["ech-opts"] = {"enable": True, "config": ech_config.removeprefix("Config: ").strip()}
            extra["MAHORO_HYSTERIA_ECH_KEY"] = ech_key.strip() + "\n"
            client_cert, client_key = make_client_certificate(directory)
            extra["MAHORO_HYSTERIA_CLIENT_CA"] = client_cert
            tls.update({"certificate": "client.pem", "private-key": "client.key"})
            files.update({"client.pem": client_cert.encode(), "client.key": client_key.encode()})

        fallback = Path(directory, "fallback.log")
        fast_open = mode.startswith("wechat")
        expected_ok = security not in ("wrong-pin", "wrong-auth")
        with peer(peer_binary, address, mode, extra) as (port, cert, events), ExitStack() as relays:
            if security in ("pin", "wrong-pin"):
                tls["fingerprint"] = hashlib.sha256(cert).hexdigest() if security == "pin" else "00" * 32
            if security == "wrong-auth":
                credentials = {"auth-str": "wrong fixture credentials"}
            config = {
                "mixed-port": mixed, "ipv6": True, "mode": "rule", "log-level": "debug",
                "tls": {"custom-certifactes": [ssl.DER_cert_to_PEM_cert(cert)]},
                "rules": ["MATCH,Hy"],
            }
            environment = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}
            if binary == original:
                # The pinned outbound snapshots its root pool before the daemon installs inline CAs.
                ca_file = Path(directory, "ca.pem")
                ca_file.write_text(ssl.DER_cert_to_PEM_cert(cert))
                environment["SSL_CERT_FILE"] = str(ca_file)
            outbound = {
                "name": "Hy", "type": "hysteria", "server": address, "port": port,
                "sni": sni, "fast-open": fast_open, "disable-mtu-discovery": True,
                "up": "1 Mbps", "down": "960 Mbps", "up-speed": 600,
                "recv-window": 1_048_576, "recv-window-conn": 524_288,
                **credentials, **tls,
            }
            if fast_open:
                outbound.update({"protocol": "udp", "obfs-protocol": "wechat-video"})
            if mode.endswith("xplus"):
                outbound["obfs"] = "fixture-obfs"
            if hop_ports:
                ports, paths = relays.enter_context(hop_relay(address, port, hop_ports))
                outbound.update({"ports": ",".join(map(str, ports)), "hop-interval": 1})
                del outbound["port"]
            config["proxies"] = [outbound]
            if routed:
                hop_ctl, hop_mixed = free_ports(2)
                config["proxies"].append(
                    {"type": "socks5", "name": "Hop", "server": LOOPBACK, "port": hop_mixed, "udp": True}
                )
                outbound["dialer-proxy"] = "Hop"
                hop = daemon(
                    original, json.dumps({"mixed-port": hop_mixed, "mode": "direct", "ipv6": True}),
                    hop_ctl, hop_mixed, env={"SKIP_SYSTEM_IPV6_CHECK": "true"},
                )
            else:
                hop = nullcontext()
            with hop, daemon(
                binary, json.dumps(config), ctl, mixed, fixtures=files,
                env=environment,
            ):
                status, _, info = request(ctl, "GET", "/proxies/Hy")
                assert (status, info["type"], info["udp"], info["tfo"]) == (200, "Hysteria", True, fast_open), info
                if expected_ok:
                    with (
                        tcp(mixed, "echo.example") as first, tcp(mixed, "echo.example") as second,
                        udp_client() as datagrams,
                    ):
                        tcp_echo(first, bytes(range(256)) * 512)
                        tcp_echo(second, b"same QUIC connection")
                        udp_echo(datagrams, mixed, address, b"short UDP")
                        if hop_ports:
                            deadline = time.monotonic() + 12
                            while True:
                                tcp_echo(first, b"same TCP stream after UDP hop" * 128)
                                udp_echo(datagrams, mixed, address, b"same UDP association after hop")
                                sources, destinations = paths()
                                if sources >= 3 and destinations >= min(2, hop_ports):
                                    break
                                assert time.monotonic() < deadline, (sources, destinations)
                                time.sleep(0.2)
                        udp_echo(datagrams, mixed, address, bytes(range(256)) * 48)
                    if reconnect:
                        with tcp(mixed, "reconnect.example") as closing:
                            assert read(closing, len(b"reconnect")) == b"reconnect"
                        time.sleep(0.2)
                        with tcp(mixed, "echo.example") as resumed:
                            tcp_echo(resumed, b"new QUIC connection")
                else:
                    with tcp(mixed, "echo.example", accepted=False):
                        pass
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
        if expected_ok:
            assert len(events) == 1 + reconnect, events
            assert all(event[2] == sni for event in events), events
            assert all(event[3:] == (["true", "1"] if security == "ech-mtls" else ["false", "0"])
                       for event in events), events
        else:
            assert not events, events
        print(f"{Path(binary).name} {address} {mode} {security} routed={routed} hop_ports={hop_ports}: passed")


def exercise_subscription(binary, original, peer_binary, *, over_http):
    providers = runpy.run_path(str(CASES / "proxy-provider-parity.py"))
    ctl, mixed = free_ports(2)
    address = "::1" if over_http else LOOPBACK
    protocol = "wechat-video" if over_http else "udp"
    mode = "wechat-xplus" if over_http else "plain"
    extra = {"MAHORO_HYSTERIA_OBFS": "", "MAHORO_HYSTERIA_ALPN": "hysteria-subscription"}
    with (
        tempfile.TemporaryDirectory(prefix="mahoro-hysteria-subscription-") as directory,
        peer(peer_binary, address, mode, extra) as (port, cert, events),
        ExitStack() as feeds,
    ):
        authority = f"[{address}]:0{port:o}" if over_http else f"{address}:{port}"
        query = (
            "?auth=h%00%FF&auth=ignored&up=600+Mbps&upmbps=1&down=&downmbps=960"
            "&peer=localhost&alpn=hysteria-subscription,other&unrelated=%GG"
            f"&protocol={protocol}"
        )
        if over_http:
            query += "&obfs=%00fixture%FF&insecure=True"
        uri = "HyStErIa://" + authority + "/"
        feed = f"{uri}{query}#Hy%20URI\r\n{uri}{query}#Hy%20URI\r\n{uri}{query}#bad%GG\r\n".encode()
        fixtures = {}
        provider = {"type": "file", "path": "nodes.txt"}
        if over_http:
            encoded = base64.b64encode(feed).rstrip(b"=")
            server = http.server.ThreadingHTTPServer((LOOPBACK, 0), providers["SubscriptionFeed"])
            server.requests = []
            server.responses = {"/nodes": (200, '"hysteria"', encoded, None)}
            feed_port = feeds.enter_context(providers["serving"](server))
            provider.update({"type": "http", "proxy": "DIRECT", "url": f"http://{LOOPBACK}:{feed_port}/nodes"})
        else:
            fixtures["nodes.txt"] = feed
        ca = ssl.DER_cert_to_PEM_cert(cert)
        config = {
            "mixed-port": mixed, "ipv6": True, "log-level": "warning",
            "tls": {"custom-certifactes": [ca]},
            "proxy-providers": {"Nodes": provider},
            "proxy-groups": [{"name": "Choice", "type": "select", "use": ["Nodes"]}],
            "rules": ["MATCH,Choice"],
        }
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}
        if binary == original:
            ca_file = Path(directory, "ca.pem")
            ca_file.write_text(ca)
            env["SSL_CERT_FILE"] = str(ca_file)
        with daemon(binary, json.dumps(config), ctl, mixed, fixtures=fixtures, env=env) as home:
            def read_nodes():
                return request(ctl, "GET", "/providers/proxies/Nodes")

            names = ["Hy URI", "Hy URI-01"]
            _, _, contents = providers["wait_until"](
                read_nodes,
                lambda response: response[0] == 200 and len(response[2]["proxies"]) == len(names),
                "provider did not load both Hysteria links",
            )
            nodes = contents["proxies"]
            assert [node["name"] for node in nodes] == names, contents
            assert all(node["type"] == "Hysteria" and node["udp"] for node in nodes), nodes
            for name in names:
                assert request(ctl, "PUT", "/proxies/Choice", body={"name": name})[0] == 204
                with tcp(mixed, "echo.example") as stream, udp_client() as datagrams:
                    tcp_echo(stream, b"via Hysteria URI")
                    udp_echo(datagrams, mixed, address, b"UDP via Hysteria URI")
            if over_http:
                assert (home / "nodes.txt").read_bytes() == encoded
                server.responses["/nodes"] = (200, '"invalid"', b"invalid subscription", None)
            else:
                (home / "nodes.txt").write_text("invalid subscription")
            assert request(ctl, "PUT", "/providers/proxies/Nodes")[0] == 503
            assert [node["name"] for node in read_nodes()[2]["proxies"]] == names
        assert not fallback.exists() or not fallback.read_text(), fallback
    assert len(events) == len(names), events
    print(f"{Path(binary).name} {'HTTP Base64' if over_http else 'file plaintext'} Hysteria URI: passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--original", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--port-hopping", action="store_true")
    mode.add_argument("--subscription", action="store_true")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    for binary in [args.original, *args.binaries]:
        if args.subscription:
            exercise_subscription(binary, args.original, args.peer, over_http=False)
            exercise_subscription(binary, args.original, args.peer, over_http=True)
            continue
        if args.port_hopping:
            exercise(binary, args.original, args.peer, LOOPBACK, "plain", "trusted", hop_ports=1)
            exercise(binary, args.original, args.peer, LOOPBACK, "plain", "trusted", hop_ports=3)
            exercise(binary, args.original, args.peer, "::1", "udp-xplus", "skip", hop_ports=3)
            exercise(binary, args.original, args.peer, LOOPBACK, "udp-xplus", "trusted",
                     routed=True, hop_ports=3)
            continue
        exercise(binary, args.original, args.peer, LOOPBACK, "plain", "trusted", reconnect=True)
        exercise(binary, args.original, args.peer, "::1", "udp-xplus", "skip")
        exercise(binary, args.original, args.peer, LOOPBACK, "wechat", "pin")
        exercise(binary, args.original, args.peer, LOOPBACK, "wechat-xplus", "name", routed=True)
        exercise(binary, args.original, args.peer, LOOPBACK, "plain", "ech-mtls")
        exercise(binary, args.original, args.peer, LOOPBACK, "plain", "wrong-pin")
        exercise(binary, args.original, args.peer, LOOPBACK, "plain", "wrong-auth")


if __name__ == "__main__":
    main()
