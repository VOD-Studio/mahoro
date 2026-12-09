#!/usr/bin/env python3
"""Exercise AnyTLS outbounds through a pinned Mihomo listener over loopback."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import queue
import runpy
import socketserver
import ssl
import tempfile


CASES = Path(__file__).resolve().parent
tcp = runpy.run_path(str(CASES / "shadowsocks-tcp-parity.py"))
udp = runpy.run_path(str(CASES / "socks-udp-parity.py"))
reuse = runpy.run_path(str(CASES / "snell-reuse-parity.py"))
provider = runpy.run_path(str(CASES / "proxy-provider-parity.py"))
daemon, free_ports, proxy_client, read, request, serving, LOOPBACK = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving", "LOOPBACK")
)
PASSWORD = "anytls-outbound-fixture"
CERTIFICATE_NAME = "verified.fixture.test"


def listener(port):
    return {
        "name": "Peer", "type": "anytls", "listen": LOOPBACK, "port": port,
        "users": {"fixture": PASSWORD}, "certificate": "cert.pem", "private-key": "key.pem",
        "padding-scheme": "stop=4\n0=9-9\n1=171-171,c,201-201\n2=100-100",
    }


def node(name, port, fingerprint, **overrides):
    return {
        "name": name, "type": "anytls", "server": LOOPBACK, "port": port, "password": PASSWORD,
        "udp": True, "sni": "outer.fixture.test", "name-cert-verify": CERTIFICATE_NAME,
        "fingerprint": fingerprint, "client-metadata": "anytls-parity-fixture",
    } | overrides


def verify_tcp_reuse(mixed, ctl, relay_ctl, primary, alternate, reuse_enabled):
    with proxy_client(mixed, primary, "socks5") as first:
        reuse["exchange"](first, b"first AnyTLS logical stream")
        initial = reuse["ingress"](relay_ctl, "Peer", primary)
        source = str(first.getsockname()[1])
        reuse["finish"](first)
    reuse["wait_for_close"](ctl, source)
    with proxy_client(mixed, alternate, "socks5") as second:
        reuse["exchange"](second, b"second AnyTLS logical stream")
        subsequent = reuse["ingress"](relay_ctl, "Peer", alternate)
        assert (initial == subsequent) == reuse_enabled, (initial, subsequent, reuse_enabled)
        with proxy_client(mixed, primary, "socks5") as concurrent:
            reuse["exchange"](concurrent, b"concurrent AnyTLS logical stream")
            assert reuse["ingress"](relay_ctl, "Peer", primary) != subsequent
            reuse["finish"](concurrent)
        second.sendall(b"still active")
        assert read(second, 12) == b"still active"
        reuse["finish"](second)


class Cover(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as stream:
                while data := stream.recv(4096):
                    stream.sendall(data)
        except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
            pass


def tls_cases(stack, original, identity, include_restls):
    ech = runpy.run_path(str(CASES / "controller-ech-parity.py"))
    shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
    cover = shadow["handshake_server"](stack, identity, handler=Cover)
    destination = f"{LOOPBACK}:{cover.server_address[1]}"
    outer_password = "anytls-outer-fixture"
    user = {"username": "outer", "password": outer_password}
    ech_config, ech_key = ech["ech_key"](original)
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-anytls-mtls-")))
    ca, client, _ = ech["mtls"]["credentials"](directory)
    modes = [
        (f"ShadowTLS{version}", {
            "shadow-tls": {"enable": True, "version": version, "password": outer_password,
                           "handshake": {"dest": destination}, "strict-mode": version == 3}
                          | ({"users": [{"name": "outer", "password": outer_password}]} if version == 3 else {}),
        }, {"shadow-tls-opts": {"version": version, "password": outer_password}})
        for version in (1, 2, 3)
    ]
    modes.extend([
        ("JLS", {"jls-config": {"enable": True, "dest": destination, "sni": CERTIFICATE_NAME, "users": [user]}},
         {"jls-opts": user, "sni": CERTIFICATE_NAME}),
        ("ECH", {"ech-key": ech_key}, {"ech-opts": {"enable": True, "config": ech_config}, "sni": CERTIFICATE_NAME}),
        ("MutualTLS", {"client-auth-type": "require-and-verify", "client-auth-cert": "client-ca.pem"},
         {"certificate": "client.pem", "private-key": "client.key"}),
    ])
    if include_restls:
        script = "250?20,350~100,600"
        for hint, version in (("tls12", ssl.TLSVersion.TLSv1_2), ("tls13", ssl.TLSVersion.TLSv1_3)):
            server = shadow["handshake_server"](stack, identity, handler=Cover)
            server.context.minimum_version = server.context.maximum_version = version
            modes.append((f"Restls{hint.upper()}", {
                "res-tls": {"enable": True, "password": outer_password,
                            "dest": f"{LOOPBACK}:{server.server_address[1]}", "proxy": "DIRECT", "restls-script": script},
            }, {"sni": CERTIFICATE_NAME, "alpn": ["http/1.1"],
                "restls-opts": {"password": outer_password, "version-hint": hint, "restls-script": script}}))
    return modes, {"client-ca.pem": ca.read_bytes()}, {"client.pem": client[0].read_bytes(), "client.key": client[1].read_bytes()}


def verify(binary, original, cert, key, first, second, echo, echo_v6, security, *, relay_binary=None):
    modes, relay_files, client_files = security
    relay_ctl, relay_mixed, port, ctl, mixed, hop_ctl, hop_mixed, *tls_ports = free_ports(7 + len(modes))
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    nodes = [
        node("Pooled", port, fingerprint),
        node("Dedicated", port, fingerprint, **{"disable-reuse": True}),
        node("Chained", port, fingerprint, **{"dialer-proxy": "Hop"}),
        node("WrongPassword", port, fingerprint, password="wrong"),
        node("WrongPin", port, "00" * 32),
        node("TcpOnly", port, fingerprint, udp=False),
    ]
    listeners = [listener(port)]
    for (name, server_options, client_options), tls_port in zip(modes, tls_ports, strict=True):
        bind = listener(tls_port) | {"name": name} | server_options
        if any(field in bind for field in ("shadow-tls", "res-tls", "jls-config")):
            del bind["certificate"], bind["private-key"]
        listeners.append(bind)
        nodes.append(node(name, tls_port, fingerprint, **client_options))
    config = {
        "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
        "proxies": [{"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop_mixed}, *nodes],
        "proxy-groups": [{"name": "Choose", "type": "select", "proxies": [item["name"] for item in nodes]}],
        "hosts": {"udp.fixture.test": LOOPBACK}, "rules": ["MATCH,Choose", "MATCH,REJECT"],
    }
    relay = {"mixed-port": relay_mixed, "mode": "direct", "ipv6": True, "log-level": "warning",
             "listeners": listeners}
    hop = {"mixed-port": hop_mixed, "mode": "direct", "log-level": "warning"}
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-anytls-outbound-"))
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(relay_binary or original, json.dumps(relay), relay_ctl, relay_mixed,
                                   relay_files | {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}, env=env))
        stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_mixed))
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, client_files, env=env))

        for name in ("Pooled", "Dedicated", "Chained"):
            status, _, desc = request(ctl, "GET", f"/proxies/{name}")
            assert status == 200 and desc["type"] == "AnyTLS" and desc["udp"] is True and desc["uot"] is True, desc
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            verify_tcp_reuse(mixed, ctl, relay_ctl, first, second, name != "Dedicated")
            with ExitStack() as flows:
                sock = udp["start_client"](flows, seconds=5)
                dst = udp["target"](LOOPBACK, echo)
                source = udp["exchange"](sock, mixed, dst, b"IPv4 through AnyTLS")
                assert udp["exchange"](sock, mixed, dst, b"") == source
                named = udp["target"]("udp.fixture.test", echo)
                assert udp["exchange"](sock, mixed, named, b"resolved", origin=dst) == source
                udp["exchange"](sock, mixed, udp["target"]("::1", echo_v6), b"IPv6 through AnyTLS")
                entry = udp["connection"](ctl, sock)
                assert name in entry["chains"], entry
                assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
            print(f"{Path(binary).name}: {name} AnyTLS TCP, UDP and carrier lifetime passed", flush=True)

        for name, _, _ in modes:
            print(f"{Path(binary).name}: checking AnyTLS {name}", flush=True)
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            with ExitStack() as flows:
                stream = flows.enter_context(proxy_client(mixed, first, "socks5"))
                reuse["exchange"](stream, b"AnyTLS over " + name.encode())
                reuse["ingress"](relay_ctl, name, first)
                sock = udp["start_client"](flows, seconds=5)
                udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"UDP on same transport type")
                assert name in udp["connection"](ctl, sock)["chains"]
            print(f"{Path(binary).name}: AnyTLS {name} TCP and UDP passed", flush=True)

        for name in ("WrongPassword", "WrongPin", "TcpOnly"):
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            if name == "TcpOnly":
                assert request(ctl, "GET", "/proxies/TcpOnly")[2]["udp"] is False
            with ExitStack() as flows:
                sock = udp["start_client"](flows, seconds=0.7)
                payload = b"\0\0\0" + udp["target"](LOOPBACK, echo) + b"must not transit"
                udp["no_reply"](sock, mixed, payload)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
        print(f"{Path(binary).name}: wrong password, wrong certificate pin and disabled UDP passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--base-only", action="store_true", help="skip additional TLS modes")
    scope.add_argument("--restls", action="store_true", help="include Restls over TLS 1.2 and TLS 1.3")
    scope.add_argument("--fingerprints-only", action="store_true", help="compare only fingerprinted TLS")
    scope.add_argument("--jls-fallback-only", action="store_true", help="check ordinary TLS through fingerprinted JLS")
    parser.add_argument("--fingerprint-carrier",
                        choices=("TLS", "ShadowTLS2", "ShadowTLS3", "JLS", "RestlsTLS12", "RestlsTLS13"))
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert, key = stack.enter_context(provider["loopback_certificate"](CERTIFICATE_NAME))
        first, second = [stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
                         for _ in range(2)]
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        binaries = [str(Path(binary).resolve()) for binary in (original, args.build, args.front_door)
                    if binary and (not args.reference_only or binary == original)]
        if args.jls_fallback_only:
            verify_jls_fallbacks(binaries, (cert, key), first)
            return
        include_restls = args.restls or (args.fingerprint_carrier or "").startswith("Restls")
        security = ([], {}, {}) if args.base_only else tls_cases(stack, original, (cert, key), include_restls)
        if not args.base_only:
            fingerprint_modes = [case for case in security[0]
                                 if case[0] in ("ShadowTLS2", "ShadowTLS3", "JLS") or case[0].startswith("Restls")]
            shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
            cover = shadow["handshake_server"](stack, (cert, key), handler=Cover)
            # Go can deliver late TLS 1.3 tickets as inner data after its handoff.
            cover.context.num_tickets = 0
            name, server, client = fingerprint_modes[0]
            handshake = {"dest": f"{LOOPBACK}:{cover.server_address[1]}"}
            fingerprint_modes[0] = (name, {"shadow-tls": server["shadow-tls"] | {"handshake": handshake}}, client)
        if not args.fingerprints_only:
            security[0].extend(
                (f"{name}Chrome", server, client | {"client-fingerprint": "chrome"})
                for name, server, client in tuple(security[0])
                if name in ("ECH", "MutualTLS", "ShadowTLS1")
            )
            echo_v6 = stack.enter_context(serving(udp["EchoV6"](("::1", 0), udp["Echo"])))
            for binary in binaries:
                verify(binary, original, cert, key, first, second, echo, echo_v6, security)
        if not args.base_only:
            compare_fingerprints(binaries, original, cert, key, first, echo, fingerprint_modes, args.fingerprint_carrier)
            if args.fingerprint_carrier in (None, "JLS"):
                verify_jls_fallbacks(binaries, (cert, key), first)


def compare_fingerprints(binaries, original, cert, key, target, echo, modes, selected):
    tls = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
    for carrier, server_options, client_options in (("TLS", {}, {}), *modes):
        if selected is not None and carrier != selected:
            continue
        cases = [(profile, {}) for profile in (*tls["FINGERPRINTS"], "random")]
        if carrier.startswith("Restls"):
            cases = [(profile, {}) for profile in ("chrome", "firefox", "safari", "ios", "", "chrome120")]
        if carrier in ("ShadowTLS2", "ShadowTLS3"):
            cases.append(("chrome", {"alpn": ["http/1.1"]}))
        if carrier == "ShadowTLS3":
            # Compare randomized separately with a controlled cover group.
            cases = [(profile, options) for profile, options in cases if profile != "randomized"]
        if carrier == "JLS":
            cases.extend(("chrome", {"alpn": alpn}) for alpn in (["http/1.1"], ["h2"], []))
        for profile, options in cases:
            expected = None
            inbound = server_options
            if carrier == "ShadowTLS3" and profile in ("android", "360"):
                inbound = {"shadow-tls": server_options["shadow-tls"] | {"strict-mode": False}}
            for binary in binaries:
                print(f"{binary}: AnyTLS {carrier} fingerprint {profile} {options or ''}", flush=True)
                hello = verify_fingerprint(binary, original, cert, key, target, echo, tls, profile,
                                           inbound, client_options | options)
                if hello is not None and carrier == "ShadowTLS2":
                    extensions = dict(hello[-1])
                    assert 0x11EC not in extensions[10]
                    assert all(entry[0] != 0x11EC for entry in extensions.get(51, ()))
                    if profile == "chrome_pq":
                        assert 0x6399 in extensions[10]
                        assert any(entry[0] == 0x6399 for entry in extensions[51])
                    if options:
                        assert extensions[16] == "000908687474702f312e31", extensions[16]
                if binary == original:
                    expected = hello
                elif profile not in ("random", "randomized"):
                    assert hello == expected, (carrier, profile, expected, hello)
                if carrier == "JLS" and profile == "chrome" and not options and binary != original:
                    native_hello = verify_fingerprint(binary, binary, cert, key, target, echo, tls, profile,
                                                      inbound, client_options)
                    assert native_hello == expected, (carrier, profile, expected, native_hello)
        print(f"AnyTLS {carrier} fingerprint parity passed for {len(cases)} cases per binary",
              flush=True)
        if carrier == "ShadowTLS3":
            verify_shadow_tls_v3_randomized(binaries, original, cert, key, target, echo, tls,
                                            server_options, client_options)


def verify_shadow_tls_v3_randomized(binaries, original, cert, key, target, echo, tls,
                                    server_options, client_options):
    shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
    with ExitStack() as stack:
        for group in ("X25519", "prime256v1"):
            cover = shadow["handshake_server"](stack, (cert, key), handler=Cover)
            cover.context.minimum_version = ssl.TLSVersion.TLSv1_3
            cover.context.set_ecdh_curve(group)
            cover.context.num_tickets = 0
            handshake = {"dest": f"{LOOPBACK}:{cover.server_address[1]}"}
            inbound = {"shadow-tls": server_options["shadow-tls"] | {"handshake": handshake}}
            alpns = (None, ["http/1.1"], ["h2"], []) if group == "X25519" else (None,)
            for binary in binaries:
                for alpn in alpns:
                    options = client_options if alpn is None else client_options | {"alpn": alpn}
                    for _ in range(32 if group == "prime256v1" else 8):
                        hello = verify_fingerprint(binary, original, cert, key, target, echo, tls,
                                                   "randomized", inbound, options, shadow_cover_group=group)
                        extensions = dict(hello[-1])
                        expected_order = [0, 11, 35, 65281, 23, 18, 5, 10, 13, 50]
                        if 16 in extensions:
                            expected_order.append(16)
                        assert list(extensions) == expected_order + [43, 51, 45], extensions
                        if alpn != []:
                            expected_alpn = {("h2",): "0003026832", ("http/1.1",): "000908687474702f312e31"}
                            assert extensions[16] == expected_alpn.get(tuple(alpn or ()), "000c02683208687474702f312e31")
                        if unadvertised_share(extensions):
                            continue
                        if group == "X25519" or needs_p256_retry(extensions):
                            break
                    else:
                        raise AssertionError(f"{binary}: randomized did not exercise {group} with ALPN {alpn}")
                    print(f"{binary}: ShadowTLS v3 randomized {group} with ALPN {alpn} matched", flush=True)


def unadvertised_share(extensions):
    return any(group not in extensions[10] for group, _, _ in extensions[51])


def needs_p256_retry(extensions):
    return all(group != 23 for group, _, _ in extensions[51])


def verify_fingerprint(binary, original, cert, key, target, echo, tls, profile, server_options,
                       client_options, *, shadow_cover_group=None):
    relay_ctl, relay_mixed, port, ctl, mixed = free_ports(5)
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    inbound = listener(port) | server_options
    restls = "res-tls" in inbound
    jls = "jls-config" in inbound
    if "shadow-tls" in inbound or restls or jls:
        del inbound["certificate"], inbound["private-key"]
    relay = {"mixed-port": relay_mixed, "mode": "direct", "listeners": [inbound]}
    with ExitStack() as flows:
        directory = flows.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-anytls-browser-"))
        fallback = Path(directory, "fallback.log")
        capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), tls["Capture"])
        capture.daemon_threads = True
        capture.upstream = (LOOPBACK, port)
        capture.fingerprint = ({"firefox": "firefox105", "safari": "safari16", "ios": "ios"}
                               .get(profile, "chrome_psk_shuffle") if restls else profile)
        capture.hellos, capture.alerts = queue.Queue(), None
        if shadow_cover_group == "prime256v1":
            capture.retry_hellos, capture.alerts = queue.Queue(), queue.Queue()
        capture.standard_order = inbound.get("shadow-tls", {}).get("version") == 3
        capture.reject_before_hello = jls and profile in ("android", "360")
        capture_port = flows.enter_context(serving(capture))
        proxy = node("Browser", capture_port, fingerprint,
                     **(client_options | {"client-fingerprint": profile, "disable-reuse": True}))
        config = {"mixed-port": mixed, "mode": "rule", "rules": ["MATCH,Browser"], "log-level": "warning",
                  "proxies": [proxy]}
        if restls:
            # Give TCP and UDP each a fresh Go certificate-ticket cache to compare first handshakes.
            config["proxies"].append(proxy | {"name": "Datagrams"})
            config["rules"].insert(0, "NETWORK,udp,Datagrams")
        flows.enter_context(daemon(original, json.dumps(relay), relay_ctl, relay_mixed,
                                   {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}))
        flows.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        if profile in tls["PSK_PRESETS"] or capture.reject_before_hello:
            tls["vmess"]["brutal"]["failed_tunnel"](mixed, target)
            sock = udp["start_client"](flows, seconds=0.6)
            udp["no_reply"](sock, mixed, b"\0\0\0" + udp["target"](LOOPBACK, echo) + b"empty PSK")
            assert capture.hellos.empty(), "rejected fingerprint sent a ClientHello"
            hello = None
        else:
            stream = flows.enter_context(proxy_client(mixed, target, "socks5"))
            hello = None
            if profile == "randomized" and (jls or shadow_cover_group):
                hello, _ = capture.hellos.get(timeout=5)
                extensions = dict(hello[-1])
                if jls:
                    # The pinned JLS server picks the hybrid group first and forbids retry.
                    reject = 0x11EC in extensions[10] and not any(
                        group == 0x11EC for group, _, _ in extensions[51]
                    )
                else:
                    # The cover rejects a share for an unadvertised group. The pinned client
                    # also rejects P-256 when selected directly or through HelloRetryRequest.
                    reject = shadow_cover_group == "prime256v1" or unadvertised_share(extensions)
                if reject:
                    assert stream.recv(1) == b"", "unusable randomized handshake forwarded TCP"
                    if (shadow_cover_group == "prime256v1" and not unadvertised_share(extensions)
                            and needs_p256_retry(extensions)):
                        retry, same_random, changed_session_id = capture.retry_hellos.get(timeout=5)
                        retry_extensions = dict(retry[-1])
                        assert same_random and changed_session_id, retry
                        assert retry_extensions[51] == ((23, 65, ""),) and 50 not in retry_extensions, retry
                        assert capture.alerts.get(timeout=5) == b"\x02\x2f"
                    sock = udp["start_client"](flows, seconds=0.6)
                    udp["no_reply"](sock, mixed, b"\0\0\0" + udp["target"](LOOPBACK, echo) + b"rejected handshake")
                    assert not fallback.exists() or not fallback.read_bytes(), fallback
                    print(f"{binary}: rejected unusable randomized handshake", flush=True)
                    return hello
            reuse["exchange"](stream, b"fingerprinted AnyTLS TCP")
            if hello is None:
                hello, _ = capture.hellos.get(timeout=5)
            sock = udp["start_client"](flows, seconds=5)
            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"fingerprinted AnyTLS UDP")
            udp_hello, _ = capture.hellos.get(timeout=5)
            assert hello == udp_hello, (hello, udp_hello)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
        return hello


class JlsHttpCover(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as stream:
                if stream.selected_alpn_protocol() == "h2":
                    self.verify_h2(stream)
                else:
                    with stream.makefile("rb") as reader:
                        assert reader.readline() == b"GET / HTTP/1.1\r\n"
                        headers = {}
                        while (line := reader.readline()) and line != b"\r\n":
                            name, value = line.strip().split(b": ", 1)
                            headers[name.lower()] = value.lower()
                    assert headers[b"host"] == CERTIFICATE_NAME.encode(), headers
                    assert headers[b"user-agent"] == b"chrome", headers
                    padding = headers[b"cookie"].removeprefix(b"padding=")
                    assert 30 <= len(padding) <= 61 and set(padding) == {48}, headers
                    stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                self.server.gets.put(stream.selected_alpn_protocol())
        except (EOFError, TimeoutError, ssl.SSLError):
            return

    @staticmethod
    def verify_h2(stream):
        assert read(stream, 24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        stream.sendall(bytes.fromhex("000000040000000000"))  # SETTINGS
        while True:
            header = read(stream, 9)
            payload = read(stream, int.from_bytes(header[:3]))
            if header[3] == 1:
                assert header[5:] == b"\0\0\0\1" and payload, (header, payload)
                stream.sendall(bytes.fromhex("00000101050000000188"))  # HEADERS, :status 200
                return


def verify_jls_fallbacks(binaries, identity, target):
    shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
    for binary in binaries:
        for protocol, trusted, retry in (("http/1.1", True, False), ("h2", True, False),
                                         ("http/1.1", False, False), ("http/1.1", True, True)):
            with ExitStack() as stack:
                cover = shadow["handshake_server"](stack, identity, handler=JlsHttpCover)
                cover.context.set_alpn_protocols([protocol])
                cover.context.num_tickets = 0
                if retry:
                    cover.context.set_ecdh_curve("prime256v1")
                cover.gets = queue.Queue()
                ctl, mixed = free_ports(2)
                proxy = node("TLS", cover.server_address[1], "", **{
                    "sni": CERTIFICATE_NAME, "alpn": [protocol], "client-fingerprint": "chrome",
                    "disable-reuse": True, "jls-opts": {"username": "user", "password": "fixture"},
                })
                config = {"mixed-port": mixed, "mode": "rule", "proxies": [proxy], "rules": ["MATCH,TLS"]}
                if trusted:
                    config["tls"] = {"custom-certifactes": [identity[0].read_text()]}
                directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-anytls-jls-fallback-"))
                fallback = Path(directory, "fallback.log")
                stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                          env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
                with proxy_client(mixed, target, "socks5") as stream:
                    assert stream.recv(1) == b"", "ordinary TLS unexpectedly passed JLS authentication"
                if trusted:
                    assert cover.gets.get(timeout=5) == protocol
                else:
                    assert cover.gets.empty(), "untrusted TLS received an HTTP request"
                assert not fallback.exists() or not fallback.read_bytes(), fallback
        print(f"{binary}: JLS HTTP/1.1, HTTP/2, untrusted certificate and HelloRetryRequest passed", flush=True)


if __name__ == "__main__":
    main()
