#!/usr/bin/env python3
"""Compare URL subscription loading and real outbound traffic against mihomo."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import http.server
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import tempfile
from urllib.parse import quote_from_bytes, urlencode

providers = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
SocksRelay = providers["SocksRelay"]
SubscriptionFeed = providers["SubscriptionFeed"]
compare = providers["compare"]
daemon = providers["daemon"]
free_ports = providers["free_ports"]
loopback_certificate = providers["loopback_certificate"]
normalize_provider = providers["normalize_provider"]
proxy_client = providers["proxy_client"]
request = providers["request"]
serving = providers["serving"]
wait_until = providers["wait_until"]
LOOPBACK = providers["LOOPBACK"]


class AuthenticatedSocksRelay(SocksRelay):
    def read_greeting(self):
        assert self.rfile.read(3) == b"\x05\x01\x02"
        self.wfile.write(b"\x05\x02")
        assert self.rfile.read(2) == b"\x01\x05"
        assert self.rfile.read(5) == b"alice"
        assert self.rfile.read(1) == b"\x06"
        assert self.rfile.read(6) == b"secret"
        self.wfile.write(b"\x01\x00")
        return True


class HttpConnectRelay(socketserver.StreamRequestHandler):
    def handle(self):
        request_line = self.rfile.readline()
        if not request_line:
            return
        assert request_line.startswith(b"CONNECT ")
        headers = {}
        for line in iter(self.rfile.readline, b"\r\n"):
            if not line:
                return
            name, value = line.rstrip().split(b":", 1)
            headers[name.lower()] = value.strip()
        assert headers[b"proxy-authorization"] == b"Basic " + base64.b64encode(b"alice:secret")
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        assert self.rfile.read(4) == b"ping"
        self.wfile.write(b"pong")


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        while payload := self.rfile.read(4):
            self.wfile.write(b"pong" if payload == b"ping" else payload)


def provider_state(port, name, expected):
    path = f"/providers/proxies/{name}"
    status, headers, value = wait_until(
        lambda: request(port, "GET", path),
        lambda result: result[0] == 200 and len(result[2]["proxies"]) == len(expected),
        f"{name} did not load {expected}",
    )
    assert [proxy["name"] for proxy in value["proxies"]] == expected, value
    normalize_provider(value)
    return status, headers, value


def subscription_info(binary):
    ctl, mixed = free_ports(2)
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), SubscriptionFeed)
    server.requests = []
    headers = {
        "numeric separators and hexadecimal floats":
            "Upload=1_2;download=1.3_5e2;total=0x1.2p10;expire=0x_f.fp+4",
        "nonfinite and out of range":
            "upload=NaN;download=-inF;total=+Infinity;expire=9223372036854775808",
        "invalid fields keep the last accepted value":
            "upload=20;upload=1__3;download=31;download=1e309;total=56;total=+NaN;expire=-42.9",
        "integer precision before floating point fallback":
            "upload=9223372036854775807;download=-9223372036854775809;total=1e-400;expire=1_000.75",
    }
    cases = {}
    with serving(server) as port:
        feed = providers["nodes_yaml"](7890, "node")
        server.responses = {"/nodes": (200, None, feed, None)}
        config = {
            "mixed-port": mixed, "log-level": "silent",
            "proxy-providers": {"nodes": {"type": "http", "url": f"http://{LOOPBACK}:{port}/nodes",
                                          "proxy": "DIRECT"}},
            "rules": ["MATCH,DIRECT"],
        }
        with daemon(binary, json.dumps(config), ctl, mixed):
            provider_state(ctl, "nodes", ["node"])
            for label, value in headers.items():
                server.responses["/nodes"] = (200, None, feed, value)
                assert request(ctl, "PUT", "/providers/proxies/nodes")[0] == 204
                cases[label] = provider_state(ctl, "nodes", ["node"])[2]["subscriptionInfo"]
    return cases


def route_through(ctl, mixed, destination, group, name, provider):
    result = request(ctl, "PUT", f"/proxies/{group}", body={"name": name})
    assert result[0] == 204
    with proxy_client(mixed, destination, "http") as stream:
        stream.sendall(b"ping")
        with stream.makefile("rb") as result:
            assert result.read(4) == b"pong", name
        active = request(ctl, "GET", "/connections")[2]["connections"]
        connection = next(value for value in active if value["metadata"]["sourcePort"] == str(stream.getsockname()[1]))
        assert connection["chains"] == [name, group]
        assert connection["providerChains"] == [provider, ""]
        return {key: connection[key] for key in ("chains", "providerChains", "rule")}


def http_and_socks(binary):
    ctl, mixed, destination = free_ports(3)
    cases = {}
    with (
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), AuthenticatedSocksRelay)) as auth,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), HttpConnectRelay)) as http,
    ):
        credential = base64.b64encode(b"alice:secret").decode()
        lines = [
            f"socks5://{LOOPBACK}:{socks}?metadata=%GG#Echo%20Primary  ",
            f"socks://{credential}@{LOOPBACK}:{auth}#Echo%20Primary",
            f"http://alice:secret@{LOOPBACK}:{http}#Basic+HTTP",
            "https://[::1]:443#TLS",
            "http://EXAMPLE.test:80",
            "socks5h://[::1]:1080",
            "unknown://localhost:1234#Ignored",
            "http://no-port.test#Ignored",
        ]
        raw = ("\r\n".join(lines) + "\r\n").encode()
        padded = base64.b64encode(raw)
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  clear:
    type: file
    path: feeds/clear.txt
  padded:
    type: file
    path: feeds/padded.txt
    exclude-type: http
  unpadded:
    type: file
    path: feeds/unpadded.txt
    filter: "^TLS$"
proxy-groups:
  - {{name: choose, type: select, use: [clear]}}
rules: ["MATCH,choose"]
"""
        fixtures = {
            "feeds/clear.txt": raw,
            "feeds/padded.txt": b"\r\n".join(padded[index:index + 76] for index in range(0, len(padded), 76)),
            "feeds/unpadded.txt": padded.rstrip(b"="),
        }
        names = ["Echo Primary", "Echo Primary-01", "Basic+HTTP", "TLS", "EXAMPLE.test:80", "::1:1080"]
        with daemon(binary, config, ctl, mixed, fixtures) as home:
            cases["plain URI list"] = provider_state(ctl, "clear", names)
            cases["line wrapped Base64 with filtering"] = provider_state(ctl, "padded", names[:2] + names[-1:])
            cases["unpadded Base64"] = provider_state(ctl, "unpadded", ["TLS"])
            for node in names[:3]:
                cases[f"routed via {node}"] = route_through(ctl, mixed, destination, "choose", node, "clear")
            (home / "feeds" / "clear.txt").write_text("no recognized subscription data")
            status, headers, body = request(ctl, "PUT", "/providers/proxies/clear")
            message = body["message"]
            detail = "convert v2ray subscribe error: format invalid"
            assert status == 503 and message.endswith(detail), body
            cases["invalid subscription"] = status, headers, detail
            cases["retained provider after invalid subscription"] = provider_state(ctl, "clear", names)
    return cases


def shadowsocks(original, binary):
    upstream_ctl, upstream_mixed, ss_port, binary_port, ctl, mixed = free_ports(6)
    cipher, password = "aes-128-gcm", "fixture+secret!"
    binary_password = b"fixture\x00\xff"
    binary_yaml = base64.b64encode(binary_password).decode()
    upstream = f"""
mixed-port: {upstream_mixed}
log-level: silent
listeners:
  - name: ss-fixture
    type: shadowsocks
    listen: "{LOOPBACK}"
    port: {ss_port}
    cipher: "{cipher}"
    password: "{password}"
  - name: ss-binary-fixture
    type: shadowsocks
    listen: "{LOOPBACK}"
    port: {binary_port}
    cipher: "{cipher}"
    password: !!binary {binary_yaml}
rules: ["MATCH,DIRECT"]
"""
    authority = f"{LOOPBACK}:{ss_port}"
    standard = base64.b64encode(f"{cipher}:{password}".encode()).decode()
    url_safe = base64.urlsafe_b64encode(f"{cipher}:{password}".encode()).decode().rstrip("=")
    legacy = base64.b64encode(f"{cipher}:{password}@{authority}".encode()).decode().rstrip("=")
    binary_authority = f"{LOOPBACK}:{binary_port}"
    binary_userinfo = base64.urlsafe_b64encode(cipher.encode() + b":" + binary_password).decode().rstrip("=")
    feed = f"""ss://{cipher}:fixture%2Bsecret%21@{authority}#Plain
ss://{url_safe}@{authority}/?uot=1#SIP002
ss://{standard}@{authority}#Standard%20Base64
ss://{legacy}#Legacy
ss://{binary_userinfo}@{binary_authority}#Binary%20Base64
ss://{cipher}:fixture%00%FF@{binary_authority}#Binary%20Plain
ss://{url_safe}@{LOOPBACK}:0{ss_port:o}#Octal%20SS
ss://malformed@{authority}#Ignored
"""
    config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  nodes:
    type: file
    path: shadowsocks.txt
proxy-groups:
  - {{name: choose, type: select, use: [nodes]}}
rules: ["MATCH,choose"]
"""
    cases = {}
    with (
        daemon(original, upstream, upstream_ctl, upstream_mixed),
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as destination,
        daemon(binary, config, ctl, mixed, {"shadowsocks.txt": feed.encode()}),
    ):
        names = ["Plain", "SIP002", "Standard Base64", "Legacy", "Binary Base64", "Binary Plain", "Octal SS"]
        cases["all share link forms"] = provider_state(ctl, "nodes", names)
        assert cases["all share link forms"][2]["proxies"][1]["uot"]
        for name in names:
            cases[f"routed via {name}"] = route_through(ctl, mixed, destination, "choose", name, "nodes")
    return cases


def mieru(binary):
    ctl, mixed, destination = free_ports(3)
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), AuthenticatedSocksRelay)) as relay:
        feed = (
            f"mierus://alice:secret@{LOOPBACK}?port={relay}&port={relay}&protocol=TCP&protocol=UDP#Converted\n"
            f"socks5://alice:secret@{LOOPBACK}:0{relay:o}#Ordinary\n"
        )
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  converted:
    type: file
    path: feed.txt
    filter: "^Converted:"
    override:
      override-expr:
        - '.type = "socks5"'
  excluded:
    type: file
    path: feed.txt
    exclude-type: mieru
proxy-groups:
  - {{name: choose, type: select, use: [converted, excluded]}}
rules: ["MATCH,choose"]
"""
        names = [f"Converted:{relay}/TCP", f"Converted:{relay}/UDP"]
        with daemon(binary, config, ctl, mixed, {"feed.txt": feed.encode()}):
            converted = provider_state(ctl, "converted", names)
            route = route_through(ctl, mixed, destination, "choose", names[0], "converted")
            for proxy, transport in zip(converted[2]["proxies"], ("TCP", "UDP")):
                proxy["name"] = f"Converted:<port>/{transport}"
            route["chains"][0] = converted[2]["proxies"][0]["name"]
            return {
                "paired Mieru bindings reach the provider override": converted,
                "Mieru type exclusion preserves the SOCKS entry": provider_state(ctl, "excluded", ["Ordinary"]),
                # Validate the converted server, port and credentials using the explicit SOCKS override.
                "forward through converted definition": route,
                "preserve the ordinary SOCKS port's inferred base": route_through(ctl, mixed, destination, "choose", "Ordinary", "excluded"),
            }


def shadowsocksr(original, binary):
    socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
    upstream_ctl, upstream_mixed, ss_port, binary_port, ctl, mixed = free_ports(6)
    cipher, password = "aes-128-cfb", "密码:/+!"
    binary_password = b"\xfb\xff\x80\x00key"
    binary_profile = f"ss://{cipher}:{quote_from_bytes(binary_password, safe='')}@{LOOPBACK}:{binary_port}"
    upstream = {
        "mixed-port": upstream_mixed, "mode": "direct", "log-level": "warning",
        "ss-config": binary_profile,
        "listeners": [{"name": "ssr-fixture", "type": "shadowsocks", "listen": LOOPBACK,
                       "port": ss_port, "cipher": cipher, "password": password}],
    }

    def link(port, key, query, *, urlsafe=False):
        password_field = base64.b64encode(key).rstrip(b"=")
        data = f"{LOOPBACK}:{port}:origin:{cipher}:plain:".encode() + password_field + b"/?" + query
        if urlsafe:
            return b"SSR://" + base64.urlsafe_b64encode(data).rstrip(b"=")
        return b"ssr://" + base64.b64encode(data)

    remark = base64.urlsafe_b64encode("SSR 节点".encode()).rstrip(b"=")
    names = ["SSR 节点", "SSR 节点-01", "Binary", ""]
    raw = b"\r\n".join([
        link(ss_port, password.encode(), b"remarks=" + remark + b"&remarks=SWdub3JlZA&uot=1"),
        link(f"0{ss_port:o}", password.encode(), b"remarks=" + remark + b"&obfsparam=YWJj", urlsafe=True),
        link(binary_port, binary_password, b"remarks=QmluYXJ5&protoparam=YWJj"),
        link(ss_port, password.encode(), b""),
        link(ss_port, password.encode(), b"remarks=SWdub3JlZA&ignored=%GG"),
        link(ss_port, password.encode(), b"remarks=SWdub3JlZA;ignored=1"),
        b"ssr://" + base64.b64encode(b"missing slash and query"),
        b"ssr://invalid-base64!!!!",
        b"",
    ])
    encoded = base64.b64encode(raw)
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), SubscriptionFeed)
    server.requests = []
    server.responses = {"/ssr": (200, '"ssr"', encoded, None)}
    cases = {}
    with (
        serving(server) as feed_port,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as destination,
        serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])) as udp_port,
        daemon(original, json.dumps(upstream), upstream_ctl, upstream_mixed),
        tempfile.TemporaryDirectory(prefix="mahoro-ssr-subscription-") as directory,
    ):
        config = {
            "mixed-port": mixed, "log-level": "warning",
            "proxy-providers": {
                "file": {"type": "file", "path": "ssr.txt"},
                "http": {"type": "http", "path": "ssr-cache.txt", "proxy": "DIRECT",
                         "url": f"http://{LOOPBACK}:{feed_port}/ssr"},
            },
            "proxy-groups": [{"name": "choose", "type": "select", "use": ["file", "http"]}],
            "rules": ["MATCH,choose"],
        }
        fallback = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), ctl, mixed, {"ssr.txt": raw},
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}) as home:
            for provider in ("file", "http"):
                cases[f"{provider} SSR provider"] = provider_state(ctl, provider, names)
                assert all(node["type"] == "ShadowsocksR" and node["udp"] and not node["uot"]
                           for node in cases[f"{provider} SSR provider"][2]["proxies"])
            assert (home / "ssr-cache.txt").read_bytes() == encoded
            for name in names[:-1]:
                cases[f"TCP via {name}"] = route_through(ctl, mixed, destination, "choose", name, "file")
                with ExitStack() as stack:
                    client = socks["start_client"](stack)
                    socks["exchange"](client, mixed, socks["target"](LOOPBACK, udp_port), b"ssr")
                cases[f"UDP via {name}"] = True
            (home / "ssr.txt").write_bytes(b"ssr://invalid-base64!!!!")
            status, _, result = request(ctl, "PUT", "/providers/proxies/file")
            assert status == 503 and result["message"].endswith("convert v2ray subscribe error: format invalid")
            cases["old SSR provider after invalid update"] = provider_state(ctl, "file", names)
            assert not fallback.exists() or not fallback.read_bytes(), fallback
    return cases


def trojan(original, binary):
    upstream_ctl, upstream_mixed, plain, websocket, ctl, mixed = free_ports(6)
    upstream = f"""
mixed-port: {upstream_mixed}
log-level: silent
listeners:
  - name: trojan-tls
    type: trojan
    listen: "{LOOPBACK}"
    port: {plain}
    certificate: cert.pem
    private-key: key.pem
    users: [{{username: fixture, password: "fixture:secret"}}]
  - name: trojan-websocket
    type: trojan
    listen: "{LOOPBACK}"
    port: {websocket}
    certificate: cert.pem
    private-key: key.pem
    ws-path: /bridge
    users: [{{username: fixture, password: "fixture:secret"}}]
rules: ["MATCH,DIRECT"]
"""
    feed = f"""trojan://fixture%3Asecret@{LOOPBACK}:{plain}?allowInsecure=true&sni=localhost#TLS
trojan://fixture%3Asecret@{LOOPBACK}:{websocket}?allowInsecure=1&type=ws&path=%GG&path=%2Fbridge&alpn=http%2F1.1#WebSocket
trojan://fixture%3Asecret@{LOOPBACK}:{websocket}?allowInsecure=True&type=httpupgrade&path=%2Fbridge&alpn=http%2F1.1#HTTPUpgrade
trojan://fixture%3Asecret@{LOOPBACK}:0{plain:o}?allowInsecure=true&sni=localhost#Octal%20Trojan
"""
    config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  nodes:
    type: file
    path: trojan.txt
proxy-groups:
  - {{name: choose, type: select, use: [nodes]}}
rules: ["MATCH,choose"]
"""
    cases = {}
    with (
        loopback_certificate() as (cert, key),
        daemon(original, upstream, upstream_ctl, upstream_mixed,
               {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}),
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as destination,
        daemon(binary, config, ctl, mixed, {"trojan.txt": feed.encode()}),
    ):
        names = ["TLS", "WebSocket", "HTTPUpgrade", "Octal Trojan"]
        cases["Trojan share links"] = provider_state(ctl, "nodes", names)
        for name in names:
            cases[f"routed via {name}"] = route_through(ctl, mixed, destination, "choose", name, "nodes")
    return cases


def xray(original, binary):
    upstream_ctl, upstream_mixed, vless_port, vless_ws, vmess_port, xhttp, ctl, mixed = free_ports(8)
    uuid = "4a07b40a-4d43-4136-a19a-e45d2271641a"
    xhttp_config = {
        "path": "/xo", "x-padding-obfs-mode": True, "x-padding-key": "pad",
        "x-padding-header": "X-Pad", "x-padding-placement": "cookie",
        "x-padding-method": "tokenish", "x-padding-bytes": "16-64",
        "session-placement": "header", "session-key": "X-Sid",
        "seq-placement": "query", "seq-key": "n", "uplink-data-placement": "header",
        "uplink-data-key": "X-Data", "uplink-chunk-size": "128",
    }
    upstream = f"""
mixed-port: {upstream_mixed}
log-level: silent
listeners:
  - name: vless-fixture
    type: vless
    listen: "{LOOPBACK}"
    port: {vless_port}
    allow-insecure: true
    users: [{{username: fixture, uuid: "{uuid}"}}]
  - name: websocket-fixture
    type: vless
    listen: "{LOOPBACK}"
    port: {vless_ws}
    allow-insecure: true
    ws-path: /bridge
    users: [{{username: fixture, uuid: "{uuid}"}}]
  - name: vmess-fixture
    type: vmess
    listen: "{LOOPBACK}"
    port: {vmess_port}
    users: [{{username: fixture, uuid: "{uuid}", alterId: 0}}]
  - name: xhttp-fixture
    type: vless
    listen: "{LOOPBACK}"
    port: {xhttp}
    allow-insecure: true
    xhttp-config: {json.dumps(xhttp_config)}
    users: [{{username: fixture, uuid: "{uuid}"}}]
rules: ["MATCH,DIRECT"]
"""
    reuse = {"maxConnections": 0, "maxConcurrency": "16-32", "cMaxReuseTimes": 0,
             "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"}
    extra = {"xPaddingObfsMode": True, "xPaddingKey": "pad", "xPaddingHeader": "X-Pad",
             "xPaddingPlacement": "cookie", "xPaddingMethod": "tokenish", "xPaddingBytes": "16-64",
             "sessionIDPlacement": "header", "sessionIDKey": "X-Sid", "seqPlacement": "query",
             "seqKey": "n", "uplinkDataPlacement": "header", "uplinkDataKey": "X-Data",
             "uplinkChunkSize": 128, "xmux": reuse}
    split = {"address": LOOPBACK, "port": xhttp,
             "xhttpSettings": {"path": "/xo", "extra": {"xmux": reuse}}}

    def xhttp_query(mode, options):
        return urlencode({"type": "xhttp", "mode": mode, "path": "/xo",
                          "extra": json.dumps(options, separators=(",", ":"))})

    obfuscated_host = base64.b64encode(f"{LOOPBACK}:{vless_port}".encode()).decode().rstrip("=")
    octal_host = base64.b64encode(f"{LOOPBACK}:0{vless_port:o}".encode()).decode().rstrip("=")
    feed = f"""vless://{uuid}@{LOOPBACK}:{vless_port}?security=none&encryption=none#VLESS%20TCP
vless://{uuid}@{obfuscated_host}?packetEncoding=packet#Encoded%20Endpoint
vless://{uuid}@{LOOPBACK}:{vless_ws}?type=ws;extra=local&type=ws&path=%2Fbridge&host=proxy.test#VLESS%20WS
vmess://{uuid}@{LOOPBACK}:{vmess_port}?encryption=aes-128-gcm#VMess%20AEAD
vless://{uuid}@{LOOPBACK}:0{vless_port:o}#Octal%20VLESS
vless://{uuid}@{octal_host}#Octal%20Endpoint
vmess://{uuid}@{LOOPBACK}:0{vmess_port:o}?encryption=aes-128-gcm#Octal%20VMess
vless://{uuid}@{LOOPBACK}:{xhttp}?{xhttp_query("packet-up", extra)}#XHTTP%20Packet
vless://{uuid}@{LOOPBACK}:{xhttp}?{xhttp_query("stream-up", dict(extra, downloadSettings=split))}#XHTTP%20Split
vless://{uuid}@invalid.test#Missing%20Port
"""
    config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  nodes:
    type: file
    path: xray.txt
proxy-groups:
  - {{name: choose, type: select, use: [nodes]}}
rules: ["MATCH,choose"]
"""
    cases = {}
    with (
        daemon(original, upstream, upstream_ctl, upstream_mixed),
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as destination,
        daemon(binary, config, ctl, mixed, {"xray.txt": feed.encode()}),
    ):
        names = ["VLESS TCP", "Encoded Endpoint", "VLESS WS", "VMess AEAD",
                 "Octal VLESS", "Octal Endpoint", "Octal VMess", "XHTTP Packet", "XHTTP Split"]
        cases["Xray share links"] = provider_state(ctl, "nodes", names)
        for name in names:
            cases[f"routed via {name}"] = route_through(ctl, mixed, destination, "choose", name, "nodes")
    return cases


def anytls(original, binary):
    upstream_ctl, upstream_mixed, inbound, ctl, mixed = free_ports(5)
    upstream = {
        "mixed-port": upstream_mixed, "mode": "direct", "log-level": "warning",
        "listeners": [{"name": "anytls-fixture", "type": "anytls", "listen": LOOPBACK, "port": inbound,
                       "certificate": "cert.pem", "private-key": "key.pem",
                       "users": {"uri": "fixture:@+", "empty": ""}}],
    }
    config = {"mixed-port": mixed, "log-level": "warning",
              "proxy-providers": {"plain": {"type": "file", "path": "plain.txt"},
                                  "encoded": {"type": "file", "path": "encoded.txt"}},
              "proxy-groups": [{"name": "choose", "type": "select", "use": ["plain"]}],
              "rules": ["MATCH,choose"]}
    authority = f"{LOOPBACK}:{inbound}"
    octal_authority = f"{LOOPBACK}:0{inbound:o}"
    with (
        loopback_certificate() as (cert, key),
        tempfile.TemporaryDirectory(prefix="mahoro-anytls-subscription-") as directory,
        daemon(original, json.dumps(upstream), upstream_ctl, upstream_mixed,
               {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}),
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as destination,
    ):
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        feed = "\n".join([
            f"ANYTLS://fixture%3A%40%2B@{authority}/?sni=localhost&hpkp=%GG&hpkp={pin}#AnyTLS%20Node",
            f"anytls://user:fixture%3A%40%2B@{authority}?insecure=1&insecure=0#AnyTLS%20Node",
            f"anytls://user:@{octal_authority}?insecure=1",
            f"anytls://fixture%3A%40%2B@{authority}?hpkp={'00' * 32}#WrongPin",
            f"anytls://fixture%3A%40%2B@{authority}?insecure=true#InvalidInsecureValue",
            f"anytls://fixture@{LOOPBACK}#MissingPort",
            f"anytls://bad%escape@{authority}#InvalidEscape",
        ]).encode()
        fallback = Path(directory, "fallback.log")
        files = {"plain.txt": feed, "encoded.txt": base64.b64encode(feed).rstrip(b"=")}
        with daemon(binary, json.dumps(config), ctl, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            usable = ["AnyTLS Node", "AnyTLS Node-01", octal_authority]
            rejected = ["WrongPin", "InvalidInsecureValue"]
            cases = {f"{name} AnyTLS provider": provider_state(ctl, name, usable + rejected)
                     for name in ("plain", "encoded")}
            for _, _, result in cases.values():
                assert all(node["type"] == "AnyTLS" and node["udp"] and node["uot"]
                           for node in result["proxies"]), result
                result["proxies"][2]["name"] = "Generated endpoint name"
            for name in usable:
                route = route_through(ctl, mixed, destination, "choose", name, "plain")
                if name == octal_authority:
                    route["chains"][0] = "Generated endpoint name"
                cases[f"routed via {route['chains'][0]}"] = route
            for name in rejected:
                assert request(ctl, "PUT", "/proxies/choose", body={"name": name})[0] == 204
                with proxy_client(mixed, destination, "http") as stream:
                    stream.sendall(b"ping")
                    try:
                        assert stream.recv(1) == b"", name
                    except ConnectionResetError:
                        pass
                cases[f"rejected {name}"] = True
            assert not fallback.exists() or not fallback.read_bytes(), fallback
    return cases


def v2rayn(original, binary):
    upstream_ctl, upstream_mixed, raw_tcp, websocket, ctl, mixed = free_ports(6)
    uuid = "e2712f4e-92be-41b7-b100-f2275abd9112"
    upstream = f"""
mixed-port: {upstream_mixed}
log-level: silent
listeners:
  - name: tcp-fixture
    type: vmess
    listen: "{LOOPBACK}"
    port: {raw_tcp}
    users: [{{username: fixture, uuid: "{uuid}", alterId: 0}}]
  - name: ws-fixture
    type: vmess
    listen: "{LOOPBACK}"
    port: {websocket}
    ws-path: /bridge
    users: [{{username: fixture, uuid: "{uuid}", alterId: 0}}]
rules: ["MATCH,DIRECT"]
"""

    def link(name, port, **options):
        values = {"v": "2", "ps": name, "add": LOOPBACK, "port": port, "id": uuid, "aid": 0}
        values.update(options)
        return b"vmess://" + base64.b64encode(json.dumps(values, ensure_ascii=False).encode())

    partial = next(encoded[:-1] for suffix in ("", "x", "xx")
                   if (encoded := link("Partial" + suffix, raw_tcp)).endswith(b"=="))
    feed = b"\n".join([
        link("直连 VMess", raw_tcp, scy="aes-128-gcm", net="tcp"),
        link("WebSocket VMess", str(websocket), net="ws", host="proxy.test", path="/bridge?ed=2048&mode=test"),
        link("Upgrade VMess", str(websocket), net="httpupgrade", path="/bridge?ed=64"),
        link("Filtered query", str(websocket), net="ws", path="/bridge?ed=%ZZ&ed=0;ignored=true&ed=32"),
        partial,
        b"vmess://bm90LWpzb24=",
    ])
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), SubscriptionFeed)
    server.requests = []
    server.responses = {"/nodes": (200, '"v2rayn"', base64.b64encode(feed), None)}
    cases = {}
    with (
        serving(server) as feed_port,
        daemon(original, upstream, upstream_ctl, upstream_mixed),
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as destination,
    ):
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  nodes:
    type: http
    url: "http://{LOOPBACK}:{feed_port}/nodes"
    proxy: DIRECT
    path: vmess-cache.txt
proxy-groups:
  - {{name: choose, type: select, use: [nodes]}}
rules: ["MATCH,choose"]
"""
        with daemon(binary, config, ctl, mixed) as home:
            names = ["直连 VMess", "WebSocket VMess", "Upgrade VMess", "Filtered query"]
            cases["HTTP provider loads Base64 JSON share links"] = provider_state(ctl, "nodes", names)
            assert (home / "vmess-cache.txt").read_bytes() == base64.b64encode(feed)
            for name in names:
                cases[f"routed via {name}"] = route_through(ctl, mixed, destination, "choose", name, "nodes")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--case", choices=("basic", "ss", "ssr", "trojan", "anytls", "xray",
                                          "v2rayn", "mieru", "info"))
    args = parser.parse_args()
    suites = {
        "basic": http_and_socks,
        "ss": lambda binary: shadowsocks(args.original, binary),
        "ssr": lambda binary: shadowsocksr(args.original, binary),
        "trojan": lambda binary: trojan(args.original, binary),
        "anytls": lambda binary: anytls(args.original, binary),
        "xray": lambda binary: xray(args.original, binary),
        "v2rayn": lambda binary: v2rayn(args.original, binary),
        "mieru": mieru,
        "info": subscription_info,
    }
    selected = [args.case] if args.case else suites
    return bool(sum(compare(name, suites[name](args.original), suites[name](args.build), "Subscription")
                    for name in selected))


if __name__ == "__main__":
    raise SystemExit(main())
