#!/usr/bin/env python3
"""Verify outbound ECH with an independent server, including DNS discovery and rejection."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
from queue import Empty, Queue
import runpy
import socketserver
import struct
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference" / "mihomo"
controller_ech = runpy.run_path(str(CASES / "controller-ech-parity.py"))
ws = runpy.run_path(str(CASES / "proxy-ws-early-data-parity.py"))
ss = runpy.run_path(str(CASES / "shadowsocks-udp-parity.py"))
h2 = ws["http"]["parity"]
vmess, vless, trojan = ws["vmess"], ws["vless"], ws["trojan"]
framing = ws["framing"]
daemon, serving, LOOPBACK = ss["daemon"], ss["serving"], ss["LOOPBACK"]
INNER, OUTER = controller_ech["INNER"], controller_ech["OUTER"]
QUERY = "ech-query.test"
MISSING = "no-ech.test"


class HttpsRecords(socketserver.UDPServer):
    def __init__(self, config):
        self.config = config
        self.queries = Queue()
        super().__init__((LOOPBACK, 0), HttpsHandler)


class HttpsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, endpoint = self.request
        index = 12
        labels = []
        while size := query[index]:
            labels.append(query[index + 1:index + size + 1].decode("ascii").lower())
            index += size + 1
        name = ".".join(labels)
        typ, dns_class = struct.unpack_from("!HH", query, index + 1)
        self.server.queries.put((name, typ, dns_class))
        answer = b""
        if name in (QUERY, INNER) and typ == 65 and self.server.config:
            value = self.server.config
            payload = struct.pack("!HBHH", 1, 0, 5, len(value)) + value
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 65, 1, 60, len(payload)) + payload
        response = query[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
        endpoint.sendto(response + query[12:index + 5] + answer, self.client_address)


@contextmanager
def relay(executable, backend, cert, key, ech_keys, secure=False, *, group=None):
    command = [executable, f"{LOOPBACK}:{backend}", cert, key, ech_keys, "tls" if secure else "raw"]
    if group:
        command.append(group)
    process = subprocess.Popen(command, stdout=subprocess.PIPE, bufsize=0)
    try:
        ready = h2["read_event"](process)
        assert ready["event"] == "ready", ready
        yield process, ready["port"]
    finally:
        process.terminate()
        process.wait(timeout=5)
        process.stdout.close()


def accepted(relay_process):
    event = h2["read_event"](relay_process)
    assert event == {"event": "handshake", "outer": OUTER, "inner": INNER,
                     "accepted": True, "version": 0x0304}, event


def drain(queue):
    values = []
    while True:
        try:
            values.append(queue.get_nowait())
        except Empty:
            return values


def verify(binary, relays, dns, main_dns, config, stale, pin, tcp, udp, shadowsocks_plugin):
    ctl, mixed = ss["free_ports"](2)
    tls = f"    tls: true\n    servername: {INNER}\n    fingerprint: '{pin}'\n"

    def ech(parameters):
        return "    ech-opts: {enable: true, " + parameters + "}\n"

    nodes = vmess["node"]("vmess", relays["vmess"][1], "aes-128-gcm", tls + ech(f"config: '{config}'"))
    vless_tls = f"    tls: true\n    fingerprint: '{pin}'\n"
    vless_tls += f"    network: ws\n    ws-opts: {{path: /vless, headers: {{Host: {INNER}}}}}\n"
    nodes += vless["node"]("vless", relays["vless"][1], vless_tls + ech(f"query-server-name: {QUERY}"))
    nodes += trojan["node"]("trojan", relays["trojan"][1], "tls")
    nodes += f"    sni: {INNER}\n    ech-opts: {{enable: true}}\n"
    nodes += ss["proxy"]("shadowsocks", *ss["LEGACY"][0], relays["shadowsocks"][1])
    nodes += f"""    udp-over-tcp: true
    plugin: {shadowsocks_plugin}
    plugin-opts:
      mode: websocket
      host: {INNER}
      path: /ech
      tls: true
      mux: false
      fingerprint: '{pin}'
      ech-opts: {{enable: true, config: '{config}'}}
"""
    nodes += vless["node"]("stale", relays["stale"][1], tls + ech(f"config: '{stale}'"))
    nodes += vless["node"]("missing", relays["missing"][1], tls + ech(f"query-server-name: {MISSING}"))
    body = f"""mixed-port: {mixed}
mode: rule
log-level: warning
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [{LOOPBACK}:{main_dns.server_address[1]}]
  proxy-server-nameserver: [{LOOPBACK}:{dns.server_address[1]}]
proxies:{nodes}
proxy-groups:
  - {{name: Select, type: select, proxies: [vmess, vless, trojan, shadowsocks, stale, missing]}}
rules: ["MATCH,Select"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-outbound-ech-check-") as directory:
        invalid = Path(directory, "invalid.yaml")
        invalid.write_text(body.replace(config, "invalid*", 1))
        log = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(log)}
        result = subprocess.run([binary, "-d", directory, "-f", str(invalid), "-t"],
                                capture_output=True, text=True, timeout=5, env={**os.environ, **env})
        assert result.returncode == 1 and "base64 decode ech config string failed" in (
            result.stdout + result.stderr), result
        with daemon(binary, body, ctl, mixed, env=env):
            for name in ("vmess", "vless", "trojan", "shadowsocks"):
                try:
                    assert ss["request"](ctl, "PUT", "/proxies/Select", {"name": name})[0] == 204
                    framing["tcp_roundtrip"](mixed, tcp)
                    accepted(relays[name][0])
                    framing["udp_roundtrip"](ctl, mixed, udp)
                    accepted(relays[name][0])
                except Exception as error:
                    raise AssertionError(f"{binary}: {name}") from error
            for name in ("stale", "missing"):
                assert ss["request"](ctl, "PUT", "/proxies/Select", {"name": name})[0] == 204
                h2["expect_rejected"](mixed, tcp)
                if name == "stale":
                    event = h2["read_event"](relays[name][0])
                    assert event["event"] == "handshake" and event["outer"] == OUTER and not event["accepted"], event
        assert not log.exists() or not log.read_bytes(), binary
    queries = set(drain(dns.queries))
    assert queries == {(query, 65, 1) for query in (QUERY, INNER, MISSING)}, queries
    assert not drain(main_dns.queries)
    print(f"{binary}: 11 outbound ECH checks passed with {shadowsocks_plugin}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--shadowsocks-plugin", choices=("v2ray-plugin", "gost-plugin"),
                        default="v2ray-plugin")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-outbound-ech-")))
        executable = directory / "relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/proxy-ech-relay.go"],
                       cwd=REFERENCE, check=True, timeout=60)
        config, key = controller_ech["ech_key"](original)
        hybrid = json.loads(subprocess.check_output([executable, "generate-hybrid", OUTER], timeout=5))
        stale, _ = controller_ech["ech_key"](original)
        ech_keys = directory / "ech.pem"
        ech_keys.write_text(controller_ech["join_keys"](key, hybrid["key"]))
        cert, tls_key = controller_ech["certificate"](directory, "proxy")
        pin = controller_ech["fingerprint"](cert)
        dns, main_dns = HttpsRecords(base64.b64decode(hybrid["config"])), HttpsRecords(b"")
        stack.enter_context(serving(dns))
        stack.enter_context(serving(main_dns))
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), framing["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), ss["Echo"])))
        ctl, mixed, vm, vl, tr, shadowsocks = ss["free_ports"](6)
        inbound = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        inbound += vmess["listener"]("vmess", vm) + vless["listener"]("vless", vl)
        inbound += trojan["listener"]("trojan", tr) + ss["listener"]("shadowsocks", *ss["LEGACY"][0], shadowsocks)
        stack.enter_context(daemon(original, inbound, ctl, mixed,
                                   {"cert.pem": cert.read_bytes(), "key.pem": tls_key.read_bytes()}))
        ws_port = stack.enter_context(serving(ws["Relay"](shadowsocks, None, None)))
        vless_ws = stack.enter_context(serving(ws["Relay"](vl, None, None)))
        destinations = {"vmess": vm, "vless": vless_ws, "trojan": tr, "shadowsocks": ws_port,
                        "stale": vl, "missing": vl}
        for binary in (original, args.build, args.front_door):
            if binary:
                with ExitStack() as probes:
                    relays = {name: probes.enter_context(relay(executable, dest, cert, tls_key, ech_keys, name == "trojan"))
                              for name, dest in destinations.items()}
                    verify(str(Path(binary).resolve()), relays, dns, main_dns, config, stale, pin, tcp,
                           udp, args.shadowsocks_plugin)


if __name__ == "__main__":
    main()
