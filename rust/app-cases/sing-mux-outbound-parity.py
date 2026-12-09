#!/usr/bin/env python3
"""Compare outbound sing-mux pooling, framing and tracking against live mihomo."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile

CASES = Path(__file__).resolve().parent
helpers = runpy.run_path(str(CASES / "trojan-sing-mux-client-parity.py"))
grpc, h2, trojan = (helpers[key] for key in ("grpc", "h2", "trojan"))
LOOPBACK, daemon, free_ports, read, request, serving = (
    helpers[key] for key in ("LOOPBACK", "daemon", "free_ports", "read", "request", "serving")
)


def config(mixed, **fields):
    return json.dumps({"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                       "find-process-mode": "off", **fields})


def flows(controller):
    status, _, data = request(controller, "GET", "/connections")
    assert status == 200, data
    return data["connections"] or []


def verify_shutdown(mixed, destination, protocol):
    if protocol != "smux":
        helpers["verify_half_close"](mixed, destination)
        return
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as stream:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + helpers["target"](LOOPBACK, destination))
        assert read(stream, 10).startswith(b"\x05\x00")
        stream.sendall(b"the target responds after EOF")
        stream.shutdown(socket.SHUT_WR)
        trojan["expect_closed"](stream)


def verify_case(client_ctl, mixed, server_ctl, name, tcp, udp, eof, expected_sizes, options, protocol):
    only_tcp = options.get("only-tcp", False)
    statistic = options.get("statistic", False)
    provider = "MuxProvider" if name == "ProviderReuse" else ""
    assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
    if provider:
        status, _, data = request(client_ctl, "GET", f"/providers/proxies/{provider}")
        assert status == 200, data
        info, = data["proxies"]
    else:
        status, _, info = request(client_ctl, "GET", f"/proxies/{name}")
    assert status == 200 and info["smux"] and info["udp"] and info["uot"] == (not only_tcp), info
    with ExitStack() as clients:
        streams = [clients.enter_context(grpc["tunnel"](mixed, tcp, f"stream {i}".encode()))
                   for i in range(sum(expected_sizes))]
        observed = [row for row in flows(server_ctl) if row["metadata"]["inboundName"] == name
                    and row["metadata"]["destinationPort"] == str(tcp)]
        assert len(observed) == len(streams), observed
        counts = {}
        for row in observed:
            source = row["metadata"]["sourcePort"]
            counts[source] = counts.get(source, 0) + 1
        assert sorted(counts.values()) == expected_sizes, (name, counts)

        h2["shared"]["udp_roundtrip"](client_ctl, mixed, udp)
        udp_flows = [row for row in flows(server_ctl) if row["metadata"]["network"] == "udp"
                     and row["metadata"]["inboundName"] == name]
        assert len(udp_flows) == 1, udp_flows
        udp_metadata = udp_flows[0]["metadata"]
        shared_udp = not only_tcp and bool(options.get("max-connections"))
        assert (udp_metadata["sourcePort"] in counts) == shared_udp, udp_metadata
        verify_shutdown(mixed, eof, protocol)
        if protocol == "smux":
            streams[1].shutdown(socket.SHUT_WR)
            trojan["expect_closed"](streams[1])
            large = bytes(range(256)) * 389
            streams[0].sendall(large)
            assert read(streams[0], len(large)) == large
        elif protocol == "yamux":
            large = bytes(range(256)) * 4096
            with ThreadPoolExecutor(max_workers=1) as upload:
                sent = upload.submit(streams[0].sendall, large)
                assert read(streams[0], len(large)) == large
                sent.result()

        transport_flows = [row for row in flows(client_ctl) if row["metadata"]["host"] == "sp.mux.sing-box.arpa"]
        if statistic:
            assert len(transport_flows) == 1 and transport_flows[0]["chains"] == [name], transport_flows
            assert transport_flows[0]["providerChains"] == [provider], transport_flows
            transport_id = transport_flows[0]["id"]
            assert request(client_ctl, "DELETE", f"/connections/{transport_id}")[0] == 204
            for stream in streams:
                trojan["expect_closed"](stream)
            with grpc["tunnel"](mixed, tcp, b"new transport"):
                active = [row for row in flows(client_ctl)
                          if row["metadata"]["host"] == "sp.mux.sing-box.arpa"]
                assert len(active) == 1 and active[0]["id"] != transport_id, active
            assert request(client_ctl, "DELETE", f"/connections/{active[0]['id']}")[0] == 204
        else:
            assert not transport_flows, transport_flows
            streams[0].sendall(b"still open")
            assert read(streams[0], 10) == b"still open"


def exercise(client_binary, server_binary, tcp, udp, eof, identity, protocol):
    cases = [
        ("Reuse", {"max-connections": 1, "padding": True, "statistic": True}, [2]),
        ("Default", {}, [1, 1]),
        ("Split", {"protocol": protocol, "max-streams": 1}, [1, 1]),
        ("Packed", {"max-connections": 2, "min-streams": 2}, [1, 2]),
        ("TcpOnly", {"max-connections": 1, "only-tcp": True}, [2]),
        ("Trojan", {"max-connections": 1, "padding": True}, [2]),
        ("ProviderReuse", {"max-connections": 1, "statistic": True}, [2]),
    ]
    client_ctl, mixed, server_ctl, server_mixed, *ports = free_ports(4 + len(cases))
    listeners, proxies = [], []
    for (name, options, _), port in zip(cases, ports, strict=True):
        listener = {"name": name, "listen": LOOPBACK, "port": port,
                    "mux-option": {"padding": bool(options.get("padding"))}}
        proxy = {"name": name, "server": LOOPBACK, "port": port, "password": "loopback",
                 "udp": bool(options.get("only-tcp")), "smux": {"enabled": True, **options}}
        if protocol != "h2mux":
            proxy["smux"]["protocol"] = protocol
        if name == "Trojan":
            listener.update({"type": "trojan", "certificate": "server.pem", "private-key": "server.key",
                             "users": [{"username": "mux", "password": "loopback"}]})
            proxy.update({"type": "trojan", "skip-cert-verify": True})
        else:
            listener.update({"type": "shadowsocks", "cipher": "aes-128-gcm", "password": "loopback", "udp": True})
            proxy.update({"type": "ss", "cipher": "aes-128-gcm"})
        listeners.append(listener)
        proxies.append(proxy)
    providers = {"MuxProvider": {"type": "inline", "payload": [proxies.pop()]}}
    groups = [{"name": "Route", "type": "select", "proxies": [node["name"] for node in proxies],
               "use": ["MuxProvider"]}]
    client = config(mixed, proxies=proxies, rules=["MATCH,Route"],
                    **{"proxy-groups": groups, "proxy-providers": providers})
    server = config(server_mixed, listeners=listeners, rules=["MATCH,DIRECT"])
    cert, key = identity
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-sing-mux-outbound-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        stack.enter_context(daemon(server_binary, server, server_ctl, server_mixed, files))
        stack.enter_context(daemon(client_binary, client, client_ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        for name, options, expected_sizes in cases:
            verify_case(client_ctl, mixed, server_ctl, name, tcp, udp, eof, expected_sizes, options, protocol)
            print(f"{client_binary} -> {server_binary}: {name} outbound {protocol} passed", flush=True)
            # The UDP helper closes its local association, while a remote tracker can outlive the socket.
            status, _, _ = request(server_ctl, "DELETE", "/connections")
            assert status == 204, status
        assert not fallback.exists() or not fallback.read_bytes(), client_binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", choices=("h2mux", "smux", "yamux"), default="h2mux")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), h2["shared"]["TcpEcho"])
        udp = socketserver.UDPServer((LOOPBACK, 0), h2["vmess"]["Echo"])
        eof = socketserver.ThreadingTCPServer((LOOPBACK, 0), helpers["EofEcho"])
        ports = [stack.enter_context(serving(server)) for server in (tcp, udp, eof)]
        cert = trojan["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        exercise(original, original, *ports, identity, args.protocol)
        for build in (args.build, args.front_door):
            if build:
                client = str(Path(build).resolve())
                exercise(client, original, *ports, identity, args.protocol)
                exercise(client, client, *ports, identity, args.protocol)


if __name__ == "__main__":
    main()
