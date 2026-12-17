#!/usr/bin/env python3
"""Compare named Shadowsocks sing-mux listeners with live reference clients."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import sys
import tempfile

CASES = Path(__file__).resolve().parent
clients = runpy.run_path(str(CASES / "trojan-sing-mux-client-parity.py"))
brutal = runpy.run_path(str(CASES / "trojan-brutal-parity.py"))
ss = runpy.run_path(str(CASES / "shadowsocks-udp-parity.py"))
grpc, h2, trojan = (clients[key] for key in ("grpc", "h2", "trojan"))
sing = brutal["sing"]
LOOPBACK, daemon, free_ports, read, request, serving = (
    clients[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "request", "serving")
)


def config(mixed, **fields):
    return json.dumps({"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                       "find-process-mode": "off", **fields})


def exercise(original, binary, tcp, udp, eof, tagged_tcp):
    ctl, mixed, client_ctl, client_mixed, *ports = free_ports(8)
    cases = [
        ("Plain", "none", "unused", "", "smux"),
        ("MultiAead", "aes-128-gcm", "", "aead-user-password", "h2mux"),
        ("Multi2022", "2022-blake3-aes-128-gcm", ss["PSK16"], ss["USER16"], "yamux"),
        ("Legacy", "aes-128-cfb", "legacy-password", "", "smux"),
    ]
    listeners, proxies = [], []
    for (name, cipher, password, user_password, protocol), port in zip(cases, ports, strict=True):
        listener = {"name": name, "type": "shadowsocks", "listen": LOOPBACK, "port": port,
                    "cipher": cipher, "password": password, "mux-option": {"padding": True}}
        if user_password:
            listener["users"] = {"mux-user": user_password}
        if name == "Plain" and sys.platform.startswith("linux"):
            listener["mux-option"]["brutal"] = {"enabled": True, "up": "2 MBps", "down": "20 Mbps"}
        if name == "Legacy":
            listener["simple-obfs"] = {"enable": True, "mode": "http"}
        listeners.append(listener)
        proxy = {"name": name, "type": "ss", "server": LOOPBACK, "port": port, "cipher": cipher,
                 "password": ":".join(filter(None, (password, user_password))),
                 "smux": {"enabled": True, "protocol": protocol, "padding": True, "max-connections": 1}}
        if name == "Legacy":
            proxy.update({"plugin": "obfs", "plugin-opts": {"mode": "http"}})
        proxies.append(proxy)
    groups = [{"name": "Route", "type": "select", "proxies": [case[0] for case in cases]}]
    with tempfile.TemporaryDirectory(prefix="mahoro-ss-mux-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        inbound = config(mixed, listeners=listeners, rules=["IN-USER,mux-user,DIRECT", "MATCH,DIRECT"])
        outbound = config(client_mixed, proxies=proxies, rules=["MATCH,Route"], **{"proxy-groups": groups})
        stack.enter_context(daemon(binary, inbound, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        stack.enter_context(daemon(original, outbound, client_ctl, client_mixed))
        for name, _, _, user_password, protocol in cases:
            assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            with grpc["tunnel"](client_mixed, tcp, b"first TCP") as first, \
                    grpc["tunnel"](client_mixed, tcp, b"second TCP"):
                h2["shared"]["udp_roundtrip"](client_ctl, client_mixed, udp)
                status, _, body = request(ctl, "GET", "/connections")
                assert status == 200, body
                flows = [row for row in body["connections"] if row["metadata"]["inboundName"] == name]
                assert sorted(row["metadata"]["network"] for row in flows) == ["tcp", "tcp", "udp"], flows
                assert len({row["metadata"]["sourcePort"] for row in flows}) == 1, flows
                for flow in flows:
                    user = "mux-user" if user_password else ""
                    meta = flow["metadata"]
                    assert meta["type"] == "ShadowSocks" and meta["inboundUser"] == user, flow
                    assert flow["chains"] == ["DIRECT"] and flow["rule"] == ("InUser" if user else "Match"), flow
                if protocol in ("h2mux", "yamux"):
                    clients["verify_half_close"](client_mixed, eof)
                first.sendall(b"another request")
                assert read(first, 15) == b"another request"
            print(f"{binary}: {name} {protocol} shared TCP/UDP session and routing passed", flush=True)
        with trojan["connect"](ports[0]) as stream:
            stream.sendall(sing["MUX_ADDRESS"] + b"\0\0")
            trojan["expect_closed"](stream)
        print(f"{binary}: unpadded session rejected", flush=True)
        result = None
        if sys.platform.startswith("linux"):
            with trojan["connect"](ports[0]) as stream:
                stream.sendall(sing["MUX_ADDRESS"] + b"\x01\0\x01\0\x07" + bytes(7))
                session = brutal["smux"]["Session"](sing["Padding"](stream))
                result = brutal["exchange"](session, tagged_tcp)
                brutal["verify_reference"]("padded", result)
            print(f"{binary}: TCP Brutal exchange passed ({result})", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), binary
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), h2["shared"]["TcpEcho"])
        tagged_tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        tagged_tcp.tag = b"T"
        udp = socketserver.UDPServer((LOOPBACK, 0), h2["vmess"]["Echo"])
        eof = socketserver.ThreadingTCPServer((LOOPBACK, 0), clients["EofEcho"])
        ports = [stack.enter_context(serving(server)) for server in (tcp, udp, eof, tagged_tcp)]
        expected = exercise(original, original, *ports)
        for binary in (args.build, args.front_door):
            if binary:
                actual = exercise(original, str(Path(binary).resolve()), *ports)
                assert actual == expected, (binary, actual, expected)


if __name__ == "__main__":
    main()
