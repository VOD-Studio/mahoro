#!/usr/bin/env python3
"""Compare REMATCH rule restarts and terminal connections with mihomo."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = tunnel["LOOPBACK"]
check_config, connection, daemon, free_ports, request, serving, tcp_echo, udp_echo = (
    tunnel[name] for name in (
        "check_config", "connection", "daemon", "free_ports", "request", "serving",
        "tcp_echo", "udp_echo",
    )
)


def exercise(binary, tcp, udp, env=None):
    ctl, mixed, main, subrule, clear, provider, cycle, forced, datagram = free_ports(9)
    listeners = [
        ("Main", main),
        ("SubRule", subrule, "rule: start"),
        ("Clear", clear, "rule: clear"),
        ("Provider", provider),
        ("Cycle", cycle),
        ("Forced", forced, "proxy: SetName"),
    ]
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
proxies:
  - {{name: Final, type: direct}}
  - {{name: SetName, type: rematch, target-rematch-name: chosen}}
  - {{name: SetSubRule, type: rematch, target-sub-rule: final}}
  - {{name: SetBoth, type: rematch, target-rematch-name: chosen, target-sub-rule: final}}
  - {{name: ClearRule, type: rematch, target-rematch-name: chosen, target-sub-rule: ""}}
  - {{name: CycleA, type: rematch, target-rematch-name: cycle-a}}
  - {{name: CycleB, type: rematch, target-rematch-name: cycle-b}}
proxy-providers:
  source:
    type: inline
    payload:
      - {{name: ProviderTarget, type: rematch, target-rematch-name: chosen, target-sub-rule: missing}}
proxy-groups:
  - {{name: Inner, type: select, proxies: [SetName]}}
  - {{name: Nested, type: select, proxies: [Inner]}}
  - {{name: UseProvider, type: select, use: [source]}}
rules:
  - "REMATCH-NAME,other / chosen,Final"
  - REMATCH-NAME,cycle-a,CycleB
  - REMATCH-NAME,cycle-b,CycleA
  - IN-NAME,Main,Nested
  - IN-NAME,Provider,UseProvider
  - IN-NAME,Cycle,CycleA
  - NETWORK,UDP,SetBoth
  - MATCH,REJECT
sub-rules:
  start:
    - REMATCH-NAME,chosen,SetSubRule
    - MATCH,SetName
  clear: ["MATCH,ClearRule"]
  final:
    - REMATCH-NAME,chosen,Final
    - MATCH,REJECT
listeners:
  - name: Udp
    type: tunnel
    listen: {LOOPBACK}
    port: {datagram}
    network: [udp]
    target: "{LOOPBACK}:{udp.server_address[1]}"
"""
    for name, port, *options in listeners:
        config += f"""
  - name: {name}
    type: tunnel
    listen: {LOOPBACK}
    port: {port}
    network: [tcp]
    target: "{LOOPBACK}:{tcp.server_address[1]}"
"""
        for option in options:
            config += f"    {option}\n"

    with daemon(binary, config, ctl, mixed, env=env) as home:
        def route(stream, network, rule, payload):
            state = connection(ctl, stream, network)
            assert state["chains"] == ["Final"], state
            assert state["rule"] == "RematchName" and state["rulePayload"] == payload, state
            assert state["metadata"]["rematchName"] == "chosen", state
            assert state["metadata"]["specialRules"] == rule, state

        status, _, info = request(ctl, "GET", "/proxies/SetName")
        assert status == 200 and info["type"] == "Rematch" and info["udp"] is True, info
        for port, rule, payload in (
            (main, "", "other / chosen"),
            (subrule, "final", "chosen"),
            (clear, "", "other / chosen"),
            (provider, "missing", "other / chosen"),
        ):
            with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
                tcp_echo(stream, b"A", b"rematched TCP")
                route(stream, "tcp", rule, payload)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            udp_echo(client, datagram, b"A", b"rematched UDP")
            route(client, "udp", "final", "chosen")

        for port in (cycle, forced):
            with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
                try:
                    stream.sendall(b"terminal")
                    assert stream.recv(64) == b"", port
                except ConnectionResetError:
                    pass

        check_config(binary, home, config, env=env)
        check_config(
            binary, home, config.replace(", target-rematch-name: chosen}", "}", 1),
            "proxy 1: rematch SetName requires at least one of target-rematch-name or target-sub-rule",
            env=env,
        )
        check_config(
            binary, home, config.replace("other / chosen", "other / / chosen"),
            "rules[0] [REMATCH-NAME,other / / chosen,Final] error: rematch name couldn't be empty",
            env=env,
        )
        check_config(
            binary, home, config.replace("REMATCH-NAME,chosen,SetSubRule", "REMATCH-NAME,chosen/,SetSubRule"),
            "sub-rules[start][0] [REMATCH-NAME,chosen/,SetSubRule] error: rematch name couldn't be empty",
            env=env,
        )

    print(f"{binary}: REMATCH name and sub-rule restarts, provider targets, UDP and cycle termination passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
        udp = socketserver.ThreadingUDPServer((LOOPBACK, 0), tunnel["UdpEcho"])
        tcp.tag = udp.tag = b"A"
        stack.enter_context(serving(tcp))
        stack.enter_context(serving(udp))
        exercise(args.original, tcp, udp)
        exercise(args.build, tcp, udp)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-rematch-"))
            fallback = Path(directory, "fallback.jsonl")
            exercise(args.front_door, tcp, udp, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
