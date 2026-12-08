#!/usr/bin/env python3
"""Check named tunnel listeners, inbound routing metadata and reload against mihomo."""

import argparse
from contextlib import ExitStack
from functools import partial
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = tunnel["LOOPBACK"]
daemon, free_ports, request, serving, check_config = (
    tunnel[name] for name in ("daemon", "free_ports", "request", "serving", "check_config")
)
connection, tcp_echo, udp_echo, closed = (
    tunnel[name] for name in ("connection", "tcp_echo", "udp_echo", "closed")
)


def adjacent_ports():
    while True:
        with socket.create_server((LOOPBACK, 0)) as first:
            port = first.getsockname()[1]
            if port == 65535:
                continue
            try:
                with socket.create_server((LOOPBACK, port + 1)):
                    return port, port + 1
            except OSError:
                continue


def expect_route(ctl, stream, network, name, port, chains, rule=None, *, forced_rule="", proxy=""):
    state = connection(ctl, stream, network)
    assert state["metadata"]["inboundName"] == name, state
    assert state["metadata"]["inboundPort"] == str(port), state
    assert state["metadata"]["specialRules"] == forced_rule, state
    assert state["metadata"]["specialProxy"] == proxy, state
    assert state["chains"] == chains, state
    if rule is not None:
        assert (state["rule"], state["rulePayload"]) == rule, state


def check_listen_addresses(check, home, ctl, base):
    def config(address):
        listener = {
            "type": "tunnel", "name": "Address", "network": [],
            "target": "127.0.0.1:1", "listen": address,
        }
        return base + f"\nlisteners: {json.dumps([listener], ensure_ascii=False)}\n"

    for address in ("127.0.0.1", "::", "::1%lo", "::ffff:192.0.2.1"):
        check(home, config(address))
    for address, diagnostic in (
        ("localhost", "unable to parse IP"),
        ("%lo", "missing IPv6 address"),
        ("127.0.0", "IPv4 address too short"),
        ("127.0.0.1.2", "IPv4 address too long"),
        ("127.0.0.999", "IPv4 field has value >255"),
        ("127.0.00.1", "IPv4 field has octet with leading zero"),
        ("127..0.1", 'IPv4 field must have at least one digit (at ".0.1")'),
        ("127.0.0.猫", 'unexpected character (at "猫")'),
        ("::g", 'each colon-separated field must have at least one digit (at "g")'),
        ("::12345", 'each group must have 4 or less digits (at "12345")'),
        ("1:2", "address string too short"),
        ("::1:", 'colon must be followed by more characters (at ":")'),
        ("::1::2", 'multiple :: in address (at ":2")'),
        ("::1+2", 'unexpected character, want colon (at "+2")'),
        ("::f\u0301", 'unexpected character, want colon (at "\u0301")'),
        ("::1%", "zone must be a non-empty string"),
        ("1:2:3:4:5:6:7:8:9", 'trailing garbage after address (at "9")'),
        ("1:2:3:4:5:6:7::8", "the :: must expand to at least one field of zeros"),
        ("1:192.0.2.1", 'embedded IPv4 address must replace the final 2 fields of the address (at "192.0.2.1")'),
        ("::1:2:3:4:5:6:7:192.0.2.1", 'too many hex fields to fit an embedded IPv4 at the end of the address (at "192.0.2.1")'),
        ("::ffff:192.0.2.999%lo", "IPv4 field has value >255"),
        ("127.0.0.\t", 'unexpected character (at "\\t")'),
    ):
        quoted = json.dumps(address, ensure_ascii=False)
        message = f"listener 0: ParseAddr({quoted}): {diagnostic}"
        invalid = config(address)
        # CLI displays the formatted log while PUT returns the original diagnostic.
        log_message = message.replace("%lo", "%!l(MISSING)o").replace('%"', '%!"(MISSING)')
        check(home, invalid, json.dumps(log_message, ensure_ascii=False)[1:-1])
        response = request(ctl, "PUT", "/configs", {"payload": invalid})
        assert response[0] == 400 and response[2] == {"message": message}, response


def check_listener_fields(check, home, ctl, base):
    listener = {"type": "tunnel", "name": "Typed", "network": [], "target": "127.0.0.1:1"}
    for changes, reason in (
        ({"network": {}}, "'network' is not a slice"),
        ({"network": [None, 2, False]}, "'network[2]' expected type 'string', got unconvertible type 'bool'"),
        ({"network": [{}], "target": [], "name": False, "listen": "127.0.0.999", "port": {}},
         "'network[0]' expected type 'string', got unconvertible type 'map[string]interface {}',"
         "'target' expected type 'string', got unconvertible type '[]interface {}',"
         "'name' expected type 'string', got unconvertible type 'bool',"
         "'port' expected type 'string', got unconvertible type 'map[string]interface {}'"),
        ({"routing-mark": True}, "'routing-mark' expected type 'int', got unconvertible type 'bool'"),
        ({"routing-mark": "0x_"}, "cannot parse 'routing-mark' as int: strconv.ParseInt: parsing \"0x_\": invalid syntax"),
        ({"routing_mark": "0x8000000000000000"},
         "cannot parse 'routing-mark' as int: strconv.ParseInt: parsing \"0x8000000000000000\": value out of range"),
        ({"routing-mark": "%s"}, "cannot parse 'routing-mark' as int: strconv.ParseInt: parsing \"%!s(MISSING)\": invalid syntax"),
        ({"port": "+5"}, "invalid range: +5"),
        ({"port": 12.5}, "invalid range: 1.25E+01"),
    ):
        invalid = base + f"\nlisteners: {json.dumps([listener | changes])}\n"
        message = f"listener 0: {reason}"
        log_message = message.replace("%!s(MISSING)", "%!!(MISSING)s(MISSING)")
        check(home, invalid, json.dumps(log_message)[1:-1])
        bad = request(ctl, "PUT", "/configs", {"payload": invalid})
        assert bad[0] == 400 and bad[2] == {"message": message}, bad

    mixed = {"type": "tunnel", "network": [None, 2, 3.5, {}], "listen": False, "proxy": [], "routing-mark": True}
    missing = base + f"\nlisteners: {json.dumps([mixed])}\n"
    message = (
        "listener 0: 'network[3]' expected type 'string', got unconvertible type 'map[string]interface {}',"
        "'listen' expected type 'string', got unconvertible type 'bool',"
        "'proxy' expected type 'string', got unconvertible type '[]interface {}',"
        "'routing-mark' expected type 'int', got unconvertible type 'bool',"
        "'' has unset fields: name, target"
    )
    check(home, missing, message)
    bad = request(ctl, "PUT", "/configs", {"payload": missing})
    assert bad[0] == 400 and bad[2] == {"message": message}, bad

    for valid in (
        listener | {"routing_mark": "0x_0", "port": 0, "network": [None, 0, 3.5]},
        {"type": "tunnel", "name": None, "listen": None, "network": None, "target": None},
    ):
        check(home, base + f"\nlisteners: {json.dumps([valid])}\n")
    duplicate = [listener | {"name": 1.5}, listener | {"name": "1.5E+00"}]
    check(home, base + f"\nlisteners: {json.dumps(duplicate)}\n", "listener 1.5E+00 is the duplicate name")


def exercise(binary, tcp, udp, env=None):
    check = partial(check_config, binary, env=env)
    ctl, mixed, sub_tcp, sub_udp, pinned, retry = free_ports(6)
    first, second = adjacent_ports()
    occupied = socket.create_server((LOOPBACK, 0))
    blocked = occupied.getsockname()[1]
    tcp1, tcp2 = (peer.server_address[1] for peer in tcp)
    udp_port = udp.server_address[1]
    base = f"""
mixed-port: {mixed}
log-level: warning
mode: rule
find-process-mode: off
authentication: ["user:password"]
lan-disallowed-ips: [127.0.0.1/32]
proxy-groups:
  - {{name: Pick, type: select, proxies: [DIRECT]}}
rules:
  - IN-NAME,Named,Pick
  - MATCH,REJECT
sub-rules:
  selected:
    - SUB-RULE,(NETWORK,TCP),tcp-inner
    - MATCH,Pick
  tcp-inner:
    - IN-NAME,Sub,DIRECT
"""
    def config(target):
        return base + f"""
listeners:
  - name: Named
    type: tunnel
    listen: {LOOPBACK}
    port: "{second}-{first}"
    network: [tcp]
    target: "{LOOPBACK}:{target}"
    rule: unrecognized-chain
  - name: Sub
    type: tunnel
    listen: {LOOPBACK}
    port: {sub_tcp}
    network: [tcp]
    target: "{LOOPBACK}:{tcp1}"
    rule: selected
  - name: SubUDP
    type: tunnel
    listen: {LOOPBACK}
    port: {sub_udp}
    network: [udp]
    target: "{LOOPBACK}:{udp_port}"
    rule: selected
  - name: Pinned
    type: tunnel
    listen: {LOOPBACK}
    port: {pinned}
    network: [unused, tcp]
    target: "{LOOPBACK}:{tcp1}"
    proxy: Pick
    rule: selected
    routing-mark: 0
  - name: Retry
    type: tunnel
    listen: {LOOPBACK}
    port: "{blocked}/{retry}"
    network: [tcp]
    target: "{LOOPBACK}:{tcp1}"
    proxy: DIRECT
"""

    with occupied, daemon(binary, config(tcp1), ctl, mixed, env=env) as home, ExitStack() as clients:
        closed(retry)
        for port in (first, second):
            stream = clients.enter_context(socket.create_connection((LOOPBACK, port), timeout=3))
            tcp_echo(stream, b"A", b"inbound name")
            expect_route(ctl, stream, "tcp", "Named", port, ["DIRECT", "Pick"],
                         ("InName", "Named"), forced_rule="unrecognized-chain")

        named_stream = stream
        with socket.create_connection((LOOPBACK, sub_tcp), timeout=3) as stream:
            tcp_echo(stream, b"A", b"nested sub-rule")
            expect_route(ctl, stream, "tcp", "Sub", sub_tcp, ["DIRECT"],
                         ("SubRules", "(NETWORK,TCP)"), forced_rule="selected")
        with socket.create_connection((LOOPBACK, pinned), timeout=3) as stream:
            tcp_echo(stream, b"A", b"outbound override")
            expect_route(ctl, stream, "tcp", "Pinned", pinned, ["DIRECT", "Pick"],
                         ("", ""), forced_rule="selected", proxy="Pick")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            udp_echo(client, sub_udp, b"A", b"UDP sub-rule")
            expect_route(ctl, client, "udp", "SubUDP", sub_udp, ["DIRECT", "Pick"],
                         ("Match", ""), forced_rule="selected")

        check(home, config(tcp1))
        miss = "{type: tunnel, network: [], target: '127.0.0.1:1'}"
        loose = "{type: tunnel, name: Loose, network: [], target: malformed, proxy: no-proxy}"
        check(home, base + f"\nlisteners: [{loose}]\n")
        for listeners, expected in (
            ("[{}]", "listener 0: missing type"),
            (f"[{miss}]", "has unset fields: name"),
            (f"[{loose}, {loose}]", "listener Loose is the duplicate name"),
            (f"[{loose.replace('[]', 'tcp')}]", "'network' is not a slice"),
            (f"[{loose.replace('Loose', 'Loose, port: 1-bad')}]", "invalid range: 1-bad"),
            (f"[{loose.replace('Loose', 'Loose, listen: localhost')}]", "unable to parse IP"),
        ):
            check(home, base + f"\nlisteners: {listeners}\n", expected)
        check_listen_addresses(check, home, ctl, base)
        check_listener_fields(check, home, ctl, base)

        cycle = base.replace("IN-NAME,Sub,DIRECT", "SUB-RULE,(NETWORK,TCP),selected")
        check(home, cycle, "sub-rule error: circular references")
        missing = base.replace("),tcp-inner", "),no-chain")
        check(home, missing, "sub-rule [no-chain] not found")

        failed = request(ctl, "PUT", "/configs", {"payload": config(tcp1) + "  - {}\n"})
        assert failed[0] == 400 and "listener 5: missing type" in failed[2]["message"], failed
        tcp_echo(named_stream, b"A", b"after failed reload")

        occupied.close()
        reloaded = request(ctl, "PUT", "/configs", {"payload": config(tcp2)})
        assert reloaded[0] == 204, reloaded
        tcp_echo(named_stream, b"A", b"established relay")
        with socket.create_connection((LOOPBACK, second), timeout=3) as stream:
            tcp_echo(stream, b"B", b"reloaded target")
        for port in (blocked, retry):
            with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
                tcp_echo(stream, b"A", b"retried binding")

        removed = request(ctl, "PUT", "/configs", {"payload": base})
        assert removed[0] == 204, removed
        for port in (first, second, sub_tcp, pinned, blocked, retry):
            closed(port)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((LOOPBACK, sub_udp))
    print(f"{binary}: named tunnel listener validation, TCP/UDP, routing and reload passed")


def exercise_rule_actions(binary, tcp, udp, env=None):
    ctl, mixed, skip_rule, keep_subrule, skip_subrule, udp_port = free_ports(6)
    tcp_target = tcp.server_address[1]
    udp_target = udp.server_address[1]
    config = f"""
mixed-port: {mixed}
log-level: warning
mode: rule
find-process-mode: off
proxies:
  - {{name: AfterRule, type: direct}}
  - {{name: InsideRule, type: direct}}
proxy-groups:
  - {{name: PassChoice, type: select, proxies: [PASS, InsideRule]}}
  - {{name: OuterPass, type: select, proxies: [PassChoice]}}
  - {{name: PassRuleChoice, type: select, proxies: [PASS-RULE]}}
  - {{name: OuterPassRule, type: select, proxies: [PassRuleChoice]}}
rules:
  - IN-NAME,SkipRule,OuterPass
  - NETWORK,UDP,OuterPass
  - SUB-RULE,(IN-NAME,KeepSubRule),keep
  - SUB-RULE,(IN-NAME,SkipSubRule),skip
  - MATCH,AfterRule
sub-rules:
  keep:
    - MATCH,OuterPassRule
    - MATCH,InsideRule
  skip:
    - MATCH,PASS
    - MATCH,InsideRule
listeners:
  - {{name: SkipRule, type: tunnel, listen: {LOOPBACK}, port: {skip_rule},
      network: [tcp], target: "{LOOPBACK}:{tcp_target}"}}
  - {{name: KeepSubRule, type: tunnel, listen: {LOOPBACK}, port: {keep_subrule},
      network: [tcp], target: "{LOOPBACK}:{tcp_target}"}}
  - {{name: SkipSubRule, type: tunnel, listen: {LOOPBACK}, port: {skip_subrule},
      network: [tcp], target: "{LOOPBACK}:{tcp_target}"}}
  - {{name: SkipUdp, type: tunnel, listen: {LOOPBACK}, port: {udp_port},
      network: [udp], target: "{LOOPBACK}:{udp_target}"}}
"""
    with daemon(binary, config, ctl, mixed, env=env):
        def expect_tcp(port, name, chains, rule):
            with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
                tcp_echo(stream, b"A", b"rule action")
                expect_route(ctl, stream, "tcp", name, port, chains, rule)

        expect_tcp(skip_rule, "SkipRule", ["AfterRule"], ("Match", ""))
        expect_tcp(keep_subrule, "KeepSubRule", ["InsideRule"], ("SubRules", "(IN-NAME,KeepSubRule)"))
        expect_tcp(skip_subrule, "SkipSubRule", ["AfterRule"], ("Match", ""))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            udp_echo(client, udp_port, b"A", b"nested PASS")
            expect_route(ctl, client, "udp", "SkipUdp", udp_port, ["AfterRule"], ("Match", ""))

        assert request(ctl, "PUT", "/proxies/PassChoice", {"name": "InsideRule"})[0] == 204
        expect_tcp(skip_rule, "SkipRule", ["InsideRule", "PassChoice", "OuterPass"], ("InName", "SkipRule"))
    print(f"{binary}: nested PASS and PASS-RULE actions, TCP/UDP and connection chains passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = [
            socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
            for _ in range(2)
        ]
        udp = socketserver.ThreadingUDPServer((LOOPBACK, 0), tunnel["UdpEcho"])
        udp.tag = b"A"
        stack.enter_context(serving(udp))
        for server, tag in zip(tcp, (b"A", b"B")):
            server.tag = tag
            stack.enter_context(serving(server))
        exercise(args.original, tcp, udp)
        exercise_rule_actions(args.original, tcp[0], udp)
        exercise(args.build, tcp, udp)
        exercise_rule_actions(args.build, tcp[0], udp)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-named-tunnel-"))
            fallback = Path(directory, "fallback.jsonl")
            exercise(args.front_door, tcp, udp, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            exercise_rule_actions(
                args.front_door, tcp[0], udp, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            )
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
