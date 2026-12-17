#!/usr/bin/env python3
"""Exercise provider override expressions through live configuration, reloads and routing."""

import argparse
import json
from pathlib import Path
import runpy
import socketserver

subscriptions = runpy.run_path(str(Path(__file__).with_name("proxy-subscription-parity.py")))
SocksRelay = subscriptions["SocksRelay"]
compare = subscriptions["compare"]
daemon = subscriptions["daemon"]
free_ports = subscriptions["free_ports"]
provider_state = subscriptions["provider_state"]
request = subscriptions["request"]
route_through = subscriptions["route_through"]
serving = subscriptions["serving"]
wait_until = subscriptions["wait_until"]
LOOPBACK = subscriptions["LOOPBACK"]


def overrides(binary):
    ctl, mixed, destination = free_ports(3)
    cases = {}
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks:
        def feed(name, offset):
            return json.dumps({
                "proxies": [{
                    "name": name,
                    "type": "socks5",
                    "server": LOOPBACK,
                    "port": 1,
                    "routes": [{"name": "next", "active": True, "port": socks},
                               {"name": "old", "active": False, "port": 1}],
                    "offset": offset,
                }],
            }).encode()

        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  nodes:
    type: file
    path: providers/nodes.json
    filter: "^base"
    override:
      udp: true
      additional-prefix: "provider-"
      additional-suffix: "-node"
      proxy-name:
        - {{pattern: "^base", target: "edge"}}
      override-expr:
        - '.name |= (upcase | sub("-", "_"))'
        - '(.routes[] | select(.active) | .name) |= upcase'
        - '.port = ((.routes[] | select(.active) | .port))'
        - '.port += .offset'
        - '.udp = false'
        - 'del(.routes, .offset)'
      # Overrides apply only to members selected by the original names.
proxy-groups:
  - {{name: choose, type: select, use: [nodes]}}
rules: ["MATCH,choose"]
"""
        initial = "PROVIDER_EDGE_V1_NODE"
        changed = "PROVIDER_EDGE_V2_NODE"
        with daemon(binary, config, ctl, mixed, {"providers/nodes.json": feed("base-v1", 0)}) as home:
            provider = "/providers/proxies/nodes"
            path = home / "providers" / "nodes.json"
            cases["structured override and expression order"] = provider_state(ctl, "nodes", [initial])
            assert not cases["structured override and expression order"][2]["proxies"][0]["udp"]
            cases["first overridden node dials the chosen port"] = route_through(ctl, mixed, destination, "choose", initial, "nodes")

            path.write_bytes(feed("base-v2", 0))
            cases["manual expression refresh"] = request(ctl, "PUT", provider)
            assert cases["manual expression refresh"][0] == 204
            cases["refreshed name and flags"] = provider_state(ctl, "nodes", [changed])
            cases["updated node dials the chosen port"] = route_through(ctl, mixed, destination, "choose", changed, "nodes")

            path.write_bytes(feed("base-invalid", [1]))
            cases["evaluation error with index and expression"] = request(ctl, "PUT", provider)
            assert cases["evaluation error with index and expression"][0] == 503
            cases["last valid snapshot survives evaluation error"] = provider_state(ctl, "nodes", [changed])
            path.write_bytes(feed("base-v2", 0))

            invalid_syntax = config.replace("'.udp = false'", "'.udp ='")
            cases["syntax error on reload"] = request(ctl, "PUT", "/configs", body={"payload": invalid_syntax})
            assert cases["syntax error on reload"][0] == 400
            cases["failed configuration reload preserves route"] = route_through(ctl, mixed, destination, "choose", changed, "nodes")
    return cases


def ordered_filters(binary):
    ctl, mixed, destination = free_ports(3)
    cases = {}
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks:
        def inline(names, patterns, override, **settings):
            return {
                "type": "inline", "filter": patterns, "override": override, **settings,
                "payload": [{"name": name, "type": "socks5", "server": LOOPBACK, "port": socks}
                            for name in names],
            }

        source = ["X", "Y", "X"]
        prefix = {"additional-prefix": "P-"}
        providers = {
            "order": inline(source, "^X$`^P-`^Y$", prefix),
            "exclude": inline(source, "^X$`^`P-", prefix, **{"exclude-filter": "P-X"}),
            "duplicate": inline(["X", "P-X", "Y", "X"], "^X$`^P-`^Y$`.", prefix),
            "expressions": inline(source, "^X$`^P-`^Y$", {
                "override-expr": ['.name = "P-" + .name', '.udp = (.name == "P-X")'],
            }),
            "kind": inline(source, "^X$`^P-`^Y$", {**prefix, "override-expr": ['.type = "http"']},
                           **{"exclude-type": "HTTPS|HTTP"}),
        }
        config = {
            "mixed-port": mixed, "log-level": "silent", "proxy-providers": providers,
            "proxy-groups": [{"name": "choose", "type": "select", "use": ["expressions"]}],
            "rules": ["MATCH,choose"],
        }
        with daemon(binary, json.dumps(config), ctl, mixed):
            expected = {
                "order": ["P-X", "P-P-X", "P-Y"],
                "exclude": ["P-X", "P-Y", "P-P-Y"],
                "duplicate": ["P-X", "P-P-X", "P-Y", "P-P-P-X", "P-P-Y"],
                "expressions": ["P-X", "P-P-X", "P-Y"],
                "kind": ["P-X", "P-Y"],
            }
            for provider, names in expected.items():
                cases[provider] = provider_state(ctl, provider, names)
            assert [node["udp"] for node in cases["expressions"][2]["proxies"]] == [True, False, False]
            for name in expected["expressions"]:
                cases[f"dial {name}"] = route_through(ctl, mixed, destination, "choose", name, "expressions")
    return cases


def proxy_names(binary):
    ctl, mixed = free_ports(2)
    captures = "$0|$1|$2|$3|$4|$01|$+|${abc}|${2}|$abc|$&|$_|$`|$'|$$"
    samples = {
        "groups": (["東京xyz香港"], "(?<abc>x)(y)(z)", captures),
        "two-named": (["東京xyz香港"], "(?'abc'x)(?<def>y)(z)", captures),
        "zero-width": (["東京xyz香港"], "(?=x)|(?<=x)|$", "[$&]"),
        "consecutive": (["ab東"], "a*", "!"),
        "optional": (["xy", "xyz"], "x(y)(z)?", "$1,$2,$+"),
        "last": (["abc"], "a", "$+"),
        "unrecognized": (["xyz"], "(x)", "$1text|${1}text|$99|${bad}|$end|$"),
    }

    def inline(names, rule):
        return {
            "type": "inline", "override": {"proxy-name": [rule]},
            "payload": [{"type": "socks5", "name": name, "server": LOOPBACK, "port": 7890}
                        for name in names],
        }

    providers = {key: inline(names, {"pattern": pattern, "target": target})
                 for key, (names, pattern, target) in samples.items()}
    config = {"mixed-port": mixed, "log-level": "silent", "proxy-providers": providers,
              "rules": ["MATCH,DIRECT"]}
    cases = {}
    with daemon(binary, json.dumps(config, ensure_ascii=False), ctl, mixed):
        for key in samples:
            status, _, provider = request(ctl, "GET", f"/providers/proxies/{key}")
            assert status == 200
            cases[key] = [proxy["name"] for proxy in provider["proxies"]]
        for label, rule in [
            ("missing pattern", {"target": "alias"}),
            ("missing target", {"pattern": "."}),
            ("incomplete rule", {}),
            ("invalid group", {"pattern": "(", "target": "alias"}),
            ("invalid class", {"pattern": "[", "target": "alias"}),
            ("invalid group index", {"pattern": "(a)", "target": "$2147483648"}),
        ]:
            changed = {**config, "proxy-providers": {"test": inline(["abc"], rule)}}
            cases[label] = request(ctl, "PUT", "/configs", body={"payload": json.dumps(changed)})
            assert cases[label][0] == 400
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    suites = {"provider expressions": overrides, "ordered filters": ordered_filters,
              "proxy names": proxy_names}
    return bool(sum(compare(label, suite(args.original), suite(args.build), "Overrides")
                    for label, suite in suites.items()))


if __name__ == "__main__":
    raise SystemExit(main())
