#!/usr/bin/env python3
"""Compare weakly typed proxy-group options, controller views, and live routing."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import time


ctl = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
LOOPBACK = ctl["LOOPBACK"]


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        assert self.rfile.read(4) == b"ping"
        self.wfile.write(b"pong")
        self.rfile.read()


def exercise(binary, target, env=None):
    control, mixed = ctl["free_ports"](2)
    config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
profile: {{store-selected: true}}
proxies:
  - {{name: "101", type: direct}}
  - {{name: local, type: direct}}
proxy-providers:
  "202":
    type: inline
    payload: [{{name: numeric-provider, type: direct}}]
  alphabetic:
    type: inline
    payload: [{{name: named-provider, type: direct}}]
proxy-groups:
  - name: Included
    type: select
    include-all-proxies: 1
    filter: "^local$`loc"
    HIDDEN: -1
    icon: 17
    disable-udp: 1
    interface-name: unused-interface
    dialer-proxy: unused-proxy
    routing-mark: 1234
    udp-over-tcp: true
  - {{name: NumericMember, type: select, proxies: [101]}}
  - {{name: NumericProvider, type: select, proxies: null, use: [202]}}
  - {{name: AllProviders, type: select, include-all-providers: -1}}
  - {{name: All, type: select, include-all: 1}}
  - {{name: Empty, type: select, use: [202], filter: absent, empty-fallback: 101}}
  - {{name: Defaulted, type: select, proxies: [local, "101"], default-selected: 101}}
  - {{name: DefaultMissing, type: select, proxies: [local, "101"], default-selected: 999}}
  - {{name: Outer, type: select, proxies: [Inner, Inner]}}
  - {{name: Inner, type: select, proxies: [Included, Defaulted]}}
rules: ["MATCH,Outer"]
"""

    def request(method, path, body=None):
        return ctl["request"](control, method, path, body)

    def view(name):
        status, _, body = request("GET", f"/proxies/{name}")
        assert status == 200, (name, status, body)
        return body

    with ctl["daemon"](binary, config, control, mixed, env=env):
        included = view("Included")
        for key, expected in {
            "all": ["local", "local"],
            "now": "local",
            "hidden": True,
            "icon": "17",
            "udp": False,
            "interface": "",
            "dialer-proxy": "",
            "routing-mark": 0,
            "uot": False,
        }.items():
            assert included[key] == expected, (key, included)
        assert view("NumericMember")["all"] == ["101"]
        assert view("NumericProvider")["all"] == ["numeric-provider"]
        assert view("AllProviders")["all"] == ["numeric-provider", "named-provider"]
        assert view("All")["all"] == ["101", "local", "numeric-provider", "named-provider"]
        empty = view("Empty")
        assert (empty["emptyFallback"], empty["all"], empty["now"]) == ("101", ["101"], "101"), empty
        assert view("Defaulted")["now"] == "101"
        assert view("DefaultMissing")["now"] == "local"
        assert view("Outer")["all"] == ["Inner", "Inner"]
        declared = [
            "DIRECT", "REJECT", "101", "local", "Included", "NumericMember", "NumericProvider",
            "AllProviders", "All", "Empty", "Defaulted", "DefaultMissing", "Outer", "Inner",
        ]
        assert view("GLOBAL")["all"] == declared
        default = request("GET", "/providers/proxies/default")[2]
        assert [proxy["name"] for proxy in default["proxies"]] == declared

        # The Go map can report cycle members in either order. The acyclic
        # branches and the incoming edge from Outer are not part of the loop.
        cycle = config.replace("include-all-proxies: 1", "proxies: [Inner, local, NumericMember]")
        status, _, body = request("PUT", "/configs", {"payload": cycle})
        prefix = "loop is detected in ProxyGroup, please check following ProxyGroups: "
        assert status == 400 and body["message"] in (
            prefix + "[Included Inner]", prefix + "[Inner Included]",
        ), (binary, status, body)

        for old, new, diagnostic in (
            ("HIDDEN: -1", 'HIDDEN: "true"', None),
            ("include-all-proxies: 1", "include-all-proxies: []", None),
            ("proxies: null, use: [202]", "proxies: DIRECT, use: [202]", None),
            ("type: select, proxies: [101]", "type: Select, proxies: [101]", "unsupported type"),
            ("type: select, proxies: [101]", "type: relay, proxies: [101]", "relay type was removed"),
        ):
            payload = config.replace(old, new, 1)
            status, _, body = request("PUT", "/configs", {"payload": payload})
            assert status == 400, (old, new, status, body)
            if diagnostic:
                assert diagnostic in body["message"], (diagnostic, body)

        deadline = time.monotonic() + 5
        with ExitStack() as routed:
            while True:
                try:
                    with ExitStack() as opening:
                        stream = opening.enter_context(ctl["proxy_client"](mixed, target, "socks5"))
                        stream.sendall(b"ping")
                        with stream.makefile("rb") as data:
                            assert data.read(4) == b"pong"
                        routed.enter_context(opening.pop_all())
                    break
                except (OSError, AssertionError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.025)
            connections = request("GET", "/connections")[2]["connections"]
            port = str(stream.getsockname()[1])
            tracked = next(conn for conn in connections if conn["metadata"]["sourcePort"] == port)
            assert tracked["chains"] == ["local", "Included", "Inner", "Outer"], tracked

        assert request("PUT", "/proxies/Defaulted", {"name": "local"})[0] == 204
        assert request("PUT", "/configs", {"payload": config})[0] == 204
        assert view("Defaulted")["now"] == "local"

        flags = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
proxy-providers:
  regions:
    type: inline
    filter: '(?I)^hk-'
    exclude-filter: '(?iM-S:TEST)$'
    payload:
      - {{name: HK-node, type: direct}}
      - {{name: hk-Node, type: direct}}
      - {{name: HK-test, type: direct}}
      - {{name: US-node, type: direct}}
proxy-groups:
  - name: Regional
    type: select
    use: [regions]
    filter: '(?+IX-m: ^ hk - )(?-I:node)$'
rules: ["MATCH,Regional"]
"""
        status, _, body = request("PUT", "/configs", {"payload": flags})
        assert status == 204, (binary, status, body)
        regions = request("GET", "/providers/proxies/regions")[2]
        assert [p["name"] for p in regions["proxies"]] == ["HK-node", "hk-Node"], regions
        assert view("Regional")["all"] == ["HK-node"]
    print(f"{binary}: weak group options, include ordering, metadata, reload errors and routing passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)
    with ctl["serving"](server) as target:
        exercise(args.original, target)
        exercise(args.build, target)


if __name__ == "__main__":
    main()
