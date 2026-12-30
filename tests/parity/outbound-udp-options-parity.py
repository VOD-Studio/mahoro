#!/usr/bin/env python3
"""Compare static and provider node UDP options, including failed configuration reloads."""

import argparse
import json
from pathlib import Path
import runpy


shared = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
request = shared["request"]


def exercise(binary):
    ctl, mixed = shared["free_ports"](2)
    peer = {"server": "127.0.0.1", "port": 1080}
    socks = peer | {"type": "socks5"}
    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    cases = {
        "integer": (socks | {"udp": 1}, True),
        "upper": (socks | {"UDP": True}, True),
        "zero": (socks | {"UDP": True, "udp": 0}, False),
        "absent": (socks, False),
        "ss-node": (peer | {"type": "ss", "cipher": "none", "password": "fixture", "uDp": -1}, True),
        "trojan-node": (peer | {"type": "trojan", "password": "fixture", "udp": 1}, True),
        "vless-node": (peer | {"type": "vless", "uuid": uuid, "UDP": True}, True),
        "vmess-node": (peer | {"type": "vmess", "uuid": uuid, "cipher": "auto", "alterId": 0, "udp": 2}, True),
        "http-node": (peer | {"type": "http", "udp": "yes"}, False),
        "direct-node": ({"type": "direct", "udp": False}, True),
    }
    nodes = [node | {"name": name} for name, (node, _) in cases.items()]
    provider = {"type": "inline", "payload": nodes, "override": {"additional-prefix": "from-"}}
    # The proxy decoder keeps its default for a null field. Inline payloads
    # go through the provider's map decoder first, which rejects null values.
    null_node = socks | {"name": "null-node", "udp": None, "UDP": True}
    config = {"mixed-port": mixed, "proxies": [*nodes, null_node], "proxy-providers": {"nodes": provider}}

    def get(path):
        status, _, body = request(ctl, "GET", path)
        assert status == 200, (path, status, body)
        return body["proxies"]

    with shared["daemon"](binary, json.dumps(config), ctl, mixed) as home:
        static = get("/proxies")
        assert static["null-node"]["udp"] is False
        provided = {node["name"]: node for node in get("/providers/proxies/nodes")}
        for name, (_, enabled) in cases.items():
            assert static[name]["udp"] is enabled, static[name]
            assert provided["from-" + name]["udp"] is enabled, provided["from-" + name]

        bad = socks | {"name": "bad", "UDP": True, "udp": "true"}
        mismatch = "'udp' expected type 'bool', got unconvertible type "
        for replacement, error in (
            ({"proxies": [bad]}, f"proxy 0: {mismatch}'string'"),
            ({"proxies": [socks | {"name": "bad", "UDP": 1.5}]}, f"proxy 0: {mismatch}'float64'"),
            ({"proxy-providers": {"nodes": provider | {"payload": [bad]}}},
             f"parse proxy provider nodes error: proxy 0 error: {mismatch}'string'"),
            ({"proxy-providers": {"nodes": provider | {"payload": [null_node]}}},
             "parse proxy provider nodes error: filed payload[0][udp] invalid"),
        ):
            payload = json.dumps(config | replacement)
            shared["check_config"](binary, home, payload, error)
            status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
            assert status == 400 and body == {"message": error}, (status, body, error)
        assert get("/proxies")["integer"]["udp"] is True
        assert any(node["name"] == "from-upper" and node["udp"] is True
                   for node in get("/providers/proxies/nodes"))
    print(f"{binary}: {len(cases)} static and provider UDP options and failed reloads passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    for binary in (args.original, args.build):
        exercise(binary)


if __name__ == "__main__":
    main()
