#!/usr/bin/env python3
"""Compare UDP application destinations on one association, independent of relay DNS.

Use the Go peers built for udp-reply-source-parity.py and wireguard-parity.py.
"""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import socketserver
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
REPLIES = runpy.run_path(str(CASES / "udp-reply-source-parity.py"))
WG = runpy.run_path(str(CASES / "wireguard-parity.py"))
DNS = runpy.run_path(str(CASES / "dns-ipv6-policy-parity.py"))
socks, target = REPLIES["socks"], REPLIES["target"]
V4, V6, HEADER = DNS["V4"], DNS["V6"], DNS["HEADER"]
PROTOCOLS = ("ss", "mux", "wireguard", "wireguard-remote")
POLICIES = ("default", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer")


class TunnelDns(DNS["DualStack"]):
    v4, v6 = "10.173.0.1", "fd73::1"


def exercise(binary, args, protocol, policy, dns):
    use_wg = protocol.startswith("wireguard")
    remote = protocol == "wireguard-remote"
    ipv6 = policy == "ipv6"
    preferred = int(policy.startswith("ipv6"))
    only = policy in ("ipv4", "ipv6")
    ctl, mixed = socks["free_ports"](2)
    with ExitStack() as stack:
        if use_wg:
            log = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "dns.log"
            wg = stack.enter_context(WG["peer"](Path(args.wireguard), TunnelDns.v4, TunnelDns.v6,
                                              log=log, outer_ipv6=ipv6))
            config = json.loads(WG["config"](mixed, wg))
            node = config["proxies"][0]
            if remote:
                node.update(dns=[f"udp://{TunnelDns.v4}:{wg['dns']}"], **{"remote-dns-resolve": True})
            endpoints = [(service["ip"], service["udp"]) for service in wg["echo"]]
        else:
            peer = stack.enter_context(subprocess.Popen(
                [args.peer, protocol, "ipv6" if ipv6 else "ipv4"], stdout=subprocess.PIPE, text=True))
            stack.callback(peer.terminate)
            port = int(peer.stdout.readline().rsplit(":", 1)[1])
            node = REPLIES["proxy"](protocol, port)
            config = {"proxies": [node], "mixed-port": mixed, "ipv6": True, "rules": ["MATCH,Peer"]}
            # The relay echoes the binary target it actually received as the source.
            endpoints = [(V4, 15401), (V6, 15402)]
        node["server"] = V6 if ipv6 else V4
        if policy != "default":
            node["ip-version"] = policy
        upstream = f"{V4}:{dns.server_address[1]}"
        config.update({"log-level": "warning", "dns": {"enable": True, "ipv6": True,
                       "nameserver": [upstream], "default-nameserver": [upstream], "use-system-hosts": False}})
        dns.queries.clear()
        payload = json.dumps(config)
        stack.enter_context(socks["daemon"](binary, payload, ctl, mixed))
        assert socks["request"](ctl, "PUT", "/configs", {"payload": payload})[0] == 204
        if use_wg:
            WG["wait_for_tcp"](mixed, wg["echo"][preferred])
        client = socks["start_client"](stack, seconds=7 if use_wg else 3)
        client.connect((V4, mixed))
        assoc = None

        def send(host, index, label, reject=False):
            nonlocal assoc
            ip, port = endpoints[index]
            payload = label.encode()
            client.send(HEADER + target(host, port) + payload)
            desc = (binary, protocol, policy, label, host, ip, port)
            if reject:
                assert not select.select([client], [], [], 0.2)[0], (*desc, "sent to excluded family")
                return
            try:
                reply = client.recv(256)
            except TimeoutError:
                raise AssertionError((*desc, "no reply", dns.queries, log.read_text() if remote else "")) from None
            expected = HEADER + target(ip, port) + payload
            assert reply == expected, (*desc, "unexpected source or payload", reply.hex())
            current = socks["connection"](ctl, client)["id"]
            if assoc is None:
                assoc = current
            assert current == assoc, (*desc, "association changed")

        for round_ in ("uncached", "cached"):
            for name in ("first", "second"):
                send(f"{name}.wg.test", preferred, f"{round_}-{name}")
        other = 1 - preferred
        family = 6 if other else 4
        single = f"ipv{family}.wg.test" if remote else f"only{family}.wg.test"
        send(single, other, "opposite-only", reject=only)
        send(endpoints[other][0], other, "literal")
        send("second.wg.test", preferred, "after")
        if remote:
            assert not dns.queries and "second.wg.test." in log.read_text(), (dns.queries, log.read_text())
        else:
            assert {name for name, _ in dns.queries} >= {"first", "second", f"only{family}"}, dns.queries
        print(f"{binary}: {protocol} {policy}: first + second + cached -> {endpoints[preferred][0]}, "
              f"IPv{family}-only {'rejected' if only else 'delivered'}, literal and later reply passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--peer", default="target/reply-peer")
    parser.add_argument("--wireguard", default="target/wireguard-peer")
    parser.add_argument("--protocol", choices=PROTOCOLS)
    parser.add_argument("--policy", choices=POLICIES)
    args = parser.parse_args()
    with ExitStack() as stack:
        resolvers = []
        for handler in (DNS["DualStack"], TunnelDns):
            dns = socketserver.UDPServer((V4, 0), handler)
            dns.queries = []
            stack.enter_context(socks["serving"](dns))
            resolvers.append(dns)
        for binary in filter(None, (args.original, args.build)):
            for protocol in ([args.protocol] if args.protocol else PROTOCOLS):
                for policy in ([args.policy] if args.policy else POLICIES):
                    exercise(str(Path(binary).resolve()), args, protocol, policy,
                             resolvers[int(protocol == "wireguard")])


if __name__ == "__main__":
    main()
