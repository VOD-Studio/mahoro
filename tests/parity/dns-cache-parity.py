#!/usr/bin/env python3
"""Compare the shared DNS wire cache, TTL aging and refresh with mihomo."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import runpy
import socketserver
import struct
import time


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
LOOPBACK = dns["LOOPBACK"]
question = dns["question"]
decode = dns["decode"]
udp_query = dns["udp_query"]


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        request, server = self.request
        end = dns["name_end"](request, 12)
        size = request[12]
        first_label = request[13:13 + size].decode()
        count = self.server.queries.get(first_label, 0) + 1
        self.server.queries[first_label] = count
        qtype, _ = struct.unpack_from("!2H", request, end)
        if first_label == "concurrent":
            time.sleep(0.15)
        rcode = 3 if first_label == "missing" else 0
        answers = b""
        if not rcode:
            payload = str(count).encode()
            txt = bytes((len(payload),)) + payload
            ttl = 1 if first_label == "stale" else 60
            answers = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, ttl, len(txt)) + txt
        authority = b""
        if rcode:
            soa = b"\xc0\x0c\xc0\x0c" + struct.pack("!5I", 1, 3600, 600, 86400, 30)
            authority = b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 30, len(soa)) + soa
        response = request[:2] + struct.pack("!5H", 0x8180 | rcode, 1, bool(answers), bool(authority), 0)
        server.sendto(response + request[12:end + 4] + answers + authority, self.client_address)


def txt(port, label, *, identifier=0x6789, edns=0):
    query = question(f"{label}.test", 16, identifier=identifier, edns=edns)
    flags, records, opts = decode(udp_query(port, query), query)
    assert flags == 0x8580 and len(records) == 1, (flags, records)
    _, _, ttl, data = records[0]
    return data[1:].decode(), ttl, opts


def config_for(mixed, listen, upstream, algorithm, capacity):
    return f"""
mixed-port: {mixed}
log-level: warning
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  use-system-hosts: false
  enhanced-mode: redir-host
  cache-algorithm: {algorithm}
  cache-max-size: {capacity}
  nameserver: [{LOOPBACK}:{upstream}]
  default-nameserver: [{LOOPBACK}:{upstream}]
"""


def verify(binary, server, upstream):
    ctl, mixed, listen = dns["free_ports"](3)
    config = config_for(mixed, listen, upstream, "lru", 2)
    request = dns["request"]
    server.queries.clear()
    with dns["daemon"](binary, config, ctl, mixed):
        query = question("shared.test", 16)
        decode(dns["wait_for_dns"](listen, query), query)
        status, _, body = request(ctl, "GET", "/dns/query?name=shared.test&type=TXT")
        assert status == 200 and len(body["Answer"]) == 1
        payload, ttl, opts = txt(listen, "shared", identifier=0x2468, edns=1232)
        assert payload == "1" and 1 <= ttl < 60 and opts == [(41, 1232, 0x8000, b"")]
        assert server.queries["shared"] == 1

        assert txt(listen, "second")[0] == "1"
        assert txt(listen, "shared")[0] == "1"  # Keep this entry recent.
        assert txt(listen, "third")[0] == "1"
        assert txt(listen, "shared")[0] == "1"
        assert txt(listen, "second")[0] == "2"

        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        assert txt(listen, "shared")[0] == "2"
        assert txt(listen, "_acme-challenge")[0] == "1"
        assert txt(listen, "_acme-challenge")[0] == "2"

        missing = question("missing.test", 1)
        for _ in range(2):
            assert decode(udp_query(listen, missing), missing)[0] == 0x8583
        assert server.queries["missing"] == 1

        with ThreadPoolExecutor(max_workers=8) as clients:
            values = list(clients.map(
                lambda index: txt(listen, "concurrent", identifier=index)[0], range(8),
            ))
        assert values == ["1"] * 8 and server.queries["concurrent"] == 1

        assert txt(listen, "stale")[:2] == ("1", 1)
        time.sleep(1.12)
        assert txt(listen, "stale")[:2] == ("1", 1)
        for _ in range(30):
            if txt(listen, "stale")[0] == "2":
                break
            time.sleep(0.02)
        else:
            raise AssertionError("stale answer did not refresh")
        assert server.queries["stale"] == 2
    print(f"{binary}: DNS LRU, TTL, negative answers, concurrent misses and stale refresh parity passed")


def verify_arc(binary, server, upstream):
    ctl, mixed, listen = dns["free_ports"](3)
    config = config_for(mixed, listen, upstream, "arc", 2)
    server.queries.clear()
    with dns["daemon"](binary, config, ctl, mixed):
        query = question("a.test", 16)
        flags, _, _ = decode(dns["wait_for_dns"](listen, query), query)
        assert flags == 0x8580
        # Ghost hits on each list shift the balance between frequency and recency.
        labels = "abcabcacbdcabeaecdacbdcadceabdeadebceacba"
        expected = "11112121312341423254534645376548557669789"
        payloads = [txt(listen, label)[0] for label in labels]
        assert payloads == list(expected), (labels, payloads)
        queries_before_clear = server.queries["a"]
        assert dns["request"](ctl, "POST", "/cache/dns/flush")[0] == 204
        assert txt(listen, "a")[0] == str(queries_before_clear + 1)

        assert txt(listen, "stale")[:2] == ("1", 1)
        time.sleep(1.12)
        assert txt(listen, "stale")[:2] == ("1", 1)
        for _ in range(30):
            if txt(listen, "stale")[0] == "2":
                break
            time.sleep(0.02)
        else:
            raise AssertionError("stale ARC answer did not refresh")
        assert server.queries["stale"] == 2
    print(f"{binary}: DNS ARC adaptive eviction and stale refresh parity passed")


def verify_rcode(binary, server, upstream):
    ctl, mixed, listen = dns["free_ports"](3)
    config = config_for(mixed, listen, upstream, "lru", 4)
    codes = ("success", "format_error", "server_failure", "name_error", "not_implemented", "refused")
    config += "  nameserver-policy:\n" + "".join(
        f"    {name.replace('_', '-')}.test: [rcode://{name}, {LOOPBACK}:{upstream}]\n"
        for name in codes
    )
    request = dns["request"]
    server.queries.clear()
    with dns["daemon"](binary, config, ctl, mixed):
        for code, name in enumerate(codes):
            domain = name.replace("_", "-") + ".test"
            query = question(domain, 16)
            flags, answers, _ = decode(dns["wait_for_dns"](listen, query), query)
            assert (flags, answers) == (0x8500 | code, []), (domain, flags, answers)
            status, _, body = request(ctl, "GET", f"/dns/query?name={domain}&type=TXT")
            assert status == 200 and body["Status"] == code and not body.get("Answer"), body
        assert sum(server.queries.values()) == 0, server.queries
        assert txt(listen, "ordinary")[0] == "1"

        incomplete = config.replace("rcode://refused", "rcode://unknown-code")
        status, _, body = request(ctl, "PUT", "/configs", {"payload": incomplete})
        assert status == 400 and "unsupported RCode type: unknown-code" in body["message"], body
        invalid_default = config.replace(
            f"  default-nameserver: [{LOOPBACK}:{upstream}]", "  default-nameserver: [rcode://refused]",
        )
        status, _, body = request(ctl, "PUT", "/configs", {"payload": invalid_default})
        assert status == 400 and "default nameserver should be pure IP" in body["message"], body

        main = config.replace(
            f"  nameserver: [{LOOPBACK}:{upstream}]", "  nameserver: [rcode://name_error]",
        )
        assert request(ctl, "PUT", "/configs", {"payload": main})[0] == 204
        query = question("other.test", 16)
        assert decode(udp_query(listen, query), query)[:2] == (0x8503, [])
    print(f"{binary}: synthetic DNS nameserver status, policy and reload parity passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    server = socketserver.UDPServer((LOOPBACK, 0), Upstream)
    server.queries = {}
    with dns["serving"](server) as upstream:
        for binary in (args.original, args.build):
            if binary:
                path = str(Path(binary).resolve())
                verify(path, server, upstream)
                verify_arc(path, server, upstream)
                verify_rcode(path, server, upstream)


if __name__ == "__main__":
    main()
