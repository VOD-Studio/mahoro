#!/usr/bin/env python3
"""Check the top-level TUN listener between two private Linux networks.

The client namespace routes test prefixes into the TUN interface. The peer namespace holds the
echo target, an upstream DNS server and nothing else, so forwarded traffic leaves through
`interface-name`.
"""

import argparse
import json
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

CLIENT, PEER = "10.10.0.1", "10.10.0.2"
TARGET, SILENT = "203.0.113.10", "203.0.113.99"
HIJACK = "192.0.2.53"
TCP_PORT, UDP_PORT = 7000, 7001
DEVICE = "Meta"
CONTROLLER = 9090
ROUTES = ("203.0.113.0/24", f"{HIJACK}/32", "198.18.0.0/16")


def event(kind, **values):
    print(json.dumps(dict(event=kind, **values)), flush=True)


def ip(*args, check=True):
    return subprocess.run(["ip", *args], check=check, capture_output=True, text=True)


def question_end(packet):
    i = 12
    while packet[i]:
        i += 1 + packet[i]
    return i + 5


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class Upstream(socketserver.BaseRequestHandler):
    """Answers every A question with the target and every other one with no records."""

    def handle(self):
        packet, sock = self.request
        end = question_end(packet)
        qtype, = struct.unpack("!H", packet[end - 4:end - 2])
        answers = 1 if qtype == 1 else 0
        reply = packet[:2] + struct.pack("!5H", 0x8180, 1, answers, 0, 0) + packet[12:end]
        if answers:
            reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(TARGET)
        sock.sendto(reply, self.client_address)


def peer():
    ip("link", "set", "lo", "up")
    event("namespace")
    sys.stdin.readline()
    ip("addr", "add", f"{PEER}/24", "dev", "veth-b")
    ip("link", "set", "veth-b", "up")
    ip("addr", "add", f"{TARGET}/32", "dev", "lo")
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    servers = [
        socketserver.ThreadingTCPServer((TARGET, TCP_PORT), Echo),
        socketserver.ThreadingUDPServer((TARGET, UDP_PORT), UdpEcho),
        socketserver.ThreadingUDPServer((PEER, 53), Upstream),
    ]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    event("ready")
    sys.stdin.readline()


def config(**tun):
    options = {"enable": True, "stack": "gvisor", "auto-route": False, "auto-detect-interface": False} | tun
    return json.dumps({
        "external-controller": f"127.0.0.1:{CONTROLLER}",
        "log-level": "info",
        "interface-name": "veth-a",
        "tun": options,
        "dns": {
            "enable": True, "ipv6": False, "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16", "nameserver": [PEER],
        },
        "hosts": {"echo.test": TARGET},
        "rules": ["DOMAIN,blocked.test,REJECT", "MATCH,DIRECT"],
    })


def api(path, method="GET", body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{CONTROLLER}{path}", method=method, data=data)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            text = response.read().decode()
            return response.status, json.loads(text) if text else None
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def link():
    result = ip("-j", "-d", "addr", "show", DEVICE, check=False)
    if result.returncode:
        return None
    found = json.loads(result.stdout)[0]
    return {
        "ifindex": found["ifindex"],
        "mtu": found["mtu"],
        "flags": sorted(found["flags"]),
        # The kernel picks a random link-local address for each new interface.
        "addresses": [f"{a['local']}/{a['prefixlen']}" for a in found.get("addr_info", [])
                      if not a["local"].startswith("fe80:")],
    }


def wait_for(predicate, what, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (value := predicate()):
            return value
        time.sleep(0.1)
    raise AssertionError(f"timeout waiting for {what}")


def route_into_tun():
    for prefix in ROUTES:
        ip("route", "replace", prefix, "dev", DEVICE)


def query(name, qtype=1, ident=0x2468):
    packet = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        packet += bytes([len(label)]) + label.encode()
    return packet + b"\0" + struct.pack("!2H", qtype, 1)


def answers(packet):
    ident, flags, questions, count = struct.unpack("!4H", packet[:8])
    assert questions == 1, packet
    i = question_end(packet)

    def skip(i):
        while packet[i]:
            if packet[i] & 0xC0 == 0xC0:
                return i + 2
            i += 1 + packet[i]
        return i + 1

    found = []
    for _ in range(count):
        i = skip(i)
        kind, _, _, size = struct.unpack("!HHIH", packet[i:i + 10])
        i += 10
        if kind == 1:
            found.append(socket.inet_ntoa(packet[i:i + size]))
        i += size
    return {"id": ident, "rcode": flags & 0xF, "answers": found}


def udp_dns(server, name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(query(name), (server, 53))
        packet, source = sock.recvfrom(4096)
        return answers(packet) | {"from": list(source)}


def read(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "connection closed"
        data += chunk
    return data


def tcp_dns(server, names):
    results = []
    with socket.create_connection((server, 53), timeout=5) as sock:
        for i, name in enumerate(names):
            packet = query(name, ident=0x1000 + i)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            size, = struct.unpack("!H", read(sock, 2))
            results.append(answers(read(sock, size)))
    return results


METADATA = ("network", "type", "sourceIP", "destinationIP", "destinationPort", "inboundIP", "inboundPort",
            "inboundName", "inboundUser", "host", "dnsMode", "specialProxy", "specialRules",
            "remoteDestination", "dscp", "sniffHost")


def connection(port, network):
    _, body = api("/connections")
    rows = [row for row in body.get("connections") or []
            if row["metadata"]["destinationPort"] == str(port) and row["metadata"]["network"] == network]
    assert len(rows) == 1, body
    row = rows[0]
    return {key: row["metadata"].get(key) for key in METADATA} | {
        "chains": row["chains"], "rule": row["rule"], "rulePayload": row["rulePayload"]}


def tcp_echo(address, payload):
    with socket.create_connection((address, TCP_PORT), timeout=5) as sock:
        sock.sendall(payload)
        assert read(sock, len(payload)) == payload
        time.sleep(0.3)
        return connection(TCP_PORT, "tcp")


def tcp_outcome(address):
    try:
        with socket.create_connection((address, TCP_PORT), timeout=5) as sock:
            sock.sendall(b"rejected?")
            sock.settimeout(5)
            return "eof" if sock.recv(16) == b"" else "data"
    except ConnectionRefusedError:
        return "refused"
    except ConnectionResetError:
        return "reset"
    except socket.timeout:
        return "timeout"


def udp_echo(*payloads):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        for payload in payloads:
            sock.sendto(payload, (TARGET, UDP_PORT))
            data, source = sock.recvfrom(4096)
            assert data == payload and source == (TARGET, UDP_PORT), (data, source)
        time.sleep(0.3)
        return {"from": list(source), "connection": connection(UDP_PORT, "udp")}


def ping(address):
    return subprocess.run(["ping", "-n", "-c", "1", "-W", "2", address], capture_output=True).returncode == 0


def stop(process):
    """Stops a daemon with its process group: a Front Door that fell back does not pass SIGTERM on
    to the mihomo it started."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(10)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(5)


def reload(body):
    status, result = api("/configs?force=true", "PUT", {"payload": body})
    assert status == 204, (status, result)


def tun_lines(log_path):
    return [line.split(" msg=", 1)[1] for line in Path(log_path).read_text().splitlines()
            if "TUN" in line and " msg=" in line]


def exercise(binary):
    seen = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-tun-") as home:
        log_path = Path(home, "daemon.log")
        fallback = Path(home, "fallback.log")
        config_path = Path(home, "config.yaml")
        config_path.write_text(config())
        env = os.environ | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with open(log_path, "w") as log:
            daemon = subprocess.Popen([binary, "-d", home, "-f", str(config_path)], stdout=log,
                                      stderr=subprocess.STDOUT, env=env, start_new_session=True)
        try:
            wait_for(lambda: daemon.poll() is None and controller_up(), "controller")
            first = wait_for(link, "TUN interface")
            seen["link"] = {key: first[key] for key in ("mtu", "flags", "addresses")}
            route_into_tun()
            seen["configs"] = api("/configs")[1]["tun"]

            seen["tcp"] = tcp_echo(TARGET, b"through the TUN interface")
            seen["udp"] = udp_echo(b"", b"datagram through the TUN interface", b"", b"after empty")

            seen["dns udp any"] = udp_dns(HIJACK, "echo.test")
            seen["dns udp interface"] = udp_dns("198.18.0.2", "echo.test")
            seen["dns tcp"] = tcp_dns(HIJACK, ["echo.test", "fake.test", "blocked.test"])
            fake = seen["dns tcp"][1]["answers"][0]
            blocked = seen["dns tcp"][2]["answers"][0]
            seen["fakeip tcp"] = tcp_echo(fake, b"through a FakeIP")
            seen["reject"] = tcp_outcome(blocked)

            seen["ping"] = {name: ping(address) for name, address in (
                ("interface", "198.18.0.2"), ("fakeip", fake), ("target", TARGET), ("silent", SILENT))}

            reload(config())
            same = link()
            seen["identical reload keeps interface"] = same is not None and same["ifindex"] == first["ifindex"]

            reload(config(**{"disable-icmp-forwarding": True, "dns-hijack": ["tcp://any:53"]}))
            changed = wait_for(link, "recreated TUN interface")
            seen["changed reload recreates interface"] = changed["ifindex"] != first["ifindex"]
            route_into_tun()
            seen["configs changed"] = api("/configs")[1]["tun"]
            seen["ping without forwarding"] = {"target": ping(TARGET), "silent": ping(SILENT)}

            reload(config(**{"dns-hijack": ["8.8.8.8"]}))
            seen["bad hijack removes interface"] = link() is None
            seen["configs failed"] = api("/configs")[1]["tun"]

            reload(config())
            wait_for(link, "restored TUN interface")
            route_into_tun()
            seen["tcp after restore"] = tcp_echo(TARGET, b"after a failed start")

            status, _ = api("/configs", "PATCH", {"tun": {"enable": False}})
            seen["patch disable"] = {"status": status, "link": link() is not None,
                                     "configs": api("/configs")[1]["tun"]}
        finally:
            stop(daemon)
        seen["interface after exit"] = link() is not None
        seen["log"] = tun_lines(log_path)
        seen["fallbacks"] = fallback.read_text() if fallback.exists() else ""
    return seen


def controller_up():
    try:
        return api("/version")[0] == 200
    except OSError:
        return False


def unavailable(binary, front_door):
    """An option this build does not serve fails the standalone binary and makes the Front Door
    hand the configuration to mihomo."""
    with tempfile.TemporaryDirectory(prefix="mahoro-tun-unavailable-") as home:
        config_path = Path(home, "config.yaml")
        config_path.write_text(config(**{"auto-redirect": True, "auto-route": True, "dns-mode": "disabled"}))
        # Isolate both nftables loaders while the embedded reference uses netlink directly.
        Path(home, "libnftables.so.1").touch()
        env = os.environ | {"DISABLE_NFTABLES": "false", "PATH": home, "LD_LIBRARY_PATH": home}
        result = subprocess.run([binary, "-d", home, "-f", str(config_path)], capture_output=True,
                                env=env, text=True, timeout=30)
        assert result.returncode != 0 and "TUN auto-redirect is unavailable" in result.stdout + result.stderr, result
        if front_door:
            fallback = Path(home, "fallback.log")
            env |= {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            daemon = subprocess.Popen([front_door, "-d", home, "-f", str(config_path)], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, env=env, start_new_session=True)
            try:
                wait_for(link, "Mihomo TUN interface after automatic redirect fallback")
                assert fallback.exists() and fallback.read_text(), "Front Door did not fall back"
            finally:
                stop(daemon)
            assert link() is None, "the fallback mihomo outlived the Front Door"
    print("unavailable TUN options fall back", flush=True)


def isolated(binaries):
    ip("link", "set", "lo", "up")
    ip("link", "add", "veth-a", "type", "veth", "peer", "name", "veth-b")
    with subprocess.Popen(["unshare", "--net", sys.executable, __file__, "--peer"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        try:
            def expect(kind):
                assert select.select([process.stdout], [], [], 5)[0], f"timeout waiting for {kind}"
                assert json.loads(process.stdout.readline())["event"] == kind

            expect("namespace")
            ip("link", "set", "veth-b", "netns", str(process.pid))
            process.stdin.write("start\n")
            process.stdin.flush()
            expect("ready")
            ip("addr", "add", f"{CLIENT}/24", "dev", "veth-a")
            ip("link", "set", "veth-a", "up")
            ip("route", "add", "default", "via", PEER)

            results = {}
            for label, binary in binaries:
                results[label] = exercise(binary)
                print(f"{label}: {binary} exercised", flush=True)
            expected = results.pop("original")
            failed = False
            for label, seen in results.items():
                for key, value in expected.items():
                    if key == "fallbacks":
                        continue
                    if seen.get(key) != value:
                        failed = True
                        print(f"MISMATCH {label} {key}:\n  original: {json.dumps(value)}\n  {label}: "
                              f"{json.dumps(seen.get(key))}", flush=True)
                if seen["fallbacks"]:
                    failed = True
                    print(f"MISMATCH {label} fell back: {seen['fallbacks']}", flush=True)
            print(json.dumps(expected, indent=1), flush=True)
            build = dict(binaries).get("build")
            if build:
                unavailable(build, dict(binaries).get("front-door"))
            assert not failed, "TUN parity failed"
            print("TUN link, /configs, TCP, UDP, DNS hijack, FakeIP, REJECT, ICMP, reload, PATCH and exit passed",
                  flush=True)
        finally:
            process.stdin.close()
            process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="rust/app/target/debug/mihomo")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--peer", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.peer:
        peer()
        return
    binaries = [(label, str(Path(path).resolve())) for label, path in (
        ("original", args.original), ("build", args.build), ("front-door", args.front_door)) if path]
    if args.isolated:
        isolated(binaries)
    else:
        command = [sys.executable, __file__, "--isolated"]
        for label, path in binaries:
            command += [f"--{label}", path]
        for label in ("build", "front-door"):
            if label not in dict(binaries):
                command += [f"--{label}", ""]
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", *command], check=True)


if __name__ == "__main__":
    main()
