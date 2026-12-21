#!/usr/bin/env python3
"""Measure established TCP echo over Linux TUN loopback in a private network."""

import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile
import time


def measure(binary, quick):
    if sys.platform != "linux":
        raise RuntimeError("TUN benchmark requires Linux network namespaces")
    # The mapped user cannot inspect its parent's /proc/<pid>/ns/net.
    with open("/proc/self/ns/net", "rb") as parent:
        result = subprocess.run(
            ["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
             "--isolated", binary, str(int(quick))], stdin=parent, stdout=subprocess.PIPE, text=True,
        )
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    return json.loads(result.stdout)


def exchange(client, quick):
    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    samples = []
    with client.makefile("rb") as reader:
        for i in range(-32, 256 if quick else 4096):
            payload = i.to_bytes(4, signed=True)
            start = time.perf_counter_ns()
            client.sendall(payload)
            reply = reader.read(len(payload))
            elapsed = time.perf_counter_ns() - start
            assert reply == payload, (payload, reply)
            if i >= 0:
                samples.append(elapsed)

        # Count each echoed byte once, not once per direction.
        block = bytes(range(256)) * 256
        reply = bytearray(len(block))
        mib = 8 if quick else 128
        start = time.perf_counter()
        for _ in range(mib * 1024 * 1024 // len(block)):
            client.sendall(block)
            size = reader.readinto(reply)
            assert size == len(block) and reply == block, "bad TUN echo"
        seconds = time.perf_counter() - start
    samples.sort()
    return {"tun_tcp_p50_us": samples[round(0.50 * (len(samples) - 1))] / 1000,
            "tun_tcp_p99_us": samples[round(0.99 * (len(samples) - 1))] / 1000,
            "tun_tcp_echo_MiB_s": mib / seconds}


def isolated(binary, quick):
    parent = os.readlink("/proc/self/fd/0")
    if not parent.startswith("net:[") or parent == os.readlink("/proc/self/ns/net"):
        raise RuntimeError("refusing to configure TUN outside a private network namespace")
    loop = runpy.run_path(str(Path(__file__).with_name("tun-loopback-parity.py")))
    base, strict, controller = loop["base"], loop["strict"], loop["controller"]
    target, local = loop["DESTINATIONS"][0], loop["LOCAL"][0]

    class Echo(loop["tun"]["Echo"]):
        def handle(self):
            # Only the TUN loopback rewrite produces this pair of endpoints.
            assert (self.client_address[0], self.request.getsockname()[0]) == (target, local)
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            super().handle()

    with (base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-bench-") as tools,
          controller["serving"](socketserver.TCPServer(("0.0.0.0", 0), Echo)) as port):
        ctl, mixed = controller["free_ports"](2)
        start = strict["config"](mixed, enabled=False)
        config = strict["config"](mixed, ipv6=False, stack="system", gso=False, **{
            "loopback-address": [target], "route-address": [target + "/32"],
        })
        config["rules"] = ["MATCH,REJECT"]
        with controller["daemon"](binary, json.dumps(start), ctl, mixed, env={"PATH": tools}):
            state = strict["update"](ctl, config)
            assert state["enable"] and state["stack"].lower() == "system", state
            assert base["route"]("-4", target, "tcp", port)["dev"] == base["TUN"]
            with socket.create_connection((target, port), timeout=5) as client:
                return exchange(client, quick)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, quick]:
            print(json.dumps(isolated(binary, bool(int(quick)))))
        case _:
            raise SystemExit("use benchmark-resources.py")
