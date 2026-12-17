#!/usr/bin/env python3
"""Compare ordinary adaptive Kcptun receive on named Shadowsocks paths."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
named = runpy.run_path(str(CASES / "shadowsocks-kcptun-inbound-parity.py"))
socks = named["socks"]
LOOPBACK = named["LOOPBACK"]
GCM = named["AES_GCM_OPTIONS"]
SMALL_RATIO = GCM | {"datashard": 3, "parityshard": 2}
DEFAULT_RATIO = GCM | {"datashard": 10, "parityshard": 3}
NO_SEND_FEC = GCM | {"datashard": -1, "parityshard": -1}


@contextmanager
def relay(executable, server, sender, log, no_send_fec):
    with log.open("w") as output:
        command = [executable, f"{LOOPBACK}:{server}", sender]
        if no_send_fec:
            command.append("no-send-fec")
        child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            start = time.monotonic()
            while time.monotonic() - start < 3:
                lines = log.read_text().splitlines()
                if lines and lines[0].startswith(f"{LOOPBACK}:"):
                    yield int(lines[0].rsplit(":", 1)[1])
                    return
                if child.poll() is not None:
                    break
                time.sleep(0.02)
            raise AssertionError("Kcptun fixture relay did not bind")
        except Exception:
            print(log.read_text())
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)


def prove_delivery(log, expected, no_send_fec):
    deadline = time.monotonic() + 3
    while True:
        events = [line.split() for line in log.read_text().splitlines()[1:]]
        completed = [event for event in events if event[0] in ("recovered", "retransmitted")]
        if completed:
            break
        assert time.monotonic() < deadline, events
        time.sleep(0.02)
    missing, = [event for event in events if event[0] == "withheld"]
    parity, = [event for event in events if event[0] == "parity"]
    assert int(missing[1]) // 5 == int(parity[1]) // 5, events
    assert completed == [[expected, missing[2]]], events
    assert (["receiver-kcp-without-fec"] in events) == no_send_fec, events
    return missing[1]


def verify(original, candidate, receiving_side, expected, endpoints, executable, work, label, no_send_fec):
    server = candidate if receiving_side == "server" else original
    client = candidate if receiving_side == "client" else original
    sender = "client" if receiving_side == "server" else "server"
    receiver_options = NO_SEND_FEC if no_send_fec else DEFAULT_RATIO
    server_options = receiver_options if receiving_side == "server" else SMALL_RATIO
    client_options = receiver_options if receiving_side == "client" else SMALL_RATIO
    version = 1 if receiving_side == "server" else 2
    tcp, udp, health = endpoints
    ctl, mixed, client_ctl, client_mixed, port = named["free_ports"](5)
    log = work / f"{label}-{receiving_side}.log"
    fallback = log.with_suffix(".fallback")
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with ExitStack() as stack:
        server_config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "listeners": [named["listener"](port, server_options)],
            "rules": [f"DST-PORT,{health},DIRECT", f"IN-USER,{named['USER']},DIRECT", "MATCH,REJECT"],
        }
        stack.enter_context(named["daemon"](server, json.dumps(server_config), ctl, mixed, env=env))
        named["ready"](mixed, health)
        relay_port = stack.enter_context(relay(executable, port, sender, log, no_send_fec))
        client_config = {
            "mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
            "proxies": [named["node"]("Kcptun", relay_port, client_options, version=version)],
            "rules": [f"DST-PORT,{health},DIRECT", "MATCH,Kcptun"],
        }
        stack.enter_context(named["daemon"](client, json.dumps(client_config), client_ctl, client_mixed, env=env))
        named["ready"](client_mixed, health)

        stream = stack.enter_context(named["proxy_client"](client_mixed, tcp, "socks5"))
        named["exchange"](stream, bytes(range(256)) * 516)
        missing = prove_delivery(log, expected, no_send_fec)
        udp_client = socks["start_client"](stack, seconds=5)
        target = socks["target"](LOOPBACK, udp)
        first_source = socks["exchange"](udp_client, client_mixed, target, b"adaptive Kcptun datagram")
        assert socks["exchange"](udp_client, client_mixed, target, bytes(range(256)) * 4) == first_source
        flows = named["wait_rows"](ctl, port, lambda rows: len(rows) == 2)
        assert {item["metadata"]["network"] for item in flows} == {"tcp", "udp"}, flows
        assert len({item["metadata"]["sourcePort"] for item in flows}) == 1, flows
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    send_fec = " with receiver send FEC disabled" if no_send_fec else ""
    print(f"{candidate} {receiving_side}{send_fec}: {expected} FEC original {missing}, "
          f"exact TCP and UoT v{version} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--fixed-build", type=Path)
    parser.add_argument("--relay", type=Path)
    parser.add_argument("--receive-without-send-fec", action="store_true",
                        help="disable send FEC on the receiver while preserving peer 3+2")
    args = parser.parse_args()
    if args.fixed_build and args.receive_without_send_fec:
        parser.error("--fixed-build requires the receiver to have FEC enabled")
    original = str(args.original.resolve())
    os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    with tempfile.TemporaryDirectory(prefix="kcptun-adaptive-fec-") as directory, ExitStack() as stack:
        work = Path(directory)
        executable = args.relay.resolve() if args.relay else work / "fec-relay"
        if not args.relay:
            subprocess.run(["go", "build", "-mod=readonly", "-o", executable,
                            CASES.parent / "fixtures/shadowsocks-kcptun-fec-relay.go"],
                           cwd=CASES.parent.parent / "reference/mihomo", check=True)
        tcp_echo = named["outbound"]["TcpEcho"]
        endpoints = (
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
            stack.enter_context(named["serving"](socketserver.UDPServer((LOOPBACK, 0), socks["Echo"]))),
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
        )
        candidates = [("go", args.original, "recovered"), ("native", args.build, "recovered"),
                      ("front", args.front_door, "recovered"), ("fixed", args.fixed_build, "retransmitted")]
        for label, path, expectation in candidates:
            if path:
                for receiving_side in ("server", "client"):
                    verify(original, str(path.resolve()), receiving_side, expectation,
                           endpoints, executable, work, label, args.receive_without_send_fec)


if __name__ == "__main__":
    main()
