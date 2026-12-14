#!/usr/bin/env python3
"""Check HTTP/2 startup over authenticated JLS and REALITY named listeners."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time

CASES = Path(__file__).resolve().parent
timers = runpy.run_path(str(CASES / "vless-h2-handshake-timeouts-parity.py"))
shared = timers["shared"]
reality = runpy.run_path(str(CASES / "reality-parity.py"))
xhttp = runpy.run_path(str(CASES / "vless-restls-xhttp-parity.py"))
vless = shared["vless"]
read_event = shared["ws"]["grpc"]["h2"]["read_event"]
LOOPBACK, UUID, GRPC, daemon, free_ports, request, serving, settings = (
    shared[name] for name in ("LOOPBACK", "UUID", "GRPC", "daemon", "free_ports", "request", "serving", "settings")
)
PREFACE, SETTINGS, receive, expect_close = (
    timers[name] for name in ("PREFACE", "SETTINGS", "receive", "expect_close")
)
OUTER = {"username": "outside", "password": "loopback-jls-password"}
PROFILES = ("Gun", "Gun and WebSocket", "Shared XHTTP")


def quiet(stream, seconds):
    stream.settimeout(seconds)
    try:
        data = stream.recv(1)
    except TimeoutError:
        return
    raise AssertionError(("expected an open carrier with no frames", data))


def observe(stream, mode):
    if mode == "no-preface":
        quiet(stream, 12)
        return
    preface = PREFACE
    if mode in ("late-preface", "late-selection"):
        quiet(stream, 1)
        stream.sendall(preface[:12])
        time.sleep(31.5 if mode == "late-selection" else 3)
        preface = preface[12:]
    start = time.monotonic()
    stream.settimeout(2.8)
    stream.sendall(preface)
    assert receive(stream)[:3] == (SETTINGS, 0, 0)
    expect_close(stream, start, 1.6, 2.8)


def attempt(peer, port, layer, mode, public, echo):
    args = [peer, "-target", f"{LOOPBACK}:{port}", "-service", GRPC]
    if layer == "jls":
        args.extend(("-jls-user", OUTER["username"], "-jls-password", OUTER["password"]))
    else:
        args.extend(("-reality-key", public, "-reality-id", reality["SID1"]))
    if mode != "relay":
        args.append("-raw-carrier")
    with subprocess.Popen(args, stdout=subprocess.PIPE, bufsize=0) as process:
        try:
            ready = read_event(process)
            assert ready["event"] == "ready", ready
            with socket.create_connection((LOOPBACK, ready["port"]), timeout=5) as stream:
                if mode == "relay":
                    vless["handshake"](stream, UUID, vless["TCP"], vless["address"](LOOPBACK, echo))
                    payload = b"authorized carrier payload"
                    stream.sendall(payload)
                    assert vless["read"](vless["Reply"](stream), len(payload)) == payload
                state = read_event(process)
                assert state["event"] == "transport", state
                assert state["alpn"] == ("h2" if layer == "jls" else ""), state
                if mode != "relay":
                    observe(stream, mode)
        finally:
            process.terminate()
            process.wait(timeout=5)


def verify(binary, peer, keys, cover, echo):
    profiles = [(layer, profile) for layer in ("jls", "reality") for profile in PROFILES]
    control, mixed, *ports = free_ports(2 + len(profiles))
    private, public = keys
    listeners = []
    for port, (layer, profile) in zip(ports, profiles, strict=True):
        listener = settings(port, False, profile != "Gun", GRPC)
        listener |= {"name": f"{layer}-{port}"}
        listener.pop("allow-insecure")
        if profile != "Shared XHTTP":
            listener.pop("xhttp-config")
        if layer == "jls":
            listener["jls-config"] = {"enable": True, "dest": f"{LOOPBACK}:{cover}",
                                      "sni": "localhost", "users": [OUTER], "alpn": ["h2"]}
        else:
            listener["reality-config"] = {"dest": f"{LOOPBACK}:{cover}", "private-key": private,
                                          "short-id": [reality["SID1"]], "server-names": ["localhost"]}
        listeners.append(listener)

    config = {"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,DIRECT"], "listeners": listeners}
    with tempfile.TemporaryDirectory(prefix="mahoro-authenticated-h2-") as home:
        fallback = Path(home, "fallback.log")
        with daemon(binary, json.dumps(config), control, mixed,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            cases = [(port, layer, profile, mode)
                     for port, (layer, profile) in zip(ports, profiles, strict=True)
                     for mode in ("no-preface", "no-settings", "late-preface", "late-selection", "relay")]
            with ThreadPoolExecutor(len(cases)) as pool:
                trials = [pool.submit(attempt, peer, port, layer, mode, public, echo)
                          for port, layer, _, mode in cases]
                for (_, layer, profile, mode), trial in zip(cases, trials, strict=True):
                    try:
                        trial.result()
                    except (OSError, AssertionError) as error:
                        raise AssertionError((binary, layer, profile, mode, error)) from error
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(cases)} authenticated JLS/REALITY HTTP/2 startup and VLESS echo checks passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--peer")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [original, *[str(Path(value).resolve()) for value in (args.build, args.front_door) if value]]
    with ExitStack() as stack:
        wire = xhttp["wire"]
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        cover_peer = xhttp["go_fixture"](stack, "vless-restls-cover")
        cover, _ = stack.enter_context(wire["tls_cover"](cover_peer, identity, "tls13", "h2"))
        echo_handler = wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"]
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), echo_handler)))
        peer = Path(args.peer).resolve() if args.peer else xhttp["go_fixture"](stack, "trojan-grpc-probe")
        keys = reality["generate_reality_keypair"](original)
        with ThreadPoolExecutor(len(binaries)) as pool:
            trials = [pool.submit(verify, binary, peer, keys, cover, echo) for binary in binaries]
            for trial in trials:
                trial.result()


if __name__ == "__main__":
    main()
