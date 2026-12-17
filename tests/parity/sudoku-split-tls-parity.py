#!/usr/bin/env python3
"""Compare Sudoku stream and poll over TLS-negotiated HTTP/2."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlsplit

CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference" / "mihomo"
sudoku = runpy.run_path(str(CASES / "sudoku-parity.py"))
LOOPBACK = sudoku["LOOPBACK"]
HOST = "sudoku-h2.fixture.test"
ROOT = "split-h2-cover"
MODES = ("stream", "poll")
daemon, free_ports, request, serving = (
    sudoku[name] for name in ("daemon", "free_ports", "request", "serving")
)


def certificates(directory, host=HOST, *, name_constraints=None):
    ca, ca_key, cert, key, csr, extensions = (
        directory / name for name in ("ca.pem", "ca.key", "leaf.pem", "leaf.key", "leaf.csr", "leaf.ext")
    )
    extensions.write_text(f"basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{host}\n")
    commands = [
        ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
         "-subj", "/CN=Sudoku split fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-keyout", ca_key, "-out", ca],
        ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-subj", f"/CN={host}", "-keyout", key, "-out", csr],
        ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", "1", "-days", "1",
         "-extfile", extensions, "-out", cert],
    ]
    if name_constraints is not None:
        commands[0].extend(("-addext", f"nameConstraints=critical,{name_constraints}"))
    for command in commands:
        subprocess.run(["openssl", *command], check=True, capture_output=True, timeout=8)
    return ca, cert, key


def events(path):
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b"\n")]


@contextmanager
def relay(executable, directory, backend, cert, key):
    event_path = directory / "http2.jsonl"
    errors = directory / "relay.log"
    with event_path.open("wb") as output, errors.open("wb") as stderr:
        process = subprocess.Popen(
            [executable, f"{LOOPBACK}:{backend}", cert, key], stdout=output, stderr=stderr,
        )
        try:
            for _ in range(200):
                records = events(event_path)
                if records:
                    assert records[0]["event"] == "ready", records
                    yield records[0]["port"], event_path
                    return
                if process.poll() is not None:
                    break
                time.sleep(0.025)
            raise AssertionError("Sudoku TLS relay did not start")
        except Exception:
            print(f"HTTP/2 relay events\n{event_path.read_text()}\n{errors.read_text()}", flush=True)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def observations(path, authority, mode):
    records = [record for record in events(path) if record["event"] == "request"]
    for record in records:
        assert record["mode"] in MODES, record
        assert (record["alpn"], record["http"], record["sni"], record["authority"]) == (
            "h2", "HTTP/2.0", HOST, authority,
        ), record
    phases = []
    for record in records:
        if record["mode"] != mode:
            continue
        target = urlsplit(record["target"])
        query = {key: values[0] for key, values in parse_qs(target.query).items()}
        phases.append((record["method"], target.path, mode, query, False))
    sudoku["split_phases"](phases, ROOT, mode)


def check(binary, executable, directory, backend, certs, trust, tcp_port, udp_ports):
    ctl, mixed = free_ports(2)
    ca, cert, key = certs
    with ExitStack() as stack:
        ignored = stack.enter_context(socket.socket())
        ignored.bind((LOOPBACK, 0))
        tls_port, event_path = stack.enter_context(relay(executable, directory, backend, cert, key))
        authority = f"{HOST}:{tls_port}"
        fallback = directory / "fallback"
        env = {
            "DISABLE_SYSTEM_CA": str(trust == "configured").lower(),
            "DISABLE_EMBED_CA": "true", "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
            "NO_PROXY": f"{HOST},{LOOPBACK}", "no_proxy": f"{HOST},{LOOPBACK}",
        }
        proxies = [
            {"name": mode, "type": "sudoku", "server": LOOPBACK, "port": ignored.getsockname()[1],
             "key": sudoku["MASTER_KEY"], "httpmask": {"mode": mode, "multiplex": "off",
                                                      "tls": True, "host": authority, "path-root": ROOT}}
            for mode in MODES
        ]
        client = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
            "proxies": proxies, "hosts": {"udp-target.test": LOOPBACK},
            "proxy-groups": [{"name": "Choose", "type": "select", "proxies": list(MODES)}],
            "rules": ["MATCH,Choose"],
        }
        if trust == "configured":
            # The pinned daemon accepts the historical spelling.
            client["tls"] = {"custom-certifactes": [ca.read_text()]}
        else:
            env["SSL_CERT_FILE"] = str(ca)
        stack.enter_context(daemon(binary, json.dumps(client), ctl, mixed, env=env))
        for mode in MODES:
            assert request(ctl, "PUT", "/proxies/Choose", {"name": mode})[0] == 204
            sudoku["connect_tcp"](mixed, tcp_port)
            sudoku["check_udp_path"](mixed, ctl, udp_ports, mode)
            observations(event_path, authority, mode)
            assert not fallback.exists() or not fallback.read_bytes(), fallback
            print(f"{binary}: Sudoku {mode} TCP/UDP over HTTP/2 with {trust} CA and Host/port/SNI passed",
                  flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()

    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-sudoku-split-h2-")))
        executable = directory / "relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/sudoku-split-tls-relay.go"],
                       cwd=REFERENCE, check=True, timeout=60)
        certs = certificates(directory)
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), sudoku["tcp"]["Echo"],
        )))
        udp_ports = [stack.enter_context(serving(sudoku["UdpEndpoint"]((LOOPBACK, 0), sudoku["udp"]["Echo"])))
                     for _ in range(2)]
        ctl, mixed, backend = free_ports(3)
        server = json.dumps({
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
            "proxies": [{"name": "Relay", "type": "direct"}], "rules": ["IN-TYPE,INNER,Relay", "MATCH,REJECT"],
            "listeners": [{"name": "split-h2", "type": "sudoku", "listen": LOOPBACK, "port": backend,
                           "key": sudoku["PUBLIC_KEY"], "proxy": "Relay",
                           "httpmask": {"mode": "auto", "path-root": ROOT}}],
        })
        original = str(Path(args.original).resolve())
        stack.enter_context(daemon(original, server, ctl, mixed))
        sudoku["wait_for_listener"](backend)
        builds = [original] if args.reference_only else [original, args.build, args.front_door]
        for index, binary in enumerate(filter(None, builds)):
            for trust in ("system", "configured"):
                case = directory / f"{index}-{trust}"
                case.mkdir()
                check(str(Path(binary).resolve()), executable, case, backend, certs, trust, tcp_port, udp_ports)


if __name__ == "__main__":
    main()
