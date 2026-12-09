#!/usr/bin/env python3
"""Exercise ALPS over a real AWS-LC TLS 1.3 cover with both codepoints."""

import argparse
from contextlib import ExitStack
import hashlib
from pathlib import Path
import queue
import runpy
import socketserver
import ssl
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
wire = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
LOOPBACK, serving = wire["LOOPBACK"], wire["serving"]


class Cover(socketserver.BaseRequestHandler):
    def handle(self):
        fd = self.request.fileno()
        with subprocess.Popen(
            [self.server.peer, str(fd), self.server.cert, self.server.key, self.server.codepoint],
            pass_fds=(fd,), stdout=subprocess.PIPE, text=True,
        ) as process:
            self.server.results.put(process.stdout.readline().strip())
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def exercise(binary, original, peer, cert, key, tcp, udp, fingerprint, codepoint):
    results = queue.Queue()

    def cover(stack, executable, _profile):
        server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Cover)
        server.daemon_threads = True
        server.peer, server.cert, server.key = executable, cert, key
        server.codepoint, server.results = codepoint, results
        port = stack.enter_context(serving(server))
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        return f"{LOOPBACK}:{port}", pin

    hello = wire["exercise"](binary, original, peer, tcp, udp, "ca", fingerprint, cover_factory=cover)
    assert [results.get(timeout=5) for _ in range(2)] == ["ALPS negotiated"] * 2, binary
    return hello


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, help="compiled tlsmirror-alps-peer.c executable")
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original, peer = str(Path(args.original).resolve()), str(Path(args.peer).resolve())
    binaries = [str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary]

    with tempfile.TemporaryDirectory(prefix="mahoro-alps-cover-") as home, ExitStack() as stack:
        cert, key = Path(home, "cert.pem"), Path(home, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-keyout", key, "-out", cert], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["vmess"]["framing"]["TcpEcho"],
        )))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        for fingerprint, codepoint in (("chrome120", "old"), ("qq", "old"), ("chrome", "new")):
            expected = exercise(original, original, peer, cert, key, tcp, udp, fingerprint, codepoint)
            print(f"{original}: {fingerprint} TLSMirror TCP/UDP and {codepoint} ALPS passed", flush=True)
            for binary in binaries:
                actual = exercise(binary, original, peer, cert, key, tcp, udp, fingerprint, codepoint)
                assert actual == expected, (binary, fingerprint, actual, expected)
                print(f"{binary}: {fingerprint} TLSMirror TCP/UDP and {codepoint} ALPS passed", flush=True)


if __name__ == "__main__":
    main()
