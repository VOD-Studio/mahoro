#!/usr/bin/env python3
"""Compare the default TLS identity of the independent controller."""

import argparse
import contextlib
import http.client
from pathlib import Path
import runpy
import signal
import socket
import ssl
import subprocess
import tempfile
import time


sighup = runpy.run_path(str(Path(__file__).with_name("controller-sighup-parity.py")))
mtls = runpy.run_path(str(Path(__file__).with_name("controller-mtls-parity.py")))
LOOPBACK, BEARER = mtls["LOOPBACK"], mtls["BEARER"]


def exchange(port, client=None, *, version=ssl.TLSVersion.TLSv1_3, bearer=True):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    if client:
        context.load_cert_chain(*client)
    with contextlib.closing(
        http.client.HTTPSConnection(LOOPBACK, port, context=context, timeout=2)
    ) as connection:
        connection.connect()
        server_cert = connection.sock.getpeercert(binary_form=True)
        headers = {"Authorization": BEARER} if bearer else {}
        connection.request("GET", "/configs", headers=headers)
        response = connection.getresponse()
        response.read()
        return response.status, server_cert


def await_certificate(port, client=None, *, previous=None):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            status, certificate = exchange(port, client)
            if status == 200 and certificate != previous:
                return certificate
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    raise AssertionError("timed out waiting for generated certificate")


def verify_profile(certificate):
    result = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-text",
         "-serial", "-issuer", "-subject", "-startdate", "-enddate"],
        input=certificate,
        capture_output=True,
        check=True,
    ).stdout.decode()
    attributes = dict(line.split("=", 1) for line in result.splitlines() if "=" in line)
    assert attributes["serial"] == "01", result
    assert attributes["subject"] == attributes["issuer"] == "", result
    for field in ("Public-Key: (2048 bit)", "Exponent: 65537", "sha256WithRSAEncryption"):
        assert field in result, result
    assert "Subject Alternative Name" not in result, result
    before = ssl.cert_time_to_seconds(attributes["notBefore"])
    after = ssl.cert_time_to_seconds(attributes["notAfter"])
    year = 365 * 24 * 3600
    assert after - before == 2 * year, (before, after)
    assert abs(before + year - time.time()) < 60, (before, after)


def verify(binary, home, client_ca, authorized, foreign):
    tcp_port, tls_port = mtls["controller"]["free_ports"](2)
    config = f"""external-controller: {LOOPBACK}:{tcp_port}
external-controller-tls: {LOOPBACK}:{tls_port}
secret: {mtls["controller"]["SECRET"]}
"""
    config_path = home / "config.yaml"
    (home / "client-ca.pem").write_bytes(client_ca.read_bytes())
    config_path.write_text(config)
    with sighup["daemon"](binary, home, ["-f", str(config_path)]) as (process, log):
        initial = await_certificate(tls_port)
        verify_profile(initial)
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            assert exchange(tls_port, version=version) == (200, initial)
            assert exchange(tls_port, version=version, bearer=False) == (401, initial)

        config_path.write_text(config + "tls:\n  client-auth-cert: client-ca.pem\n")
        process.send_signal(signal.SIGHUP)
        current = await_certificate(tls_port, authorized, previous=initial)
        verify_profile(current)
        assert exchange(tls_port, authorized, bearer=False) == (401, current)
        for client in (None, foreign):
            try:
                exchange(tls_port, client)
            except (ssl.SSLError, ConnectionError, http.client.RemoteDisconnected):
                pass
            else:
                raise AssertionError("client certificate policy did not apply")

        # A partially configured identity must fail instead of generating another one.
        (home / "explicit.pem").write_text(ssl.DER_cert_to_PEM_cert(initial))
        config_path.write_text(config + "tls:\n  certificate: explicit.pem\n")
        process.send_signal(signal.SIGHUP)
        sighup["await_result"](lambda: "External controller tls listen error:" in log.read_text())
        with socket.socket() as client:
            assert client.connect_ex((LOOPBACK, tls_port)) != 0
        sighup["await_result"](lambda: sighup["check_mode"](sighup["tcp"](tcp_port), "rule", BEARER))
    print(f"{binary}: generated RSA certificate, SIGHUP replacement, mTLS and partial identity passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-default-cert-") as directory:
        root = Path(directory)
        client_ca, authorized, foreign = mtls["credentials"](root)
        for index, binary in enumerate((args.original, args.build)):
            home = root / str(index)
            home.mkdir()
            verify(binary, home, client_ca, authorized, foreign)


if __name__ == "__main__":
    main()
