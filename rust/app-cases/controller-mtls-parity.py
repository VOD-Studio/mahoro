#!/usr/bin/env python3
"""Compare the controller's TLS client authentication on loopback."""

import argparse
import http.client
from pathlib import Path
import runpy
import ssl
import subprocess
import tempfile


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
provider = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
LOOPBACK = controller["LOOPBACK"]
BEARER = controller["BEARER"]


def openssl(*args):
    subprocess.run(["openssl", *args], capture_output=True, check=True)


def credentials(home):
    ca, ca_key = home / "ca.pem", home / "ca.key"
    client, client_key = home / "client.pem", home / "client.key"
    foreign, foreign_key = home / "foreign.pem", home / "foreign.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Controller Client CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", ca_key, "-out", ca)
    csr, extensions = home / "client.csr", home / "client.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Authorized Client",
            "-keyout", client_key, "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", "1",
            "-days", "1", "-extfile", extensions, "-out", client)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Foreign Client",
            "-addext", "extendedKeyUsage=clientAuth", "-keyout", foreign_key, "-out", foreign)
    return ca, (client, client_key), (foreign, foreign_key)


def exchange(port, cert, client, version, bearer=True, observed_requests=None):
    context = ssl.create_default_context(cafile=cert)
    context.minimum_version = context.maximum_version = version
    if observed_requests is not None:
        def record(_socket, direction, _version, _content, message, _data):
            if direction == "read" and message.name == "CERTIFICATE_REQUEST":
                observed_requests.append(message)
        context._msg_callback = record
    if client:
        context.load_cert_chain(*client)
    conn = http.client.HTTPSConnection(LOOPBACK, port, context=context, timeout=1.5)
    try:
        headers = {"Authorization": BEARER} if bearer else {}
        conn.request("GET", "/configs", headers=headers)
        response = conn.getresponse()
        response.read()
        return response.status
    except (ssl.SSLError, ConnectionError):
        return None
    finally:
        conn.close()


def verify(binary, cert, key, ca, authorized, foreign):
    cases = [
        ("no", "", (200, 200, 200)),
        ("request", "", (200, 200, 200)),
        ("require-any", "", (None, 200, 200)),
        ("require-any", "missing.pem", (None, 200, 200)),
        ("verify-if-given", "client-ca.pem", (200, 200, None)),
        ("require-and-verify", "inline", (None, 200, None)),
        ("", "client-ca.pem", (None, 200, None)),
        ("unknown-mode", "client-ca.pem", (None, 200, None)),
        ("verify-if-given", "invalid-ca.pem", (200, None, None)),
        ("require-and-verify", "missing.pem", (None, None, None)),
    ]
    fixtures = {
        "server.pem": cert.read_bytes(),
        "server.key": key.read_bytes(),
        "client-ca.pem": ca.read_bytes(),
        "invalid-ca.pem": b"not a CA certificate\n",
    }
    for mode, origins, expected in cases:
        port, mixed, tls_port = controller["free_ports"](3)
        config = f"""
mixed-port: {mixed}
log-level: warning
external-controller-tls: {LOOPBACK}:{tls_port}
tls:
  certificate: server.pem
  private-key: server.key
  client-auth-type: '{mode}'
"""
        if origins == "inline":
            config += "  client-auth-cert: |\n    # Controller CA bundle\n"
            config += "".join(f"    {line}\n" for line in ca.read_text().splitlines())
        elif origins:
            config += f"  client-auth-cert: {origins}\n"
        with controller["daemon"](binary, config, port, mixed, fixtures):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                requested = []
                actual = (
                    exchange(tls_port, cert, None, version, observed_requests=requested),
                    exchange(tls_port, cert, authorized, version),
                    exchange(tls_port, cert, foreign, version),
                )
                assert actual == expected, (binary, mode, origins, version.name, actual, expected)
                assert bool(requested) == (mode != "no" and any(status is not None for status in expected))
                if expected[1] == 200:
                    assert exchange(tls_port, cert, authorized, version, bearer=False) == 401
    print(f"{binary}: controller client certificate modes, TLS 1.2/1.3 and Bearer authentication passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-controller-mtls-") as directory, \
         provider["loopback_certificate"]() as (cert, key):
        ca, authorized, foreign = credentials(Path(directory))
        for binary in (args.original, args.build):
            verify(binary, cert, key, ca, authorized, foreign)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
