#!/usr/bin/env python3
"""Check that rotating a TLS key pair keeps the last valid controller identity."""

import argparse
import http.client
from pathlib import Path
import runpy
import ssl
import tempfile
import time


mtls = runpy.run_path(str(Path(__file__).with_name("controller-mtls-parity.py")))
controller = mtls["controller"]
provider = mtls["provider"]
LOOPBACK = controller["LOOPBACK"]
BEARER = controller["BEARER"]


def get(port, bundle, client, bearer=BEARER):
    context = ssl.create_default_context(cafile=bundle)
    if client:
        context.load_cert_chain(*client)
    connection = http.client.HTTPSConnection(LOOPBACK, port, timeout=2, context=context)
    try:
        connection.connect()
        peer = connection.sock.getpeercert(binary_form=True)
        connection.request("GET", "/configs", headers={"Authorization": bearer} if bearer else {})
        status = connection.getresponse().status
        return peer, status
    finally:
        connection.close()


def replace(path, contents):
    temporary = path.with_suffix(".next")
    temporary.write_bytes(contents)
    temporary.replace(path)


def await_certificate(port, bundle, client, expected):
    for _ in range(150):
        peer, status = get(port, bundle, client)
        assert status == 200, status
        if peer == expected:
            return
        time.sleep(0.02)
    raise AssertionError("the running controller did not pick up the replacement certificate")


def verify(binary, original, replacement, client_ca, client, bundle):
    port, mixed, tls_port = controller["free_ports"](3)
    config = f"""
mixed-port: {mixed}
log-level: warning
external-controller-tls: {LOOPBACK}:{tls_port}
tls:
  certificate: server.pem
  private-key: server.key
  client-auth-type: require-and-verify
  client-auth-cert: clients.pem
"""
    cert, key = original
    next_cert, next_key = replacement
    old_peer = ssl.PEM_cert_to_DER_cert(cert.read_text())
    new_peer = ssl.PEM_cert_to_DER_cert(next_cert.read_text())
    assert old_peer != new_peer
    fixtures = {
        "server.pem": cert.read_bytes(),
        "server.key": key.read_bytes(),
        "clients.pem": client_ca.read_bytes(),
    }
    with controller["daemon"](binary, config, port, mixed, fixtures) as home:
        assert get(tls_port, bundle, client) == (old_peer, 200)
        assert controller["request"](port, "PATCH", "/configs", {"mode": "global"})[0] == 204

        replace(home / "server.pem", next_cert.read_bytes())
        for _ in range(8):
            assert get(tls_port, bundle, client) == (old_peer, 200)
            time.sleep(0.025)

        replace(home / "server.key", next_key.read_bytes())
        await_certificate(tls_port, bundle, client, new_peer)
        assert get(tls_port, bundle, client, bearer=None) == (new_peer, 401)
        assert mtls["exchange"](tls_port, bundle, None, ssl.TLSVersion.TLSv1_3) is None

        replace(home / "server.key", b"incomplete key")
        for _ in range(8):
            assert get(tls_port, bundle, client) == (new_peer, 200)
            time.sleep(0.025)

        (home / "server.pem").write_bytes(cert.read_bytes())
        (home / "server.key").write_bytes(key.read_bytes())
        await_certificate(tls_port, bundle, client, old_peer)
        status, _, current = controller["request"](port, "GET", "/configs")
        assert status == 200 and current["mode"] == "global"
    print(f"{binary}: TLS identity rotation and invalid-pair rollback passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-cert-rotation-") as directory, \
         provider["loopback_certificate"]() as original, \
         provider["loopback_certificate"]() as replacement:
        home = Path(directory)
        client_ca, client, _ = mtls["credentials"](home)
        bundle = home / "trusted-servers.pem"
        bundle.write_bytes(original[0].read_bytes() + replacement[0].read_bytes())
        for binary in (args.original, args.build):
            verify(binary, original, replacement, client_ca, client, bundle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
