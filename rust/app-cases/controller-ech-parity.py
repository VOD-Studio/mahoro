#!/usr/bin/env python3
"""Verify real encrypted ClientHello handshakes on the HTTPS controller."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import runpy
import ssl
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
mtls = runpy.run_path(str(Path(__file__).with_name("controller-mtls-parity.py")))
LOOPBACK, SECRET = controller["LOOPBACK"], controller["SECRET"]
INNER = "private.controller.test"
OUTER = "public.controller.test"


def ech_key(binary):
    output = subprocess.check_output([binary, "generate", "ech-keypair", OUTER], text=True)
    config, key = output.split("Key: ", 1)
    return config.removeprefix("Config: ").strip(), key.strip() + "\n"


def join_keys(*keys):
    raw = b"".join(base64.b64decode("".join(key.splitlines()[1:-1])) for key in keys)
    return "-----BEGIN ECH KEYS-----\n" + base64.encodebytes(raw).decode() + "-----END ECH KEYS-----\n"


def certificate(root, name):
    cert, key = root / f"{name}.pem", root / f"{name}.key"
    mtls["openssl"](
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", f"/CN={INNER}",
        "-addext", f"subjectAltName=DNS:{INNER},DNS:{OUTER}", "-keyout", key, "-out", cert,
    )
    return cert, key


def fingerprint(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()


def check(probe, port, roots, config="", *, bearer=True, client=None, h2=False):
    args = [probe, "-port", str(port), "-name", INNER, "-ca", roots]
    if config:
        args.extend(("-ech", config))
    if bearer:
        args.extend(("-bearer", SECRET))
    if client:
        args.extend(("-client", client[0], "-key", client[1]))
    if h2:
        args.append("-h2")
    return json.loads(subprocess.check_output(args, timeout=5))


def await_reply(action, expected):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        reply = action()
        if reply == expected:
            return
        time.sleep(0.05)
    raise AssertionError((reply, expected))


def install_atomically(path, contents):
    next_file = path.with_suffix(".next")
    next_file.write_bytes(contents)
    next_file.replace(path)


def verify(binary, probe, first, second, original_pem, new_pem, roots, ca, client, foreign, env):
    port, mixed, tls = controller["free_ports"](3)
    first_config, first_key = first
    second_config, second_key = second
    cert, key = original_pem
    before, after = fingerprint(cert), fingerprint(new_pem[0])
    base = f"""mixed-port: {mixed}
log-level: warning
external-controller-tls: {LOOPBACK}:{tls}
tls:
  certificate: server.pem
  private-key: server.key
"""
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    reject = {"rejected": True, "retry_bytes": 0}

    def success(cert_hash=before, *, ech=True, status=200, protocol="HTTP/1.1"):
        return {"status": status, "ech": ech, "protocol": protocol, "cert": cert_hash}

    def request(config="", **kwargs):
        return check(probe, tls, roots, config, **kwargs)

    inline = base + "  ech-key: |\n" + "".join(f"    {line}\n" for line in first_key.splitlines())
    with controller["daemon"](str(binary), inline, port, mixed, fixtures, env=env):
        await_reply(lambda: request(first_config), success())
        assert request(first_config, bearer=False) == success(status=401)
        assert request() == success(ech=False)
        assert request(first_config, h2=True) == success(protocol="HTTP/2.0")
        assert request(second_config) == reject

    # Reassign ports before startup while using the same published key bundle.
    port, mixed, tls = controller["free_ports"](3)
    base = f"""mixed-port: {mixed}
log-level: warning
external-controller-tls: {LOOPBACK}:{tls}
tls:
  certificate: server.pem
  private-key: server.key
  ech-key: ech.pem
"""
    fixtures["ech.pem"] = join_keys(first_key, second_key).encode()
    with controller["daemon"](str(binary), base, port, mixed, fixtures, env=env) as home:
        await_reply(lambda: request(first_config), success())
        assert request(second_config) == success()

        # A bad ECH file keeps the old keys while a valid certificate rotation still takes effect.
        install_atomically(home / "ech.pem", b"bad ECH keys")
        install_atomically(home / "server.pem", new_pem[0].read_bytes())
        install_atomically(home / "server.key", new_pem[1].read_bytes())
        await_reply(lambda: request(first_config), success(after))
        assert request(second_config) == success(after)

        # A certificate/key mismatch keeps the last working identity while ECH keys rotate.
        install_atomically(home / "server.key", key.read_bytes())
        install_atomically(home / "ech.pem", second_key.encode())
        await_reply(lambda: request(first_config), reject)
        assert request(second_config) == success(after)

    port, mixed, tls = controller["free_ports"](3)
    mutual = f"""mixed-port: {mixed}
log-level: warning
external-controller-tls: {LOOPBACK}:{tls}
tls:
  certificate: server.pem
  private-key: server.key
  ech-key: ech.pem
  client-auth-type: require-and-verify
  client-auth-cert: client-ca.pem
"""
    fixtures.update({"ech.pem": first_key.encode(), "client-ca.pem": ca.read_bytes()})
    with controller["daemon"](str(binary), mutual, port, mixed, fixtures, env=env):
        await_reply(lambda: request(first_config, client=client), success())
        assert request(first_config, client=client, bearer=False) == success(status=401)
        assert "tls_error" in request(first_config)
        assert "tls_error" in request(first_config, client=foreign)
        assert request(client=client) == success(ech=False)
    print(f"{binary}: ECH acceptance, rejection, rotation, ALPN, mTLS and Bearer passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-controller-ech-") as directory:
        root = Path(directory)
        probe = root / "ech-probe"
        subprocess.run(
            ["go", "build", "-o", probe, ROOT / "rust/app-cases/fixtures/controller-ech-probe.go"],
            check=True,
        )
        first, second = ech_key(args.original.resolve()), ech_key(args.build.resolve())
        original_pem, new_pem = certificate(root, "initial"), certificate(root, "rotated")
        roots = root / "roots.pem"
        roots.write_bytes(original_pem[0].read_bytes() + new_pem[0].read_bytes())
        ca, client, foreign = mtls["credentials"](root)
        binaries = [args.original, args.build]
        if args.front_door:
            binaries.append(args.front_door)
        for binary in binaries:
            fallback = root / "fallback.log"
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if binary == args.front_door else {}
            verify(
                binary.resolve(), probe, first, second,
                original_pem, new_pem, roots, ca, client, foreign, env,
            )
            if env:
                assert not fallback.read_bytes()


if __name__ == "__main__":
    main()
