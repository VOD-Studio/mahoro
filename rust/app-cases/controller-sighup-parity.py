#!/usr/bin/env python3
"""Verify controller listener and router replacement on SIGHUP."""

import argparse
import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import ssl
import subprocess
import tempfile
import time
from unittest.mock import patch


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
restart = runpy.run_path(str(Path(__file__).with_name("controller-restart-parity.py")))
LOOPBACK = controller["LOOPBACK"]
OLD = "Bearer old-token"
NEW = "Bearer new-token"
ORIGIN = "https://new-panel.example"


@contextlib.contextmanager
def daemon(binary, home, args):
    log_path = home / "process.log"
    with log_path.open("w") as log, subprocess.Popen(
        [binary, "-d", str(home), *args],
        stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "TZ": "UTC"},
    ) as process:
        try:
            yield process, log_path
        except Exception:
            print(f"Process log for {binary}\n{log_path.read_text()}")
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def await_result(check, *, attempts=200):
    for _ in range(attempts):
        try:
            if check():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.025)
    raise AssertionError("timed out waiting for controller")


def request(connection, path="/configs", *, token=None, method="GET", body=None, origin=ORIGIN):
    headers = {"Origin": origin}
    if token:
        headers["Authorization"] = token
    connection.request(method, path, body, headers)
    response = connection.getresponse()
    return response.status, response.getheader("Access-Control-Allow-Origin"), response.read()


def tcp(port):
    return http.client.HTTPConnection(LOOPBACK, port, timeout=2)


def check_mode(connection, mode, token=None):
    with contextlib.closing(connection):
        status, _, body = request(connection, token=token)
    return status == 200 and json.loads(body)["mode"] == mode


def verify(binary, certificate, key, home):
    tcp_port, tls_port, new_tcp, new_tls = controller["free_ports"](4)
    context = ssl.create_default_context(cafile=certificate)
    local = restart["LocalConnection"]
    config_path = home / "config.yaml"
    (home / "controller.pem").write_bytes(certificate.read_bytes())
    (home / "controller-key.pem").write_bytes(key.read_bytes())
    (home / "panel").mkdir()
    (home / "panel" / "marker.txt").write_text("sighup panel")

    initial = f"""mode: rule
log-level: info
find-process-mode: off
external-controller: {LOOPBACK}:{tcp_port}
external-controller-tls: {LOOPBACK}:{tls_port}
external-controller-unix: old.sock
external-ui: panel
external-doh-server: /old-dns
secret: old-token
external-controller-cors:
  allow-origins: [https://old-panel.example]
tls:
  certificate: controller.pem
  private-key: controller-key.pem
"""
    updated = (initial.replace("mode: rule", "mode: global")
               .replace(f"external-controller: {LOOPBACK}:{tcp_port}",
                        f"external-controller: {LOOPBACK}:{new_tcp}")
               .replace(f"external-controller-tls: {LOOPBACK}:{tls_port}",
                        f"external-controller-tls: {LOOPBACK}:{new_tls}")
               .replace("old.sock", "nested/new.sock")
               .replace("old-token", "new-token")
               .replace("old-panel", "new-panel")
               .replace("/old-dns", "/new-dns")
               .replace("external-ui: panel\n", ""))
    config_path.write_text(initial)
    with daemon(binary, home, ["-f", str(config_path)]) as (process, log):
        await_result(lambda: check_mode(tcp(tcp_port), "rule", OLD))
        await_result(lambda: check_mode(local(home / "old.sock"), "rule"))
        await_result(lambda: check_mode(
            http.client.HTTPSConnection(LOOPBACK, tls_port, timeout=2, context=context), "rule", OLD))
        with contextlib.closing(tcp(tcp_port)) as connection:
            payload = json.dumps({"payload": updated.replace("mode: global", "mode: direct")})
            assert request(connection, "/configs?force=true", token=OLD, method="PUT", body=payload)[0] == 204
            assert request(connection, token=NEW)[0] == 401
            assert json.loads(request(connection, token=OLD)[2])["mode"] == "direct"
            assert request(connection, "/old-dns")[0] != 404
            assert request(connection, "/new-dns")[0] == 404

            config_path.write_text("mode: [")
            process.send_signal(signal.SIGHUP)
            await_result(lambda: "Parse config error:" in log.read_text())
            assert json.loads(request(connection, token=OLD)[2])["mode"] == "direct"

            with controller["websocket"](tcp_port, "/traffic", auth=OLD) as receive:
                assert {"up", "down"} <= receive().keys()
                config_path.write_text(updated)
                process.send_signal(signal.SIGHUP)
                await_result(lambda: check_mode(tcp(new_tcp), "global", NEW))
                await_result(lambda: check_mode(local(home / "nested/new.sock"), "global"))
                assert connection.sock.recv(1) == b"", "previous HTTP keep-alive survived reload"
                assert {"up", "down"} <= receive().keys()

        assert not (home / "old.sock").exists()
        for port in (tcp_port, tls_port):
            with socket.socket() as retired:
                assert retired.connect_ex((LOOPBACK, port)) != 0, port
        with contextlib.closing(tcp(new_tcp)) as connection:
            assert request(connection, token=OLD)[:2] == (401, ORIGIN)
            assert request(connection, token=NEW)[:2] == (200, ORIGIN)
            assert request(connection, "/old-dns")[0] == 404
            assert request(connection, "/new-dns") == (500, ORIGIN, b"DNS section is disabled")
            assert request(connection, "/ui/marker.txt")[2] == b"sighup panel"
        await_result(lambda: check_mode(
            http.client.HTTPSConnection(LOOPBACK, new_tls, timeout=2, context=context), "global", NEW))

        with socket.socket() as occupied:
            occupied.bind((LOOPBACK, 0))
            occupied.listen()
            blocked_port = occupied.getsockname()[1]
            partial = f"""mode: direct
external-controller: {LOOPBACK}:{blocked_port}
external-controller-unix: nested/new.sock
"""
            config_path.write_text(partial)
            process.send_signal(signal.SIGHUP)
            await_result(lambda: check_mode(local(home / "nested/new.sock"), "direct"))
            await_result(lambda: "External controller listen error:" in log.read_text())
            for port in (new_tcp, new_tls):
                with socket.socket() as retired:
                    assert retired.connect_ex((LOOPBACK, port)) != 0, port
            assert process.poll() is None

        config_path.write_text(f"mode: rule\nexternal-controller: {LOOPBACK}:{blocked_port}\n")
        process.send_signal(signal.SIGHUP)
        await_result(lambda: check_mode(tcp(blocked_port), "rule"))
        assert not (home / "nested/new.sock").exists()


def verify_overrides(binary, certificate, key, home):
    configured, override, secure = controller["free_ports"](3)
    context = ssl.create_default_context(cafile=certificate)
    local = restart["LocalConnection"]
    override_ui = home / "override-ui"
    override_ui.mkdir()
    (override_ui / "marker.txt").write_text("override panel")
    (home / "controller.pem").write_bytes(certificate.read_bytes())
    (home / "controller-key.pem").write_bytes(key.read_bytes())
    config = f"""external-controller: {LOOPBACK}:{configured}
external-controller-unix: ignored.sock
external-ui: ignored
secret: ignored
mode: global
tls:
  certificate: controller.pem
  private-key: controller-key.pem
"""
    encoded = base64.b64encode(config.encode()).decode()
    args = [
        "-config", encoded, "-ext-ctl", f"{LOOPBACK}:{override}", "-secret", "old-token",
        "-ext-ctl-tls", f"{LOOPBACK}:{secure}", "-ext-ctl-unix", "override.sock",
        "-ext-ui", "override-ui",
    ]

    def check_overrides():
        await_result(lambda: check_mode(tcp(override), "global", OLD))
        await_result(lambda: check_mode(local(home / "override.sock"), "global"))
        await_result(lambda: check_mode(
            http.client.HTTPSConnection(LOOPBACK, secure, timeout=2, context=context), "global", OLD))
        assert not (home / "ignored.sock").exists()
        with socket.socket() as unused:
            assert unused.connect_ex((LOOPBACK, configured)) != 0
        with contextlib.closing(tcp(override)) as connection:
            assert request(connection, token="Bearer ignored")[0] == 401
            assert request(connection, "/ui/marker.txt")[2] == b"override panel"

    with daemon(binary, home, args) as (process, _):
        check_overrides()
        # The reference starts accepting before it registers its signal handlers.
        time.sleep(0.1)
        with contextlib.closing(tcp(override)) as connection:
            assert request(connection, token=OLD, method="PATCH", body='{"mode":"rule"}')[0] == 204
            assert json.loads(request(connection, token=OLD)[2])["mode"] == "rule"
            process.send_signal(signal.SIGHUP)
            assert connection.sock.recv(1) == b""
        check_overrides()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with restart["loopback_certificate"]() as (certificate, key):
        for binary in filter(None, (args.original, args.build, args.front_door)):
            binary = str(Path(binary).resolve())
            front_door = args.front_door and binary == str(Path(args.front_door).resolve())
            with tempfile.TemporaryDirectory(prefix="mahoro-sighup-") as directory:
                home = Path(directory)
                for name, run in (("reload", verify), ("override", verify_overrides)):
                    case = home / name
                    case.mkdir()
                    fallback = case / "fallback.log"
                    with patch.dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=str(fallback)):
                        run(binary, certificate, key, case)
                    if front_door:
                        assert fallback.read_bytes() == b""
            print(f"{binary}: controller SIGHUP replacement, partial bind failure and CLI overrides passed")


if __name__ == "__main__":
    main()
