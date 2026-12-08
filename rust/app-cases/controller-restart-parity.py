#!/usr/bin/env python3
"""Verify controller restart against local daemon processes."""

import argparse
import http.client
import json
from pathlib import Path
import runpy
import shlex
import socket
import ssl
import tempfile
import time


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
loopback_certificate = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))["loopback_certificate"]
LOOPBACK = controller["LOOPBACK"]
BEARER = controller["BEARER"]
request = controller["request"]


def await_restart(port, log, count, mode):
    for _ in range(200):
        entries = log.read_text().splitlines() if log.exists() else []
        if len(entries) >= count:
            try:
                status, _, config = request(port, "GET", "/configs")
            except OSError:
                pass
            else:
                if status == 200 and config.get("mode") == mode:
                    return entries
        time.sleep(0.025)
    raise AssertionError(f"expected {count} starts with mode {mode}")


class LocalConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))


def restart(connection, path, *, bearer=False):
    try:
        headers = {"Authorization": BEARER} if bearer else {}
        connection.request("POST", path, headers=headers)
        response = connection.getresponse()
        assert response.status == 200, (path, response.status)
        assert response.getheader("Content-Type") == "application/json"
        assert json.loads(response.read()) == {"status": "ok"}
    finally:
        connection.close()


def verify(binary, certificate, key):
    port, mixed, tls_port = controller["free_ports"](3)
    config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
external-controller-tls: {LOOPBACK}:{tls_port}
external-controller-unix: controller.sock
tls:
  certificate: controller.pem
  private-key: controller-key.pem
"""
    fixtures = {"controller.pem": certificate.read_bytes(), "controller-key.pem": key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-restart-") as temp:
        home = Path(temp)
        start_log, stop_log = home / "start.log", home / "stop.log"
        env = {
            "CLASH_POST_UP": f"printf '%s\\n' \"$PPID\" >> {shlex.quote(str(start_log))}",
            "CLASH_POST_DOWN": f"printf 'stop\\n' >> {shlex.quote(str(stop_log))}",
        }
        with controller["daemon"](binary, config, port, mixed, fixtures, home=home, env=env):
            entries = await_restart(port, start_log, 1, "rule")
            assert len(entries) == 1 and entries[0].isdigit(), entries
            status, _, value = request(port, "POST", "/restart", auth=None)
            assert status == 401 and value == {"message": "Unauthorized"}, (status, value)
            assert request(port, "GET", "/restart")[0] == 405
            assert request(port, "POST", "/restart/unknown")[0] == 404

            config_file = home / "config.yaml"
            config_file.write_text(config.replace("mode: rule", "mode: global"))
            with controller["websocket"](port, "/traffic", auth=BEARER) as receive:
                assert {"up", "down"} <= receive().keys()
                restart(http.client.HTTPConnection(LOOPBACK, port, timeout=5), "/restart", bearer=True)
                assert await_restart(port, start_log, 2, "global") == entries * 2
            assert request(port, "GET", "/configs", auth=None)[0] == 401

            config_file.write_text(config.replace("mode: rule", "mode: direct"))
            context = ssl.create_default_context(cafile=certificate)
            tls = http.client.HTTPSConnection(LOOPBACK, tls_port, timeout=5, context=context)
            restart(tls, "/restart/", bearer=True)
            assert await_restart(port, start_log, 3, "direct") == entries * 3

            config_file.write_text(config)
            restart(LocalConnection(home / "controller.sock"), "/restart")
            assert await_restart(port, start_log, 4, "rule") == entries * 4
            assert not stop_log.exists()
            with socket.create_connection((LOOPBACK, mixed), timeout=5):
                pass
        assert stop_log.read_text() == "stop\n"
    print(f"{binary}: controller restart over TCP, TLS and Unix socket passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with loopback_certificate() as (certificate, key):
        for binary in (args.original, args.build):
            verify(binary, certificate, key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
