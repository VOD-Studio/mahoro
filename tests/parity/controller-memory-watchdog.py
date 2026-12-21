#!/usr/bin/env python3
"""Mahoro-only live watchdog: sample real RSS and keep one TCP relay across reloads."""

import argparse
import runpy
import socket
import time
from pathlib import Path


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
ENDPOINT = "/mahoro/memory-watchdog"
request = controller["request"]
read_exact = controller["read_exact"]


def critical(port):
    deadline = time.monotonic() + 3
    while True:
        status, _, snapshot = request(port, "GET", ENDPOINT)
        assert status == 200, (status, snapshot)
        if snapshot["level"] == "critical":
            assert snapshot["sample"]["rss_bytes"] > 0, snapshot
            return snapshot
        assert time.monotonic() < deadline, snapshot
        time.sleep(0.025)


def exercise(binary):
    port, mixed = controller["free_ports"](2)
    base = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\n"

    def reload_config(extra):
        return request(port, "PUT", "/configs?force=true", {"payload": base + extra})[0]

    with controller["daemon"](str(binary.resolve()), base, port, mixed), socket.socket() as backend:
        backend.bind((controller["LOOPBACK"], 0))
        backend.listen()
        backend.settimeout(5)
        with controller["proxy_client"](mixed, backend.getsockname()[1], "socks5") as client:
            client.sendall(b"ready")
            upstream, _ = backend.accept()
            with upstream:
                upstream.settimeout(5)
                assert read_exact(upstream, 5) == b"ready"

                def transfer(phase):
                    data = phase.encode() * 1024
                    client.sendall(data)
                    assert read_exact(upstream, len(data)) == data
                    upstream.sendall(data)
                    assert read_exact(client, len(data)) == data
                    status, _, snapshot = request(port, "GET", "/connections")
                    assert status == 200 and len(snapshot["connections"]) == 1, snapshot
                    # /connections only carries the last /memory stream reading.
                    # The first frame may be zero or stale for Mihomo compatibility.
                    with controller["websocket"](port, f"/memory?{controller['TOKEN_QUERY']}") as receive:
                        receive()
                        rss = receive()["inuse"]
                    assert rss > 0
                    print(f"{phase}: rss={rss} bytes, relayed={len(data)} bytes each way")

                assert request(port, "GET", ENDPOINT)[0] == 404
                transfer("disabled")
                enabled = "memory-watchdog:\n  enable: true\n  budget-bytes: 1\n  sample-interval-ms: 250\n"
                assert reload_config(enabled + "  report-only: true\n") == 204
                assert request(port, "GET", ENDPOINT, auth=None)[0] == 401
                report = critical(port)
                assert report["report_only"] and report["background_job_limit"] is None, report
                assert not any(report["reclaimed"].values()), report
                transfer("report")
                assert reload_config(enabled) == 204
                active = critical(port)
                assert not active["report_only"] and active["background_job_limit"] == 1, active
                assert active["idle_buffer_max_bytes"] == 0, active
                assert active["dns_max_entries"] < report["dns_max_entries"], active
                assert reload_config(enabled + "  critical-jobs: 0\n") >= 400
                assert critical(port)["transitions"] == active["transitions"]
                transfer("critical")
                assert reload_config("") == 204
                assert request(port, "GET", ENDPOINT)[0] == 404
                transfer("restored")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path("target/debug/mahoro"))
    exercise(parser.parse_args().build)
