"""Measure fresh HTTPS CONNECT requests intercepted by Mahoro's MITM and Map Local."""
import http.client
import json
from pathlib import Path
import runpy
import ssl
import time

controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
HOST = "mitm.bench.test"
BODY = b"mahoro-map-local"


def measure(binary, quick):
    ctl, mixed = controller["free_ports"](2)
    loopback = controller["LOOPBACK"]
    config = {"mixed-port": mixed, "mode": "direct", "log-level": "silent",
              "hosts": {HOST: loopback}, "mitm": {"enable": True, "hostname": [HOST]},
              "map-local": [{"match": r"^https://mitm\.bench\.test(?::443)?/local$",
                             "body": BODY.decode()}]}
    with controller["daemon"](binary, json.dumps(config), ctl, mixed):
        status, _, ca = controller["request"](ctl, "GET", "/mitm/ca")
        if status != 200:
            raise RuntimeError(f"/mitm/ca: {status} {ca}")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=ca)
        context.set_alpn_protocols(["http/1.1"])

        def fetch():
            conn = http.client.HTTPSConnection(loopback, mixed, timeout=5, context=context)
            try:
                conn.set_tunnel(HOST, 443)
                conn.request("GET", "/local", headers={"Host": HOST, "Connection": "close"})
                with conn.getresponse() as response:
                    body = response.read()
                    if response.status != 200 or body != BODY:
                        raise RuntimeError(f"MITM Map Local: {response.status} {body!r}")
            finally:
                conn.close()

        fetch()  # Warm the leaf certificate cache before measuring fresh handshakes.
        count = 100 if quick else 1000
        samples = []
        start = time.perf_counter_ns()
        for _ in range(count):
            before = time.perf_counter_ns()
            fetch()
            samples.append(time.perf_counter_ns() - before)
        elapsed = time.perf_counter_ns() - start
    samples.sort()
    return {"mitm_qps": count * 1e9 / elapsed,
            "mitm_p50_us": samples[(count - 1) * 50 // 100] / 1000,
            "mitm_p99_us": samples[(count - 1) * 99 // 100] / 1000}
