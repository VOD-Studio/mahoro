#!/usr/bin/env python3
"""Compare FIFO delay histories through the controller and loopback HTTP probes."""

import argparse
from datetime import datetime
import http.server
from pathlib import Path
import runpy
import time
from urllib.parse import urlencode


cases = Path(__file__).resolve().parent
controller = runpy.run_path(str(cases / "controller-parity.py"))
compare = runpy.run_path(str(cases / "rule-provider-parity.py"))["compare"]
LOOPBACK = controller["LOOPBACK"]


class Target(controller["Target"]):
    def do_HEAD(self):
        time.sleep(0.015)
        super().do_HEAD()


def snapshot(port, urls):
    def delays(history):
        stamps = [datetime.fromisoformat(sample["time"]) for sample in history]
        assert sorted(stamps) == stamps
        return [sample["delay"] > 0 for sample in history]

    status, _, proxy = controller["request"](port, "GET", "/proxies/DIRECT")
    assert status == 200, proxy
    return {
        "alive": proxy["alive"],
        "history": delays(proxy["history"]),
        "urls": {
            name: (state["alive"], delays(state["history"]))
            for name, url in urls.items()
            if (state := proxy["extra"].get(url)) is not None
        },
    }


def exercise(binary):
    port, mixed = controller["free_ports"](2)
    config = f"mixed-port: {mixed}\nlog-level: silent\nrules: ['MATCH,DIRECT']\n"
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), Target)
    observations = {}
    with controller["serving"](server) as target:
        urls = {name: f"http://{LOOPBACK}:{target}/{name}" for name in ("one", "two")}
        with controller["daemon"](binary, config, port, mixed):
            def probe(name, accepted=True, timeout=1000):
                query = urlencode({
                    "url": urls[name], "timeout": timeout,
                    "expected": 204 if accepted else 418,
                })
                status, _, body = controller["request"](port, "GET", f"/proxies/DIRECT/delay?{query}")
                assert status == (200 if timeout else 504), (status, body)

            def record(name, alive, history, expected_urls):
                result = snapshot(port, urls)
                assert result == {"alive": alive, "history": history, "urls": expected_urls}, result
                observations[name] = result

            record("initial empty histories", True, [], {})
            probe("one")
            probe("two", accepted=False)
            record("one record per URL", True, [True, True], {
                "one": (True, [True]), "two": (False, [False]),
            })

            pattern = [False, True, True, False, False, True, True, True, False, False, True]
            for accepted in pattern:
                probe("one", accepted=accepted)
            record("proxy and URL retain their ten latest samples", True, [True] * 10, {
                "one": (True, pattern[-10:]), "two": (False, [False]),
            })

            probe("two", timeout=0)
            record("timeout is retained without changing the other URL", False, [True] * 9 + [False], {
                "one": (True, pattern[-10:]), "two": (False, [False, False]),
            })

            probe("two")
            record("successful retry restores liveness", True, [True] * 8 + [False, True], {
                "one": (True, pattern[-10:]), "two": (True, [False, False, True]),
            })
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    return bool(compare("FIFO", exercise(args.original), exercise(args.build), "Delay history"))


if __name__ == "__main__":
    raise SystemExit(main())
