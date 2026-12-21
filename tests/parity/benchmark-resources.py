#!/usr/bin/env python3
"""Linux loopback comparison. Require a frozen release and a feature-equivalent candidate."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import runpy
import statistics
import subprocess
import tempfile
import time

CASES = Path(__file__).resolve().parent
bench = runpy.run_path(str(CASES / "benchmark-vs-mihomo.py"))
proxy = runpy.run_path(str(CASES / "test-socket-workloads-parity.py"))
daemon, free_ports, request = (proxy[k] for k in ("daemon", "free_ports", "request"))
IP = "127.0.0.1"
RULES = ([f"DOMAIN-SUFFIX,service-{i}.example.test,REJECT" for i in range(5000)]
         + [f"DOMAIN,server-{i}.bench.test,REJECT" for i in range(3000)]
         + [f"IP-CIDR,10.{i // 256}.{i % 256}.0/24,REJECT,no-resolve" for i in range(2000)]
         + ["MATCH,Route"])


def memory(proc, stage, metrics):
    status = Path(f"/proc/{proc.pid}/smaps_rollup").read_text().splitlines()
    for line in status:
        name, *values = line.split()
        if name in ("Rss:", "Private_Dirty:"):
            metrics[f"{stage}_{name[:-1].lower()}_kib"] = int(values[0])


def put(ctl, path, body):
    status, _, result = request(ctl, "PUT", path, body)
    if status != 204:
        raise RuntimeError(f"{path}: {status} {result}")


def measure(binary, nodes, upstream, load, quick, metrics, failures):
    ctl, mixed, dns = free_ports(3)
    config = {"mode": "rule", "log-level": "silent", "mixed-port": mixed, "ipv6": True,
              "proxies": nodes, "proxy-groups": [{"name": "Route", "type": "select",
              "proxies": ["DIRECT", *(n["name"] for n in nodes)]}], "rules": RULES,
              "hosts": {"echo.bench.test": IP, "hosts.bench.test": "198.51.100.1"},
              "dns": {"enable": True, "listen": f"{IP}:{dns}", "use-hosts": True,
                      "enhanced-mode": "redir-host", "nameserver": [f"{IP}:{upstream}"]}}
    metrics["size_bytes"] = binary.stat().st_size
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "config.yaml")
        path.write_text(json.dumps(config))
        metrics.update(bench["bench_cli"](binary, path, Path(tmp), runs=1 if quick else 5))
    with daemon(binary, json.dumps(config), ctl, mixed, with_process=True) as (home, proc):
        memory(proc, "start", metrics)
        reloads = []
        for _ in range(2 if quick else 5):
            start = time.perf_counter()
            put(ctl, "/configs", {"path": str(home / "config.yaml")})
            reloads.append(1000 * (time.perf_counter() - start))
        metrics["reload_ms"] = statistics.median(reloads)
        memory(proc, "reload", metrics)

        def run(kind, port, workers, n, label=None):
            name = label or kind
            result = subprocess.run([load, "-kind", kind, "-port", str(port), "-workers", str(workers),
                                     "-n", str(max(1, n // 8) if quick else n)],
                                    capture_output=True, text=True, timeout=45)
            if result.returncode:
                failures[name] = result.stderr
                return
            for key, value in json.loads(result.stdout).items():
                metrics[f"{name}_{key}"] = value

        for kind in ("ip", "domain"):
            run(kind, mixed, 1, 400)
        for kind in ("hosts", "cache", "upstream"):
            run(kind, dns, 16, 250)
        run("udp", mixed, 16, 250)
        for route in config["proxy-groups"][0]["proxies"]:
            put(ctl, "/proxies/Route", {"name": route})
            for workers in (1, 64 if route == "DIRECT" else 16):
                for direction in ("upload", "download"):
                    run(direction, mixed, workers, 64 if workers == 1 else 16,
                        f"{route}_{workers}_{direction}")
        memory(proc, "loaded", metrics)
        status = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
        metrics["peak_rss_kib"] = next(int(s.split()[1]) for s in status if s.startswith("VmHWM:"))
        fields = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
        metrics["cpu_ms"] = sum(map(int, fields[11:13])) * 1000 / os.sysconf("SC_CLK_TCK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default="reference/mihomo/bin/mihomo")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--build", type=Path, default="target/release/mahoro")
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--quick", action="store_true", help="smoke test only, skip resource gates")
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("need at least one round")
    rows = []
    binaries = {"baseline": args.baseline, "build": args.build, "mihomo": args.original}
    # A fresh linker output can account its executable mappings as Private_Dirty
    # until writeback. Put all three on the same footing before the first launch.
    for binary in binaries.values():
        with binary.open("rb") as executable:
            os.fsync(executable.fileno())
    order = list(binaries)
    with (tempfile.TemporaryDirectory() as tmp, closing(bench["FastDnsResponder"]().start()) as upstream,
          proxy["loopback_certificate"]("example.org") as (cert, key)):
        load = Path(tmp, "load")
        subprocess.run(["go", "build", "-o", load, CASES.parent / "fixtures/loopback-load/main.go"], check=True)
        ctl, mixed, *ports = free_ports(6)
        nodes, listeners = proxy["relay_config"](ports)
        nodes[2]["cipher"] = "aes-128-gcm"
        nodes[-1] = {"type": "vless", "name": "VLESS", "server": IP, "port": ports[-1],
                     "uuid": proxy["UUID"]}
        listeners[-1] = {"type": "vless", "name": "VLESS", "listen": IP, "port": ports[-1],
                         "allow-insecure": True, "users": [{"username": "bench", "uuid": proxy["UUID"]}]}
        # The relay's loop detector keys active TCP sockets by address and port,
        # not the full TCP tuple. Keep its inbound (::1) and outbound (127.0.0.1)
        # endpoints disjoint even when the kernel reuses an ephemeral port.
        for node, listener in zip(nodes, listeners, strict=True):
            node["server"] = listener["listen"] = "::1"
        relay = {"mixed-port": mixed, "mode": "direct", "log-level": "silent", "listeners": listeners}
        files = {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}
        with daemon(args.original, json.dumps(relay), ctl, mixed, files):
            for i in range(args.rounds):
                for name in order:
                    row = {"round": i, "name": name, "metrics": {}, "failures": {}}
                    rows.append(row)
                    try:
                        measure(binaries[name], nodes, upstream.port, load, args.quick,
                                row["metrics"], row["failures"])
                    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                        row["failures"]["run"] = str(exc)
                    args.json_out.write_text(json.dumps(rows, indent=2) + "\n")
                    print(f"{i + 1}: {name}, failures: {list(row['failures'])}", flush=True)
                order = order[1:] + order[:1]
    if any(row["failures"] for row in rows):
        raise SystemExit(f"failed workloads; no score, see {args.json_out}")
    regressions = []
    print("metric,baseline,build,mihomo")
    for metric in rows[0]["metrics"]:
        values = [statistics.median(r["metrics"][metric] for r in rows if r["name"] == name)
                  for name in binaries]
        print(metric, *[round(v, 3) for v in values], sep=",")
        if metric.endswith(("_bytes", "_kib")) and values[1] > values[0]:
            regressions.append(metric)
    if regressions and not args.quick:
        raise SystemExit(f"resource growth: {regressions}")


if __name__ == "__main__":
    main()
