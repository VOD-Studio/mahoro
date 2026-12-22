#!/usr/bin/env python3
"""Benchmark Mahoro and Mihomo against a frozen release or other proxy kernels on Linux."""
import argparse
from contextlib import closing, nullcontext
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
report = runpy.run_path(str(CASES / "benchmark-report.py"))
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


def cpu_ms(proc):
    fields = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return sum(map(int, fields[11:13])) * 1000 / os.sysconf("SC_CLK_TCK")


def workload(load, kind, port, workers, count, quick):
    result = subprocess.run([load, "-kind", kind, "-port", str(port), "-workers", str(workers),
                             "-n", str(max(1, count // 8) if quick else count)],
                            capture_output=True, text=True, timeout=45)
    if result.returncode:
        raise RuntimeError(f"{kind} x {workers}: {result.stderr}")
    values = json.loads(result.stdout)
    expected = {"MiB_s"} if kind in ("upload", "download") else {"qps", "p50_us", "p99_us"}
    if values.keys() != expected:
        raise ValueError(f"{kind}: unexpected measurements {values}")
    return values


def soak(cycles, reload_config, proc, burst, row):
    samples = row["soak"] = []
    for _ in range(cycles):
        reload_config()
        sample = burst()
        memory(proc, "post", sample)
        samples.append(sample)
    row["metrics"]["soak_burst_qps"] = statistics.median(s["qps"] for s in samples)
    for key in ("rss_kib", "private_dirty_kib"):
        field = f"post_{key}"
        row["metrics"][f"soak_growth_{key}"] = max(0, samples[-1][field] - samples[0][field])


def measure(binary, nodes, upstream, load, args, row):
    quick, metrics = args.quick, row["metrics"]
    ctl, mixed, dns = free_ports(3)
    config = {"mode": "rule", "log-level": "silent", "mixed-port": mixed, "ipv6": True,
              "proxies": nodes, "proxy-groups": [{"name": "Route", "type": "select",
              "proxies": ["DIRECT", *(n["name"] for n in nodes)]}], "rules": RULES,
              "hosts": {"echo.bench.test": IP, "hosts.bench.test": "198.51.100.1"},
              "dns": {"enable": True, "listen": f"{IP}:{dns}", "use-hosts": True,
                      "enhanced-mode": "redir-host", "nameserver": [f"{IP}:{upstream}"]}}
    metrics["size_bytes"] = binary.stat().st_size
    kernel = row["name"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "config.yaml")
        path.write_text(json.dumps(config))
        metrics.update(bench["bench_cli"](binary, path, Path(tmp), runs=1 if quick else 5, kernel=kernel))
    with bench["client_daemon"](proxy["controller"], binary, config, ctl, mixed, kernel=kernel) as (home, proc):
        memory(proc, "start", metrics)

        def reload_config():
            put(ctl, "/configs", {"path": str(home / "config.yaml")})

        reloads = []
        for _ in range(2 if quick else 5):
            start = time.perf_counter()
            reload_config()
            reloads.append(1000 * (time.perf_counter() - start))
        metrics["reload_ms"] = statistics.median(reloads)
        memory(proc, "reload", metrics)

        def run(kind, port, workers, n, label=None):
            name = label or kind
            for key, value in workload(load, kind, port, workers, n, quick).items():
                metrics[f"{name}_{key}"] = value

        start = cpu_ms(proc)
        for kind in ("ip", "domain"):
            run(kind, mixed, 1, 400)
        run("ip", mixed, 32, 32, "burst")
        metrics["connect_cpu_ms"] = cpu_ms(proc) - start
        start = cpu_ms(proc)
        for kind in ("hosts", "cache", "upstream"):
            run(kind, dns, 16, 250)
        metrics["dns_cpu_ms"] = cpu_ms(proc) - start
        run("udp", mixed, 16, 250)
        for route in config["proxy-groups"][0]["proxies"]:
            put(ctl, "/proxies/Route", {"name": route})
            status, _, selected = request(ctl, "GET", "/proxies/Route")
            if status != 200 or selected["now"] != route:
                raise RuntimeError(f"{route} not selected: {selected}")
            start = cpu_ms(proc)
            if route == "Impaired":
                for direction in ("upload", "download"):
                    run(direction, mixed, 1, 4, f"{route}_1_{direction}")
            else:
                for workers in (1, 64 if route == "DIRECT" else 16):
                    for direction in ("upload", "download"):
                        mib = 64 if workers == 1 else 16
                        if route in ("Hysteria2", "TUIC"):
                            mib //= 4
                        run(direction, mixed, workers, mib, f"{route}_{workers}_{direction}")
            metrics[f"{route}_cpu_ms"] = cpu_ms(proc) - start
        memory(proc, "loaded", metrics)
        status = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
        metrics["peak_rss_kib"] = next(int(s.split()[1]) for s in status if s.startswith("VmHWM:"))
        metrics["cpu_ms"] = cpu_ms(proc)
        if args.soak_cycles:
            put(ctl, "/proxies/Route", {"name": "DIRECT"})
            soak(args.soak_cycles, reload_config, proc, lambda: workload(load, "ip", mixed, 32, 32, quick), row)


def relay_config(ports):
    nodes, listeners = proxy["relay_config"](ports[:4])
    nodes[2]["cipher"] = "aes-128-gcm"
    nodes[-1] = {"type": "vless", "name": "VLESS", "port": ports[3], "uuid": proxy["UUID"]}
    listeners[-1] = {"type": "vless", "name": "VLESS", "port": ports[3], "allow-insecure": True,
                     "users": [{"username": "bench", "uuid": proxy["UUID"]}]}
    for name, port in zip(("TUIC", "Hysteria2"), ports[4:], strict=True):
        common = {"name": name, "type": name.lower(), "port": port}
        user = proxy["UUID"] if name == "TUIC" else "bench"
        nodes.append({**common, "password": "bench", "sni": "example.org", "skip-cert-verify": True})
        if name == "TUIC":
            nodes[-1]["uuid"] = user
        listeners.append({**common, "certificate": "cert.pem", "private-key": "key.pem",
                          "users": {user: "bench"}})
    # Mihomo's loop detector keys active sockets by address and port, not full tuples.
    for node, listener in zip(nodes, listeners, strict=True):
        node["server"] = listener["listen"] = "::1"
    return nodes, listeners


def publish(path, body):
    path.write_text(json.dumps(body, indent=2, allow_nan=False) + "\n")


def run_rounds(args, binaries, rows):
    order = list(binaries)
    impaired = runpy.run_path(str(CASES / "benchmark-impaired.py"))["relay"] if args.impaired else None
    extras = {key: runpy.run_path(str(CASES / f"benchmark-{key}.py"))["measure"]
              for key in ("mitm", "tun") if getattr(args, key)}
    with (tempfile.TemporaryDirectory() as tmp, closing(bench["FastDnsResponder"]().start()) as upstream,
          proxy["loopback_certificate"]("example.org") as (cert, key)):
        load = Path(tmp, "load")
        subprocess.run(["go", "build", "-o", load, CASES.parent / "fixtures/loopback-load/main.go"], check=True)
        ctl, mixed, *ports = free_ports(8)
        nodes, listeners = relay_config(ports)
        if "meow" in binaries:
            # meow-rs has no TUIC outbound. Keep the workload identical for
            # every client, including validation, reload and cumulative CPU.
            nodes = [n for n in nodes if n["name"] != "TUIC"]
            listeners = [l for l in listeners if l["name"] != "TUIC"]
        relay = {"mixed-port": mixed, "mode": "direct", "log-level": "silent", "listeners": listeners}
        files = {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}
        with daemon(binaries["mihomo"], json.dumps(relay), ctl, mixed, files):
            for i in range(args.rounds):
                for name in order:
                    row = {"round": i, "name": name, "metrics": {}, "failures": {}}
                    rows.append(row)
                    stage = "loopback"
                    try:
                        with impaired(ports[-1]) if impaired else nullcontext() as port:
                            routes = nodes
                            if port:
                                routes = [*nodes, {**nodes[-1], "name": "Impaired", "port": port}]
                            measure(binaries[name], routes, upstream.port, load, args, row)
                        for stage, extra in extras.items():
                            if stage != "mitm" or name != "mihomo":
                                row["metrics"].update(extra(binaries[name], args.quick))
                    except (AssertionError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                        row["failures"][stage] = repr(exc)
                    publish(args.json_out, rows)
                    print(f"{i + 1}: {name}, failures: {row['failures']}", flush=True)
                order = order[1:] + order[:1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default="reference/mihomo/bin/mihomo")
    comparison = parser.add_mutually_exclusive_group(required=True)
    comparison.add_argument("--baseline", type=Path, help="frozen Mahoro for the regression gate")
    comparison.add_argument("--concord", type=Path, help="Concord desktop for a three-kernel comparison (no gate)")
    parser.add_argument("--meow", type=Path, help="include meow-rs with --concord (omit TUIC on all four)")
    parser.add_argument("--meow-rev", default="", help="revision label for meow-rs")
    parser.add_argument("--build", type=Path, default="target/release/mahoro")
    parser.add_argument("--rounds", type=int, help="rotating rounds (6 by default, 8 with --meow, 1 for --quick)")
    parser.add_argument("--quick", action="store_true", help="smoke test only, no regression decisions")
    parser.add_argument("--report-only", action="store_true", help="report but do not block on regressions")
    parser.add_argument("--limit", action="append", default=[], metavar="GROUP=PERCENT",
                        help=f"override a tolerance; repeatable. Defaults: {report['LIMITS']}")
    parser.add_argument("--mitm", action="store_true", help="Mahoro-only HTTPS interception")
    parser.add_argument("--tun", action="store_true", help="isolated Linux TUN TCP echo")
    parser.add_argument("--impaired", action="store_true", help="Hysteria2 with 20 ms RTT and 1%% loss")
    parser.add_argument("--soak-cycles", type=int, default=0, help="extra reload + connection bursts per daemon")
    parser.add_argument("--baseline-rev", default="", help="revision label for the frozen release")
    parser.add_argument("--concord-rev", default="", help="revision label for Concord")
    parser.add_argument("--build-rev", default="", help="revision label for the candidate")
    parser.add_argument("--json-out", type=Path, required=True, help="raw rows; also writes .summary.json")
    args = parser.parse_args()
    if args.concord and (args.mitm or args.tun or args.limit or args.baseline_rev):
        parser.error("--mitm, --tun, --limit and --baseline-rev require --baseline")
    if args.concord_rev and not args.concord:
        parser.error("--concord-rev requires --concord")
    if args.meow and not args.concord:
        parser.error("--meow requires --concord")
    if args.meow_rev and not args.meow:
        parser.error("--meow-rev requires --meow")
    if args.rounds is None:
        args.rounds = 1 if args.quick else (8 if args.meow else 6)
    if not __debug__:
        parser.error("run without -O so workload integrity checks are active")
    if args.rounds < 1 or args.soak_cycles < 0 or args.soak_cycles == 1:
        parser.error("need positive rounds and either zero or at least two soak cycles")
    try:
        limits = report["parse_limits"](args.limit)
    except ValueError as exc:
        parser.error(str(exc))
    if args.concord:
        binaries = {"mahoro": args.build.resolve(), "mihomo": args.original.resolve(),
                    "concord": args.concord.resolve()}
        if args.meow:
            binaries["meow"] = args.meow.resolve()
    else:
        binaries = {"baseline": args.baseline.resolve(), "build": args.build.resolve(),
                    "mihomo": args.original.resolve()}
    # A fresh linker output can account its executable mappings as Private_Dirty
    # until writeback. Put every binary on the same footing before launch.
    for binary in binaries.values():
        with binary.open("rb") as executable:
            os.fsync(executable.fileno())
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    summary_path = args.json_out.with_suffix(".summary.json")
    summary = report["metadata"](binaries, args, limits)
    summary["workloads"] = {k: getattr(args, k) for k in ("mitm", "tun", "impaired", "soak_cycles")}
    if args.meow:
        summary["meow_rev"] = args.meow_rev
        summary["workloads"]["excluded"] = ["TUIC"]
    summary["cpu_affinity"] = sorted(os.sched_getaffinity(0))
    publish(summary_path, summary)
    rows = []
    run_rounds(args, binaries, rows)
    try:
        metrics = report["score"](rows, args.rounds, limits, quick=args.quick,
                                  kernels=bool(args.concord), meow=bool(args.meow))
    except ValueError as exc:
        raise SystemExit(f"{exc}; no score, see {args.json_out}") from exc
    regressions = [key for key, result in metrics.items() if result.get("regression")]
    status = "compared" if args.concord else "regressed" if regressions else "passed"
    if args.quick:
        status = "smoke"
    summary.update(metrics=metrics, status=status, report_only=bool(args.concord or args.report_only))
    publish(summary_path, summary)
    print("metric", *binaries, *([] if args.concord else ["change_pct", "breaches"]), sep=",")
    for key, result in metrics.items():
        values = [report["display"](result.get(k)) for k in binaries]
        if not args.concord:
            values.extend([report["display"](result["change_pct"]), f"{result['breaches']}/{args.rounds}"])
        print(key, *values, sep=",")
    print(f"{status}: {summary_path}")
    if regressions:
        message = f"performance regressions: {', '.join(regressions)}"
        if not args.report_only:
            raise SystemExit(message)
        print(message)


if __name__ == "__main__":
    main()
