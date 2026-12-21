#!/usr/bin/env python3
"""Pair frozen and candidate Mahoro releases on Linux/glibc; no external services.

Run with --baseline PATH --build PATH --baseline-rev REV --build-rev REV
--json-out target/bench/config-validation.json. Use separate target directories
and identical release profiles/features. --quick checks the harness only.

Wall clocks never include allocation interposition or stage instrumentation.
The -v workload is a startup control, not a quantity subtracted from -t. Stage
clocks and counts are independent extra -t runs on builds with stage support.
Daemon boot ends at a successful authenticated GET /configs. Reload includes
one PUT and its reply. RSS is KiB; allocations include successful reallocs.
activation_contrast is the mixed-minus-MATCH difference of success-minus-late
sniffer failure. It estimates rule-dependent work after validation, including
on old builds without stage support. It is not a direct measure of indexing.
"""
import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import runpy
import statistics
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
resources = runpy.run_path(str(CASES / "benchmark-resources.py"))
probe = runpy.run_path(str(CASES / "benchmark-allocations.py"))
diagnostics = runpy.run_path(str(CASES / "config-diagnostics-parity.py"))
controller = diagnostics["controller"]
request = controller["request"]
wait_for_provider = runpy.run_path(str(CASES / "rule-provider-parity.py"))["wait_for_provider"]
GEOSITE = runpy.run_path(str(CASES / "geosite-routing-parity.py"))["fixture"]()
INVALID = "proxy [Missing] not found"


def fixtures(quick):
    # The stride preserves the 5:3:2 mixture and the final MATCH,Route.
    rules = resources["RULES"][::100] if quick else resources["RULES"]
    nodes, _ = resources["relay_config"](range(16001, 16007))
    mixed = {"mode": "rule", "proxies": nodes, "proxy-groups": [
        {"name": "Route", "type": "select", "proxies": ["DIRECT", *(n["name"] for n in nodes)]}
    ], "rules": rules}
    geo = {"geox-url": {"geosite": "http://127.0.0.1:1/geosite.dat"}, "rule-providers": {
        "local": {"type": "file", "behavior": "domain", "path": "local.yaml"},
        "inline": {"type": "inline", "behavior": "classical", "payload": ["GEOSITE,cn@nested"]},
    }, "rules": ["GEOSITE,cn@fallback,REJECT", "RULE-SET,inline,REJECT",
                 "RULE-SET,local,REJECT", "MATCH,DIRECT"]}
    invalid = {"rules": ["IP-CIDR,invalid,Missing"], "dns": {"nameserver": ["unknown://invalid"]}}
    return {"tiny": "rules: ['MATCH,DIRECT']\n", "mixed": json.dumps(mixed),
            "provider": json.dumps(geo), "invalid": json.dumps(invalid)}


def prepare(home, inputs):
    home.mkdir()
    for name, body in inputs.items():
        (home / f"{name}.yaml").write_text(body)
    (home / "GeoSite.dat").write_bytes(GEOSITE)
    (home / "local.yaml").write_text("payload:\n  - '+.local.test'\n")


def rss_launcher(tmp):
    # A Python fork/exec can charge the Python interpreter's RSS high-water
    # mark to a short-lived child. Fork from a small C program instead, in a
    # separate untimed run. wait4 reports the individual Linux child's peak.
    launcher = tmp / "rss"
    subprocess.run(["cc", "-O2", "-x", "c", "-o", launcher, "-"], check=True, text=True, input=r'''
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    pid_t child = fork();
    if (!child) { execv(argv[1], argv + 1); _exit(127); }
    int status;
    struct rusage usage;
    if (child < 0 || wait4(child, &status, 0, &usage) < 0 || !WIFEXITED(status)) return 125;
    fprintf(stderr, "peak-rss %ld\n", usage.ru_maxrss);
    return WEXITSTATUS(status);
}
''')
    return launcher


def allocation_metrics(counter, before=None):
    snapshot = counter.snapshot()
    values = {key: snapshot[key] - (before[key] if before else 0)
              for key in ("allocations", "requested_bytes")}
    if before is None:  # The probe's heap high-water mark is process-wide.
        values["peak_usable_bytes"] = snapshot["peak_usable_bytes"]
    return values


def cli(command, env, kind, name, library, launcher, metrics, expected):
    key = f"{name}.{kind}" if name else kind
    result = metrics[key] = {}
    code = int(name == "invalid")

    def invoke(extra=None, prefix=()):
        argv = [*prefix, *command]
        child_env = env if not extra else {**env, **extra}
        start = time.perf_counter_ns()
        run = subprocess.run(argv, env=child_env, capture_output=True, text=True, timeout=15)
        elapsed = (time.perf_counter_ns() - start) / 1e6
        if run.returncode != code:
            raise RuntimeError(f"{key}: {run}")
        if code and INVALID not in run.stdout + run.stderr:
            raise RuntimeError(f"{key}: wrong first error: {run}")
        if kind == "validate":
            text = diagnostics["normalized_output"](run.stdout).replace(str(command[-1]), "<file>")
            if (not code and "test is successful" not in text) or expected.setdefault(key, text) != text:
                raise RuntimeError(f"{key}: diagnostics changed: {text!r}")
        return elapsed, run.stderr

    result["ms"], stderr = invoke()
    if kind != "failed_boot" and stderr:
        raise RuntimeError(f"{key}: unexpected stderr: {stderr}")
    _, output = invoke(prefix=[launcher])
    result["peak_rss_kib"] = int(output.splitlines()[-1].removeprefix("peak-rss "))
    with probe["measure"](library) as counter:
        invoke(counter.env)
        result.update(allocation_metrics(counter))
    if kind != "validate":
        return

    def stages(extra):
        _, lines = invoke({**extra, "MAHORO_BENCH_CONFIG": "1"})
        labels = []
        for line in lines.splitlines():
            tag, label, ns, *counts = line.split()
            if tag != "config-stage" or label in labels or len(counts) != bool(extra):
                raise RuntimeError(f"{key}: invalid stage report: {lines}")
            labels.append(label)
            stage = metrics.setdefault(f"{name}.stage.{label}", {})
            if extra:
                stage["allocations"] = int(counts[0])
            else:
                stage["ms"] = int(ns) / 1e6
        return labels

    labels = stages({})
    if not labels:  # Frozen releases predate stage observations.
        return
    required = ["input", "decode", "proxy_plan", "proxy_graph", "listeners", "rules_and_policies"]
    if not code:
        required.extend(["geodata", "runtime_state"])
        if name == "provider":
            required.append("provider_payloads")
        required.append("teardown")
    with probe["measure"](library) as counter:
        if labels != required or stages(counter.env) != labels:
            raise RuntimeError(f"{key}: unexpected validation path {labels}")
        counter.snapshot()


def high_water(pid):
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    return next(int(s.split()[1]) for s in lines if s.startswith("VmHWM:"))


def activation_contrast(binary, home, env, payload, library, metrics):
    # Hold the graph, rule targets and protocol-name length fixed. Subtract
    # fixed success/error reporting costs using a MATCH-only control.
    config = json.loads(payload)
    rules = config["rules"]
    for size, lines in (("match", rules[-1:]), ("mixed", rules)):
        config["rules"] = lines
        for protocol in ("HTTP", "FAIL"):
            config["sniffer"] = {"sniff": {protocol: {"ports": [443]}}}
            with probe["measure"](library) as counter:
                run = subprocess.run([binary, "-d", home, "-f", "-", "-t"], input=json.dumps(config),
                                     env={**env, **counter.env}, capture_output=True, text=True, timeout=15)
                message = "test is successful" if protocol == "HTTP" else "not find the sniffer[FAIL]"
                if run.returncode != int(protocol == "FAIL") or run.stderr or message not in run.stdout:
                    raise RuntimeError(f"unexpected activation control: {run}")
                metrics[f"control.{size}.{protocol}"] = allocation_metrics(counter)
    contrast = metrics["activation_contrast"] = {}
    for metric in ("allocations", "requested_bytes"):
        def delta(size):
            return metrics[f"control.{size}.HTTP"][metric] - metrics[f"control.{size}.FAIL"][metric]
        contrast[metric] = delta("mixed") - delta("match")


def daemon(binary, home, env, name, inputs, library, metrics):
    ctl, = controller["free_ports"](1)
    path = home / f"{name}.yaml"
    cmd = [binary, "-d", home, "-f", path, "-ext-ctl", f"127.0.0.1:{ctl}", "-secret", controller["SECRET"]]
    with (probe["measure"](library) if library else nullcontext()) as counter, tempfile.TemporaryFile() as log:
        child_env = {**env, **counter.env} if counter else env
        start = time.perf_counter_ns()
        proc = subprocess.Popen(cmd, env=child_env, stdout=log, stderr=subprocess.STDOUT)
        try:
            while proc.poll() is None and time.perf_counter_ns() - start < 10_000_000_000:
                try:
                    status, _, config = request(ctl, "GET", "/configs")
                except ConnectionRefusedError:
                    time.sleep(0.0005)
                    continue
                if status != 200 or config["mixed-port"] != 0:
                    raise RuntimeError((status, config))
                break
            else:
                raise RuntimeError(f"{binary}: failed to start {name}")
            elapsed = (time.perf_counter_ns() - start) / 1e6
            boot = metrics.setdefault(f"{name}.boot", {})
            if counter:
                boot.update(allocation_metrics(counter))
            else:
                boot.update(ms=elapsed, peak_rss_kib=high_water(proc.pid))
            if name == "provider":
                wait_for_provider(ctl, "local", 1)
            for case in ([name, "invalid"] if name == "tiny" else [name]):
                body = {"path": str(home / f"{case}.yaml")}
                if counter:
                    before = counter.snapshot()
                else:
                    # Linux mode 5 resets only this child's RSS high-water mark.
                    Path(f"/proc/{proc.pid}/clear_refs").write_text("5\n")
                start = time.perf_counter_ns()
                status, _, response = request(ctl, "PUT", "/configs", body)
                elapsed = (time.perf_counter_ns() - start) / 1e6
                reload = metrics.setdefault(f"{case}.reload", {})
                if counter:
                    reload.update(allocation_metrics(counter, before))
                else:
                    reload.update(ms=elapsed, peak_rss_kib=high_water(proc.pid))
                if case == "invalid":
                    if status != 400 or INVALID not in response["message"]:
                        raise RuntimeError((status, response))
                elif status != 204:
                    raise RuntimeError((status, response))
            # Check the activated table outside every measured interval.
            status, _, rules = request(ctl, "GET", "/rules")
            expected = 1 if name == "tiny" else len(json.loads(inputs[name])["rules"])
            if status != 200 or len(rules["rules"]) != expected:
                raise RuntimeError(f"{name}: expected {expected} active rules")
            if name == "provider":
                for provider in ("inline", "local"):
                    wait_for_provider(ctl, provider, 1)
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace"))
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def sample(tmp, binary, inputs, env, library, launcher, expected):
    metrics = {}
    cli([binary, "-v"], env, "startup", "", library, launcher, metrics, expected)
    home = tmp / "cli"
    prepare(home, inputs)
    activation_contrast(binary, home, env, inputs["mixed"], library, metrics)
    for name in inputs:
        cmd = [binary, "-d", home, "-f", home / f"{name}.yaml"]
        cli([binary, "-t", *cmd[1:]], env, "validate", name, library, launcher, metrics, expected)
        if name == "invalid":
            cli(cmd, env, "failed_boot", name, library, launcher, metrics, expected)
        else:
            for instrument in (None, library):
                root = tmp / f"{name}-{bool(instrument)}"
                cases = (name, "invalid") if name == "tiny" else (name,)
                prepare(root, {case: inputs[case] for case in cases})
                daemon(binary, root, env, name, inputs, instrument, metrics)
    return metrics


def distribution(values):
    median = statistics.median(values)
    return {"p50": median, "p95": sorted(values)[math.ceil(len(values) * 0.95) - 1],
            "mad": statistics.median(abs(v - median) for v in values)}


def summarize(rows):
    result = {}
    for role in ("baseline", "build"):
        samples = [row["metrics"] for row in rows if row["role"] == role]
        for key, metrics in samples[0].items():
            for metric in metrics:
                item = result.setdefault(f"{key}.{metric}", {})
                values = [s[key][metric] for s in samples]
                item[role] = distribution(values)
                if role == "build" and "baseline" in item:
                    base = [row["metrics"][key][metric] for row in rows if row["role"] == "baseline"]
                    item["paired_delta"] = distribution([b - a for a, b in zip(base, values, strict=True)])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--build", type=Path, default="target/release/mahoro")
    parser.add_argument("--baseline-rev", required=True)
    parser.add_argument("--build-rev", required=True)
    parser.add_argument("--profile", default="release/default", help="shared Cargo profile and feature label")
    parser.add_argument("--rounds", type=int)
    parser.add_argument("--quick", action="store_true", help="100 mixed rules; allow old binaries without stage support")
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    rounds = args.rounds if args.rounds is not None else 2 if args.quick else 20
    if rounds < 1 or not __debug__:
        parser.error("use positive rounds and run Python without -O")
    inputs = fixtures(args.quick)
    binaries = {key: getattr(args, key).resolve() for key in ("baseline", "build")}
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLASH_", "MAHORO_BENCH_"))}
    env.update(TZ="UTC")
    if env.get("LD_PRELOAD"):
        parser.error("unset LD_PRELOAD for uninstrumented wall clocks")
    cpu = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")), platform.machine())
    report = {"date": datetime.now(timezone.utc).isoformat(), "host": platform.platform(), "cpu": cpu,
              "affinity": sorted(os.sched_getaffinity(0)), "tokio_workers": env.get("TOKIO_WORKER_THREADS"),
              "profile": args.profile, "rounds": rounds, "quick": args.quick, "binaries": {},
              "mixed_rules_excluding_match": len(json.loads(inputs["mixed"])["rules"]) - 1,
              "status": "incomplete", "rows": []}
    for role, path in binaries.items():
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        report["binaries"][role] = {"revision": getattr(args, f"{role}_rev"), "sha256": digest}
    if not args.quick and report["binaries"]["baseline"]["sha256"] == report["binaries"]["build"]["sha256"]:
        parser.error("identical binaries; use --quick for a harness smoke check")
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    publish = resources["publish"]
    publish(args.json_out, report)
    expected = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-validation-") as directory:
        tmp = Path(directory)
        library, launcher = probe["build"](tmp), rss_launcher(tmp)
        # Untimed byte-source and diagnostic parity, including the first error.
        prepare(tmp / "diagnostics", inputs)
        for name in ("tiny", "provider", "invalid"):
            first, second = [diagnostics["cli"](binary, tmp / "diagnostics", env, inputs[name], name != "invalid")
                             for binary in binaries.values()]
            if first != second:
                raise RuntimeError(f"{name}: file, stdin or base64 diagnostics differ: {first} vs {second}")
        for index in range(rounds):
            for role in (reversed(binaries) if index % 2 else binaries):
                with tempfile.TemporaryDirectory(dir=tmp) as work:
                    metrics = sample(Path(work), binaries[role], inputs, env, library, launcher, expected)
                report["rows"].append({"round": index + 1, "role": role, "metrics": metrics})
                publish(args.json_out, report)
                if not args.quick and role == "build" and any(f"{name}.stage.decode" not in metrics for name in inputs):
                    raise RuntimeError("candidate lacks stage profiling; rebuild the release before comparing")
    report["stage_profiles"] = {
        role: all(f"{name}.stage.decode" in row["metrics"] for row in report["rows"]
                  if row["role"] == role for name in inputs)
        for role in binaries
    }
    report["summary"] = summarize(report["rows"])
    report["status"] = "smoke" if args.quick else "compared"
    publish(args.json_out, report)
    print("metric,baseline_p50,baseline_p95,build_p50,build_p95,paired_p50_delta")
    for key, summary in report["summary"].items():
        pair = [summary.get(role, {}).get(q) for role in binaries for q in ("p50", "p95")]
        pair.append(summary.get("paired_delta", {}).get("p50"))
        print(key, *("" if v is None else round(v, 6) for v in pair), sep=",")
    print(f"{report['status']}: {args.json_out}")


if __name__ == "__main__":
    main()
