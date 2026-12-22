#!/usr/bin/env python3
"""Inject deterministic faults in isolated SOCKS exits; score replies observed at HTTP origins."""

import argparse
import asyncio
from collections import Counter
from contextlib import AsyncExitStack
from functools import partial
import json
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode


ctl = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
IP = ctl["LOOPBACK"]
SITES = ("alpha.test", "bravo.test")
SITE_PORTS = {site: 18080 + i for i, site in enumerate(SITES)}
SCENARIOS = ("control", "death", "intermittent", "throttle", "site-reset", "jitter", "drift",
             "pair", "landing", "replace")
CHAIN = {"pair", "landing"}
UNAFFECTED_SITES = {
    "control": SITES,
    "site-reset": ("bravo.test",),
    "pair": ("bravo.test",),
    "landing": ("bravo.test",),
}
PROBE = 18090
BODY = b"x" * 4096


def _recovery(observed):
    failures = [i for i, r in enumerate(observed) if not r["exit"]]
    recovery_ms = None
    if not failures:
        status = "no-failure"
    elif len(observed) - failures[-1] <= 3:
        status = "not-recovered"
    else:
        status = "recovered"
        recovery_ms = observed[failures[-1] + 1]["start_ms"]
    return {"status": status, "recovery_ms": recovery_ms, "failures": len(failures)}


def _switches(exits):
    return sum(a != b for a, b in zip(exits, exits[1:]))


def summarize(events, *, unaffected_sites=(), probes_by_phase=None):
    """Work in issue order, not completion order. Require three trailing successes per site."""
    phases = {}
    for phase in ("warmup", "fault", "restored"):
        rows = [r for r in events if r["phase"] == phase]
        ok = sorted(r["ms"] for r in rows if r["exit"])
        phase_summary = {
            "requests": len(rows), "failures": len(rows) - len(ok),
            "errors": dict(Counter(r["error"] for r in rows if not r["exit"])),
            "exits": dict(Counter(r["exit"] for r in rows if r["exit"])),
            **{f"p{p}_ms": ok[round((len(ok) - 1) * p / 100)] if ok else None for p in (50, 95, 99)},
        }
        if probes_by_phase is not None:
            phase_summary["probes"] = dict(probes_by_phase.get(phase, {}))
        phases[phase] = phase_summary
    sites = {}
    fault_sites = {}
    for site in SITES:
        rows = [r for r in events if r["site"] == site]
        exits = [r["exit"] for r in rows if r["exit"]]
        observed = [r for r in rows if r["phase"] != "warmup"]
        sites[site] = {**_recovery(observed), "switches": _switches(exits)}

        warmup_exits = [r["exit"] for r in rows if r["phase"] == "warmup" and r["exit"]]
        fault_rows = [r for r in rows if r["phase"] == "fault"]
        fault_exits = ([warmup_exits[-1]] if warmup_exits else []) + [r["exit"] for r in fault_rows if r["exit"]]
        fault_sites[site] = {**_recovery(fault_rows), "switches": _switches(fault_exits)}
    unaffected = list(unaffected_sites)
    return {
        "phases": phases,
        "sites": sites,
        "fault_sites": fault_sites,
        "unaffected_sites": unaffected,
        "unaffected_site_failures": sum(sites[site]["failures"] for site in unaffected if site in sites),
    }


def _delta(before, after):
    if before is None or after is None:
        return None
    diff = after - before
    return round(diff, 3) if isinstance(diff, float) else diff


def _pair_metric(before, after):
    return {"baseline": before, "candidate": after, "delta": _delta(before, after)}


def _row_probe_total(row):
    if "probe_total" in row:
        return row["probe_total"]
    return sum(row.get("probes", {}).values())


def compare_runs(baseline_rows, candidate_rows):
    """Compare two benchmark result lists by (group, scenario) without gating policy differences."""
    base_map = {(r["group"], r["scenario"]): r for r in baseline_rows}
    cand_map = {(r["group"], r["scenario"]): r for r in candidate_rows}
    keys = list(dict.fromkeys([*base_map.keys(), *cand_map.keys()]))
    diffs = []
    for group, scenario in keys:
        base = base_map.get((group, scenario))
        cand = cand_map.get((group, scenario))
        entry = {
            "group": group,
            "scenario": scenario,
            "in_baseline": base is not None,
            "in_candidate": cand is not None,
        }
        if base is not None and cand is not None:
            bf, cf = base["phases"]["fault"], cand["phases"]["fault"]
            entry.update({
                "fault_failures": _pair_metric(bf["failures"], cf["failures"]),
                "unaffected_site_failures": _pair_metric(
                    base.get("unaffected_site_failures", 0), cand.get("unaffected_site_failures", 0)
                ),
                "fault_p50_ms": _pair_metric(bf["p50_ms"], cf["p50_ms"]),
                "fault_p95_ms": _pair_metric(bf["p95_ms"], cf["p95_ms"]),
                "fault_p99_ms": _pair_metric(bf["p99_ms"], cf["p99_ms"]),
                "probe_total": _pair_metric(_row_probe_total(base), _row_probe_total(cand)),
                "sites": {
                    site: {
                        "status": [base["sites"][site]["status"], cand["sites"][site]["status"]],
                        "recovery_ms": _pair_metric(
                            base["sites"][site]["recovery_ms"], cand["sites"][site]["recovery_ms"]
                        ),
                        "fault_status": [
                            base.get("fault_sites", base["sites"])[site]["status"],
                            cand.get("fault_sites", cand["sites"])[site]["status"],
                        ],
                        "fault_recovery_ms": _pair_metric(
                            base.get("fault_sites", base["sites"])[site]["recovery_ms"],
                            cand.get("fault_sites", cand["sites"])[site]["recovery_ms"],
                        ),
                        "failures": _pair_metric(
                            base["sites"][site]["failures"], cand["sites"][site]["failures"]
                        ),
                        "switches": _pair_metric(
                            base["sites"][site]["switches"], cand["sites"][site]["switches"]
                        ),
                    }
                    for site in SITES
                },
            })
        diffs.append(entry)
    return diffs


def compare_policies(rows, reference_group=None):
    """Compare each policy group in a single run against a reference group per scenario."""
    groups = list(dict.fromkeys(r["group"] for r in rows))
    if len(groups) < 2:
        return []
    ref = reference_group or ("url-test" if "url-test" in groups else groups[0])
    ref_rows = {r["scenario"]: r for r in rows if r["group"] == ref}
    comparisons = []
    for group in groups:
        if group == ref:
            continue
        for cand in (r for r in rows if r["group"] == group):
            base = ref_rows.get(cand["scenario"])
            if not base:
                continue
            bf, cf = base["phases"]["fault"], cand["phases"]["fault"]
            comparisons.append({
                "scenario": cand["scenario"],
                "reference_group": ref,
                "candidate_group": group,
                "fault_failures": _pair_metric(bf["failures"], cf["failures"]),
                "unaffected_site_failures": _pair_metric(
                    base.get("unaffected_site_failures", 0), cand.get("unaffected_site_failures", 0)
                ),
                "fault_p95_ms": _pair_metric(bf["p95_ms"], cf["p95_ms"]),
                "probe_total": _pair_metric(_row_probe_total(base), _row_probe_total(cand)),
                "alpha_recovery_ms": _pair_metric(
                    base["sites"][SITES[0]]["recovery_ms"], cand["sites"][SITES[0]]["recovery_ms"]
                ),
                "alpha_switches": _pair_metric(
                    base["sites"][SITES[0]]["switches"], cand["sites"][SITES[0]]["switches"]
                ),
            })
    return comparisons


def _fmt_ms(value):
    return "—" if value is None else f"{value:.1f}"


def _fmt_delta(metric, *, unit=""):
    d = metric["delta"]
    if d is None:
        return "—"
    if isinstance(d, float):
        return f"{d:+.1f}{unit}"
    return f"{d:+d}{unit}"


def _fmt_site_recovery(site_summary):
    status = site_summary["status"]
    if status == "recovered":
        return f"{site_summary['recovery_ms']:.1f} ms"
    return status


def format_markdown_report(rows):
    """Render a benchmark run as Markdown tables with explicit units and cross-policy diffs."""
    lines = [
        "| Group | Scenario | Warmup Fail | Fault Fail | Restored Fail | Fault p50 / p95 / p99 (ms) | "
        "alpha.test Fault Window | alpha.test Overall | bravo.test Overall | Unaff. Fail | Switches (a/b) | Probes |",
        "|---|---|---:|---:|---:|---:|---|---|---|---:|---:|---:|",
    ]
    for r in rows:
        pw, pf, pr = r["phases"]["warmup"], r["phases"]["fault"], r["phases"]["restored"]
        sa, sb = r["sites"][SITES[0]], r["sites"][SITES[1]]
        fa = r.get("fault_sites", r["sites"])[SITES[0]]
        lat = f"{_fmt_ms(pf['p50_ms'])} / {_fmt_ms(pf['p95_ms'])} / {_fmt_ms(pf['p99_ms'])}"
        lines.append(
            f"| {r['group']} | {r['scenario']} | {pw['failures']} | {pf['failures']} | {pr['failures']} | "
            f"{lat} | {_fmt_site_recovery(fa)} | {_fmt_site_recovery(sa)} | {_fmt_site_recovery(sb)} | "
            f"{r.get('unaffected_site_failures', 0)} | {sa['switches']}/{sb['switches']} | {_row_probe_total(r)} |"
        )
    policy_diffs = compare_policies(rows)
    if policy_diffs:
        lines.extend([
            "",
            "### Policy Differences (informational, non-gating)",
            "",
            "| Scenario | Ref → Cand | Fault Fail Δ | Unaff. Fail Δ | Fault p95 Δ (ms) | "
            "alpha.test Recov. Δ (ms) | alpha.test Switches Δ | Probes Δ |",
            "|---|---|---:|---:|---:|---:|---:|---:|",
        ])
        for d in policy_diffs:
            lines.append(
                f"| {d['scenario']} | {d['reference_group']} → {d['candidate_group']} | "
                f"{_fmt_delta(d['fault_failures'])} | {_fmt_delta(d['unaffected_site_failures'])} | "
                f"{_fmt_delta(d['fault_p95_ms'])} | {_fmt_delta(d['alpha_recovery_ms'])} | "
                f"{_fmt_delta(d['alpha_switches'])} | {_fmt_delta(d['probe_total'])} |"
            )
    return "\n".join(lines)


def format_markdown_diff(diffs):
    """Render compare_runs() output as a Markdown table."""
    lines = [
        "| Group | Scenario | Fault Fail (base → cand, Δ) | Unaff. Fail Δ | Fault p95 Δ (ms) | "
        "alpha.test Status | alpha.test Recov. Δ (ms) | Switches Δ (a/b) | Probes Δ |",
        "|---|---|---|---:|---:|---|---:|---:|---:|",
    ]
    for d in diffs:
        if not (d["in_baseline"] and d["in_candidate"]):
            note = "baseline only" if d["in_baseline"] else "candidate only"
            lines.append(f"| {d['group']} | {d['scenario']} | {note} | — | — | — | — | — | — |")
            continue
        ff = d["fault_failures"]
        sa, sb = d["sites"][SITES[0]], d["sites"][SITES[1]]
        status_pair = (sa["status"][0] if sa["status"][0] == sa["status"][1]
                       else f"{sa['status'][0]} → {sa['status'][1]}")
        lines.append(
            f"| {d['group']} | {d['scenario']} | {ff['baseline']} → {ff['candidate']} ({_fmt_delta(ff)}) | "
            f"{_fmt_delta(d['unaffected_site_failures'])} | {_fmt_delta(d['fault_p95_ms'])} | "
            f"{status_pair} | {_fmt_delta(sa['recovery_ms'])} | "
            f"{_fmt_delta(sa['switches'])}/{_fmt_delta(sb['switches'])} | {_fmt_delta(d['probe_total'])} |"
        )
    return "\n".join(lines)


def supports_group(binary, group):
    """Check via offline `-t` validation whether the binary supports a proxy-group type."""
    if group in ("url-test", "fallback"):
        return True
    with tempfile.TemporaryDirectory(prefix="mahoro-group-probe-") as tmp:
        config_path = Path(tmp, "config.yaml")
        config_path.write_text(json.dumps({
            "proxies": [{"name": "a", "type": "socks5", "server": IP, "port": 1}],
            "proxy-groups": [{"name": "front", "type": group, "proxies": ["a"],
                              "url": f"http://{IP}:{PROBE}/health", "interval": 300}],
            "rules": ["MATCH,front"],
        }))
        result = subprocess.run(
            [binary, "-d", tmp, "-f", str(config_path), "-t"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return result.returncode == 0


async def socks_target(reader, writer):
    if await reader.readexactly(3) != b"\x05\x01\0":
        raise ValueError("unexpected SOCKS authentication")
    writer.write(b"\x05\0")
    version, command, reserved, family = await reader.readexactly(4)
    if (version, command, reserved) != (5, 1, 0):
        raise ValueError("unexpected SOCKS request")
    size = (await reader.readexactly(1))[0] if family == 3 else {1: 4, 4: 16}[family]
    host = await reader.readexactly(size)
    port = int.from_bytes(await reader.readexactly(2))
    writer.write(b"\x05\0\0\x01\x7f\0\0\x01\0\0")
    return host, port


class Network:
    def __init__(self, scenario):
        self.scenario = scenario
        self.phase = "init"
        self.ports = {}
        self.probes = Counter()
        self.probes_by_phase = {phase: Counter() for phase in ("init", "warmup", "fault", "restored")}
        self.observed = {}
        self.errors = []
        self.active = set()
        self.injected = 0
        self.affected = "a"
        self.landing = ctl["free_ports"](2)

    async def handle(self, handler, reader, writer):
        task = asyncio.current_task()
        self.active.add(task)
        try:
            async with asyncio.timeout(5):
                await handler(reader, writer)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            # Client timeout, a cancelled probe, or a deliberate reset.
            pass
        except Exception as exc:
            self.errors.append(exc)
        finally:
            writer.close()
            self.active.discard(task)

    async def close(self):
        tasks = list(self.active)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def listen(self, stack, handler):
        server = await asyncio.start_server(partial(self.handle, handler), IP, 0)
        await stack.enter_async_context(server)
        return server.sockets[0].getsockname()[1]

    async def start(self, stack, nodes):
        for node in nodes:
            origins = {site: await self.listen(stack, partial(self.origin, site, node)) for site in SITES}
            self.ports[node] = await self.listen(stack, partial(self.relay, node, origins))
        # Stop active handlers before asyncio.Server.__aexit__ waits for them.
        stack.push_async_callback(self.close)

    async def origin(self, site, node, reader, writer):
        # Independent listener per (site, egress). A DIRECT bypass cannot forge a valid observation.
        request = await reader.readuntil(b"\r\n\r\n")
        method, path, _ = request.split(b"\r\n", 1)[0].split()
        if method == b"HEAD":
            writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        else:
            parts = path.decode().split("/")
            if len(parts) != 4 or parts[2] != site:
                raise ValueError(f"unexpected origin request path {path!r} for {site}")
            self.observed[(parts[1], parts[2], int(parts[3]))] = node
            data = node.encode() + path + BODY
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(data) + data)

    async def relay(self, node, origins, reader, writer):
        host, port = await socks_target(reader, writer)
        fault = self.scenario if self.phase == "fault" else None
        bad = node == self.affected
        if port in self.landing:
            # The front hop can accept CONNECT but close on the landing server's first write.
            if port == self.landing[0] and (fault == "landing" or (fault == "pair" and bad)):
                await reader.readexactly(3)
                self.injected += 1
                return
            host, port = await socks_target(reader, writer)
        probe = port == PROBE
        if probe:
            self.probes[node] += 1
            self.probes_by_phase[self.phase][node] += 1
            origin = origins[SITES[0]]
        else:
            target_site = host.decode()
            if target_site not in SITE_PORTS or port != SITE_PORTS[target_site]:
                raise ValueError((host, port))
            origin = origins[target_site]
        delay = {"a": .002, "b": .012, "c": .004}[node]
        if fault == "death" and bad:
            self.injected += 1
            return
        if fault in ("jitter", "drift"):
            self.injected += 1
            delay += (.012 if self.injected % 3 else 0) if fault == "jitter" else .024
        await asyncio.sleep(delay)
        headers = await reader.readuntil(b"\r\n\r\n")
        if not probe and bad:
            seq = int(headers.split(b" ", 2)[1].split(b"/")[-1])
            if (fault == "site-reset" and host == SITES[0].encode()) or (fault == "intermittent" and seq % 3 == 0):
                self.injected += 1
                writer.transport.abort()
                return
        source, upstream = await asyncio.open_connection(IP, origin)
        try:
            upstream.write(headers)
            data = await source.read()
        finally:
            upstream.close()
        if not probe and bad and fault == "throttle":
            self.injected += 1
            for offset in range(0, len(data), 1024):
                writer.write(data[offset:offset + 1024])
                await writer.drain()
                await asyncio.sleep(.02)
        else:
            writer.write(data)

    def provider(self, names):
        return json.dumps({"proxies": [dict(name=n, type="socks5", server=IP, port=self.ports[n])
                                       for n in names]}).encode()

    def config(self, mixed, group, chain_health):
        url = f"http://{IP}:{PROBE}/health"
        policy = {"name": "front", "type": group, "use": ["nodes"], "url": url, "max-failed-times": 2,
                  "interval": 1, "lazy": False, "timeout": 300, "tolerance": 0}
        if chain_health:
            policy["chain-health"] = True
        proxies, rules = [], ["MATCH,front"]
        if self.scenario in CHAIN:
            for i, port in enumerate(self.landing):
                proxies.append({"name": f"end{i}", "type": "socks5", "server": IP, "port": port,
                                "dialer-proxy": "front"})
                rules.insert(0, f"DST-PORT,{18080 + i},end{i}")
        return json.dumps({"mixed-port": mixed, "log-level": "silent", "find-process-mode": "off",
                           "proxies": proxies, "proxy-groups": [policy], "rules": rules,
                           "proxy-providers": {"nodes": {"type": "file", "path": "nodes.yaml",
                                                        "health-check": {"enable": True, "url": url,
                                                                         "interval": 1, "lazy": False}}}})


async def fetch(mixed, phase, site, seq, t0, timeout):
    start = time.monotonic()
    row = {"phase": phase, "site": site, "seq": seq, "start_ms": round((start - t0) * 1000, 3), "exit": None}
    writer = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(IP, mixed)
            writer.write(b"\x05\x01\x00")
            if await reader.readexactly(2) != b"\x05\0":
                raise ValueError("unexpected mixed-port handshake")
            port = SITE_PORTS[site]
            writer.write(b"\x05\x01\0\x03" + bytes([len(site)]) + site.encode() + port.to_bytes(2))
            reply = await reader.readexactly(4)
            if reply[1]:
                raise ConnectionRefusedError()
            await reader.readexactly({1: 6, 4: 18}[reply[3]])
            path = f"/{phase}/{site}/{seq}"
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n".encode())
            await reader.readuntil(b"\r\n\r\n")
            data = await reader.readexactly(len(BODY) + len(path) + 1)
            if data[:1] not in (b"a", b"b", b"c") or data[1:] != path.encode() + BODY:
                raise ValueError("incorrect origin response")
            row["exit"] = data[:1].decode()
    except (OSError, asyncio.IncompleteReadError) as exc:
        row["error"] = type(exc).__name__
    finally:
        if writer:
            writer.close()
    row["ms"] = round((time.monotonic() - start) * 1000, 3)
    return row


async def run(args, group, scenario):
    net = Network(scenario)
    async with AsyncExitStack() as stack:
        await net.start(stack, "abc")
        control, mixed = ctl["free_ports"](2)
        config = net.config(mixed, group, args.chain_health)
        home = stack.enter_context(ctl["daemon"](args.build, config, control, mixed,
                                                 {"nodes.yaml": net.provider("ab")}))
        query = urlencode({"url": f"http://{IP}:{PROBE}/health", "timeout": 600})
        status, _, answer = await asyncio.to_thread(ctl["request"], control, "GET", f"/group/front/delay?{query}")
        if status != 200 or set(answer) != {"a", "b"}:
            raise RuntimeError(f"probe failed: {status} {answer}")
        events = []
        controller_now = {}
        interval = .015 if args.quick else 1 / args.rate
        length = 6 if args.quick else args.samples
        for phase, count in (("warmup", 3), ("fault", length), ("restored", max(4, length // 2))):
            net.phase = phase
            start = time.monotonic()
            if phase == "fault":
                if any(not r["exit"] for r in events):
                    raise RuntimeError(f"invalid warmup: {events}")
                net.affected = next(r["exit"] for r in reversed(events) if r["site"] == SITES[0] and r["exit"])
                t0 = start
                for event in events:
                    event["start_ms"] = round(event["start_ms"] + (warmup - t0) * 1000, 3)
            if phase == "warmup":
                t0 = warmup = start
            if scenario == "replace" and phase != "warmup":
                names = "c" if phase == "fault" else "ab"
                (home / "nodes.yaml").write_bytes(net.provider(names))
                endpoint = "/providers/proxies/nodes"
                result = await asyncio.to_thread(ctl["request"], control, "PUT", endpoint)
                if result[0] != 204:
                    raise RuntimeError(result)
                # Membership is the intervention, not the outcome. URLTest may
                # legitimately keep dialing the cached exit after replacement.
                status, _, current = await asyncio.to_thread(ctl["request"], control, "GET", endpoint)
                if status != 200 or [p["name"] for p in current["proxies"]] != list(names):
                    raise RuntimeError(f"provider did not load {names}: {current}")
                net.injected += 1
            jobs = []
            async with asyncio.TaskGroup() as tasks:
                for seq in range(count):
                    await asyncio.sleep(max(0, start + seq * interval - time.monotonic()))
                    for site in SITES:
                        jobs.append(tasks.create_task(fetch(mixed, phase, site, seq, t0, .35 if args.quick else 6)))
            events.extend(job.result() for job in jobs)
            p_status, _, p_info = await asyncio.to_thread(ctl["request"], control, "GET", "/proxies/front")
            if p_status == 200 and isinstance(p_info, dict):
                controller_now[phase] = p_info.get("now")
        if net.errors:
            raise net.errors[0]
        if scenario != "control" and not net.injected:
            raise RuntimeError(f"{group}: no {scenario} fault reached the selected path")
        if scenario == "control" and net.injected:
            raise RuntimeError(f"{group}: unexpected fault injection during control")
        for event in events:
            if event["exit"]:
                key = (event["phase"], event["site"], event["seq"])
                if net.observed.get(key) != event["exit"]:
                    raise RuntimeError(f"origin egress mismatch for {key}: "
                                       f"client={event['exit']!r}, origin={net.observed.get(key)!r}")
        summary = summarize(
            events,
            unaffected_sites=UNAFFECTED_SITES.get(scenario, ()),
            probes_by_phase=net.probes_by_phase,
        )
        if scenario == "control" and any(not r["exit"] for r in events):
            raise RuntimeError(f"unhealthy control: {summary}")
        return {
            "group": group,
            "scenario": scenario,
            "affected_node": net.affected,
            "injections": net.injected,
            "controller_now": controller_now,
            "probes": dict(net.probes),
            "probe_total": sum(net.probes.values()),
            "probes_by_phase": {k: dict(v) for k, v in net.probes_by_phase.items()},
            "events": events,
            **summary,
        }


def resolve_groups(args):
    requested = list(args.group) if args.group else ["url-test", "fallback"]
    if args.allow_smart and "smart" not in requested:
        requested.append("smart")
    resolved = []
    for group in requested:
        if group == "smart" and not supports_group(args.build, "smart"):
            if args.allow_smart:
                print(f"note: skipping 'smart' group (not supported by {args.build})", file=sys.stderr)
                continue
            raise SystemExit(f"error: --group smart requested, but {args.build} does not support 'smart' groups")
        resolved.append(group)
    return resolved


def _handle_sigterm(_signum, _frame):
    raise SystemExit(143)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default="target/release/mahoro")
    parser.add_argument("--group", choices=("url-test", "fallback", "smart"), action="append")
    parser.add_argument("--allow-smart", action="store_true",
                        help="include 'smart' when the target binary supports it; otherwise skip with a note")
    parser.add_argument("--scenario", choices=SCENARIOS, action="append")
    parser.add_argument("--chain-health", action="store_true")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--rate", type=int, default=10, help="requests per second per origin")
    parser.add_argument("--samples", type=int, default=50, help="requests per origin while impaired")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--report", type=Path, help="render a saved --json-out file as Markdown and exit")
    parser.add_argument("--compare", nargs=2, type=Path, metavar=("BASELINE", "CANDIDATE"),
                        help="compare two saved --json-out files and report differences without failing")
    parser.add_argument("--markdown", action="store_true", help="format --compare output as Markdown")
    args = parser.parse_args()
    if args.report:
        rows = json.loads(args.report.read_text())
        print(format_markdown_report(rows))
        return
    if args.compare:
        base_rows = json.loads(args.compare[0].read_text())
        cand_rows = json.loads(args.compare[1].read_text())
        diffs = compare_runs(base_rows, cand_rows)
        if args.markdown:
            print(format_markdown_diff(diffs))
        else:
            print(json.dumps(diffs, indent=2))
        return
    if not 1 <= args.rate <= 100 or args.samples < 3:
        parser.error("use 1–100 requests/s and at least three samples")

    previous_sigterm = None
    if hasattr(signal, "SIGTERM"):
        previous_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        groups = resolve_groups(args)
        output = []
        for group in groups:
            for scenario in args.scenario or SCENARIOS:
                result = await run(args, group, scenario)
                print(json.dumps({k: v for k, v in result.items() if k != "events"}), flush=True)
                output.append(result)
        if args.json_out:
            args.json_out.parent.mkdir(exist_ok=True, parents=True)
            args.json_out.write_text(json.dumps(output, indent=2) + "\n")
    finally:
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)


if __name__ == "__main__":
    asyncio.run(main())
